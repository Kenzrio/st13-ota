import express from "express";
import multer from "multer";
import pg from "pg";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const { Pool } = pg;
const app = express();
app.use(express.json({ limit: "64kb" }));

const PORT = Number(process.env.PORT || 3000);
const DATABASE_URL = process.env.DATABASE_URL;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
const DEVICE_TOKEN = process.env.DEVICE_TOKEN;
const OTA_PUBLIC_KEY_DER_BASE64 =
  process.env.OTA_PUBLIC_KEY_DER_BASE64;
const FIRMWARE_DIR = process.env.FIRMWARE_DIR || "/data/firmware";
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || "";
const TELEGRAM_CHAT_ID = process.env.TELEGRAM_CHAT_ID || "";
const MAX_FIRMWARE_BYTES = Number(process.env.MAX_FIRMWARE_BYTES || 900000);

if (
  !DATABASE_URL ||
  !ADMIN_TOKEN ||
  !DEVICE_TOKEN ||
  !OTA_PUBLIC_KEY_DER_BASE64
) {
  throw new Error("Required environment variables are missing.");
}
const OTA_PUBLIC_KEY = crypto.createPublicKey({
  key: Buffer.from(OTA_PUBLIC_KEY_DER_BASE64, "base64"),
  format: "der",
  type: "spki"
});

if (OTA_PUBLIC_KEY.asymmetricKeyType !== "ed25519") {
  throw new Error("OTA public key must use Ed25519.");
}
fs.mkdirSync(FIRMWARE_DIR, { recursive: true });

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSLMODE === "disable" ? false : { rejectUnauthorized: false }
});

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function adminOnly(req, res, next) {
  if (!safeEqual(req.get("x-admin-token"), ADMIN_TOKEN)) return res.status(401).json({ error: "unauthorized" });
  next();
}

async function deviceOnly(req, res, next) {
  try {
    const deviceId = req.params.deviceId;
    const token = req.get("x-device-token");

    if (!deviceId || !token) {
      return res.status(401).json({ error: "unauthorized" });
    }

    // Hash token yang dikirim perangkat
    const presentedHash = crypto
      .createHash("sha256")
      .update(token, "utf8")
      .digest();

    // Ambil hash token perangkat yang aktif
    const result = await pool.query(
      `SELECT token_hash
       FROM devices
       WHERE device_id = $1
       AND status = 'ACTIVE'`,
      [deviceId]
    );

    if (!result.rowCount) {
      return res.status(401).json({ error: "unauthorized" });
    }

    const storedHashHex = String(result.rows[0].token_hash)
      .trim()
      .toLowerCase();

    if (!/^[a-f0-9]{64}$/.test(storedHashHex)) {
      return res.status(401).json({ error: "unauthorized" });
    }

    const storedHash = Buffer.from(storedHashHex, "hex");

    if (!crypto.timingSafeEqual(presentedHash, storedHash)) {
      return res.status(401).json({ error: "unauthorized" });
    }

    req.device = { deviceId };
    next();

  } catch (error) {
    console.error("Device authentication error:", error);
    return res.status(500).json({ error: "authentication_failed" });
  }
}

async function notifyTelegram(message) {
  if (!TELEGRAM_BOT_TOKEN || !TELEGRAM_CHAT_ID) return;
  try {
    await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ chat_id: TELEGRAM_CHAT_ID, text: message })
    });
  } catch (e) {
    console.error("Telegram notification failed:", e.message);
  }
}
async function audit(actor, action, detail = {}) {
  await pool.query(
    "INSERT INTO audit_log(actor, action, detail) VALUES($1,$2,$3)",
    [actor, action, JSON.stringify(detail)]
  );
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, FIRMWARE_DIR),
  filename: (_req, _file, cb) => cb(null, `${crypto.randomUUID()}.bin.signed`)
});
const upload = multer({
  storage,
  limits: { fileSize: MAX_FIRMWARE_BYTES, files: 1 },
  fileFilter: (_req, file, cb) => {
    if (file.originalname.endsWith(".bin.signed") || file.originalname.endsWith(".signed")) cb(null, true);
    else cb(new Error("Upload must be a signed firmware file (.bin.signed)."));
  }
});

app.get("/health", (_req, res) => res.json({ ok: true, service: "st13-ota-server" }));

// Admin: upload a signed release. Upload does NOT make it available to devices.
app.post("/api/admin/releases", adminOnly, upload.single("firmware"), async (req, res) => {
  try {
    const { device_id, version, notes = "" } = req.body;
    if (!req.file || !device_id || !version) return res.status(400).json({ error: "device_id, version, and firmware are required" });

    const hash = crypto.createHash("sha256").update(fs.readFileSync(req.file.path)).digest("hex");
    const result = await pool.query(
      `INSERT INTO releases(device_id, version, notes, file_name, sha256, bytes, status)
       VALUES($1,$2,$3,$4,$5,$6,'PENDING') RETURNING id, device_id, version, sha256, bytes, status`,
      [device_id, version, notes, path.basename(req.file.path), hash, req.file.size]
    );
    await audit("admin", "RELEASE_UPLOADED", result.rows[0]);
    res.status(201).json(result.rows[0]);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "release_upload_failed" });
  }
});

// Admin: approve or reject a pending release.
app.post("/api/admin/releases/:id/decision", adminOnly, async (req, res) => {
  const decision = String(req.body?.decision || "").toUpperCase();
  if (!["APPROVED", "REJECTED"].includes(decision)) return res.status(400).json({ error: "decision must be APPROVED or REJECTED" });

  const result = await pool.query(
    `UPDATE releases SET status=$1, decided_at=NOW()
     WHERE id=$2 AND status='PENDING'
     RETURNING id, device_id, version, status, sha256`,
    [decision, req.params.id]
  );
  if (!result.rowCount) return res.status(404).json({ error: "pending_release_not_found" });

  const release = result.rows[0];
  await audit("admin", `RELEASE_${decision}`, release);
  await notifyTelegram(`ST13 OTA ${decision}\nDevice: ${release.device_id}\nVersion: ${release.version}\nRelease: ${release.id}`);
  res.json(release);
});

app.get("/api/admin/releases", adminOnly, async (_req, res) => {
  const result = await pool.query(
    "SELECT id, device_id, version, notes, sha256, bytes, status, created_at, decided_at FROM releases ORDER BY created_at DESC LIMIT 100"
  );
  res.json(result.rows);
});

// Device: check approved firmware. Approval alone is not an instruction to install.
app.get("/api/device/:deviceId/manifest", deviceOnly, async (req, res) => {
  const result = await pool.query(
    `SELECT id, device_id, version, notes, sha256, bytes
     FROM releases WHERE device_id=$1 AND status='APPROVED'
     ORDER BY created_at DESC LIMIT 1`,
    [req.params.deviceId]
  );
  if (!result.rowCount) return res.json({ update_available: false, device_id: req.params.deviceId });

  const r = result.rows[0];
  res.json({
    update_available: true,
    approval_status: "APPROVED",
    install_requires_local_maintenance_interlock: true,
    release_id: r.id,
    device_id: r.device_id,
    version: r.version,
    sha256: r.sha256,
    bytes: r.bytes,
    firmware_path: `/api/device/${encodeURIComponent(r.device_id)}/firmware/${r.id}`
  });
});

// Device: download only an approved signed release. Device must verify signature locally.
app.get("/api/device/:deviceId/firmware/:releaseId", deviceOnly, async (req, res) => {
  const result = await pool.query(
    `SELECT file_name, version FROM releases
     WHERE id=$1 AND device_id=$2 AND status='APPROVED'`,
    [req.params.releaseId, req.params.deviceId]
  );
  if (!result.rowCount) return res.status(404).json({ error: "approved_release_not_found" });

  const filePath = path.join(FIRMWARE_DIR, path.basename(result.rows[0].file_name));
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "firmware_file_missing" });
  res.setHeader("Content-Type", "application/octet-stream");
  res.setHeader("Content-Disposition", `attachment; filename="ST13-${result.rows[0].version}.bin.signed"`);
  fs.createReadStream(filePath).pipe(res);
});

app.post("/api/device/:deviceId/report", deviceOnly, async (req, res) => {
  const { firmware_version, event, detail = {} } = req.body || {};
  if (!event) return res.status(400).json({ error: "event is required" });

  await pool.query(
    `INSERT INTO device_reports(device_id, firmware_version, event, detail)
     VALUES($1,$2,$3,$4)`,
    [req.params.deviceId, firmware_version || null, event, JSON.stringify(detail)]
  );
  await audit(req.params.deviceId, "DEVICE_REPORT", { firmware_version, event, detail });
  await notifyTelegram(`ST13 device report\nDevice: ${req.params.deviceId}\nVersion: ${firmware_version || "unknown"}\nEvent: ${event}`);
  res.json({ ok: true });
});

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(400).json({ error: err.message || "bad_request" });
});

app.listen(PORT, "0.0.0.0", () => console.log(`ST13 OTA server listening on ${PORT}`));
