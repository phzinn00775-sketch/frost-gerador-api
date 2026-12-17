const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const crypto = require("crypto");

const app = express();
app.set("trust proxy", 1);
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "20kb" }));
app.use(rateLimit({ windowMs: 60000, limit: 120 }));

const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
const DB_PATH = process.env.DB_PATH || "./keys.db";

if (!ADMIN_TOKEN) {
  console.error("Configure ADMIN_TOKEN no Render.");
  process.exit(1);
}

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS keys (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  label TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  revoked INTEGER NOT NULL DEFAULT 0
)`);

const hashKey = key =>
  crypto.createHash("sha256").update(key).digest("hex");

function admin(req, res, next) {
  if (req.get("authorization") !== `Bearer ${ADMIN_TOKEN}`)
    return res.status(401).json({ error: "Não autorizado" });
  next();
}

app.get("/health", (req, res) =>
  res.json({ ok: true, service: "Frost Gerador API" })
);

app.post("/admin/keys", admin, (req, res) => {
  const { label = "", expiresInDays = null } = req.body || {};
  let expiresAt = null;

  if (expiresInDays !== null) {
    const days = Number(expiresInDays);
    if (!Number.isInteger(days) || days < 1 || days > 3650)
      return res.status(400).json({ error: "Prazo inválido" });
    expiresAt = new Date(Date.now() + days * 86400000).toISOString();
  }

  const key = "FROST-" + crypto.randomBytes(18).toString("hex").toUpperCase();
  const id = crypto.randomUUID();

  db.prepare(`INSERT INTO keys
  (id,key_hash,label,created_at,expires_at)
  VALUES (?,?,?,?,?)`).run(
    id, hashKey(key), label,
    new Date().toISOString(), expiresAt
  );

  res.status(201).json({ id, key, label, expiresAt });
});

app.post("/auth/validate", (req, res) => {
  const { key } = req.body || {};
  if (typeof key !== "string")
    return res.status(400).json({ valid: false });

  const row = db.prepare(
    "SELECT * FROM keys WHERE key_hash = ?"
  ).get(hashKey(key));

  if (!row || row.revoked)
    return res.json({ valid: false });

  if (row.expires_at && Date.now() >= Date.parse(row.expires_at))
    return res.json({ valid: false, reason: "expired" });

  res.json({ valid: true, expiresAt: row.expires_at });
});

app.get("/admin/keys", admin, (req, res) => {
  const keys = db.prepare(
    "SELECT id,label,created_at,expires_at,revoked FROM keys"
  ).all();
  res.json({ keys });
});

app.delete("/admin/keys/:id", admin, (req, res) => {
  const result = db.prepare(
    "UPDATE keys SET revoked=1 WHERE id=?"
  ).run(req.params.id);

  res.json({ revoked: result.changes > 0 });
});

app.listen(PORT, () =>
  console.log("Frost API online na porta " + PORT)
);
