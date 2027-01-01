const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const zlib = require("zlib");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const QRCode = require("qrcode");

const app = express();

app.set("trust proxy", 1);
app.use(helmet());
app.use(cors());
app.use(express.json({ limit: "25mb" }));
app.use(rateLimit({ windowMs: 60000, limit: 120 }));

const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
const BACKUP_TOKEN = process.env.BACKUP_TOKEN || ADMIN_TOKEN;
const SESSION_SECRET = process.env.SESSION_SECRET;
const MERCADOPAGO_ACCESS_TOKEN = String(process.env.MERCADOPAGO_ACCESS_TOKEN || "").trim();
const MERCADOPAGO_WEBHOOK_SECRET = String(process.env.MERCADOPAGO_WEBHOOK_SECRET || "").trim();
const mercadoPagoReady = Boolean(MERCADOPAGO_ACCESS_TOKEN && MERCADOPAGO_WEBHOOK_SECRET);
const OWNER_USERNAME = process.env.OWNER_USERNAME;
const OWNER_PASSWORD = process.env.OWNER_PASSWORD;
const DB_PATH = process.env.DB_PATH || "./keys.db";

if (!ADMIN_TOKEN || !SESSION_SECRET || !OWNER_USERNAME || !OWNER_PASSWORD) {
  console.error("Configure as variáveis de ambiente no Render.");
  process.exit(1);
}

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

const BACKUP_TABLES = ["users", "keys", "payments", "settings", "credit_orders", "credit_ledger", "support_threads", "support_messages"];
const BACKUP_SECRET = process.env.BACKUP_ENCRYPTION_SECRET || process.env.KEY_ENCRYPTION_SECRET || SESSION_SECRET;
function encryptBackup(snapshot) {
  const compressed = zlib.gzipSync(Buffer.from(JSON.stringify(snapshot), "utf8"));
  const key = crypto.createHash("sha256").update(String(BACKUP_SECRET)).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
  return {
    format: "equip-generation-encrypted-backup",
    version: 1,
    createdAt: snapshot.createdAt,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: ciphertext.toString("base64")
  };
}
function decryptBackup(backup) {
  if (!backup || backup.format !== "equip-generation-encrypted-backup" || backup.version !== 1) {
    throw new Error("Formato de backup não reconhecido.");
  }
  const key = crypto.createHash("sha256").update(String(BACKUP_SECRET)).digest();
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(backup.iv, "base64"));
  decipher.setAuthTag(Buffer.from(backup.tag, "base64"));
  const compressed = Buffer.concat([decipher.update(Buffer.from(backup.data, "base64")), decipher.final()]);
  const snapshot = JSON.parse(zlib.gunzipSync(compressed).toString("utf8"));
  if (snapshot.format !== "equip-generation-db-snapshot" || snapshot.version !== 1 || !snapshot.tables) {
    throw new Error("Conteúdo do backup inválido.");
  }
  for (const table of BACKUP_TABLES) {
    if (!Array.isArray(snapshot.tables[table])) {
      if (table === "support_threads" || table === "support_messages") snapshot.tables[table] = [];
      else throw new Error(`O backup não contém a tabela ${table}.`);
    }
  }
  return snapshot;
}
function backupAuth(req, res, next) {
  if (!BACKUP_TOKEN || req.get("authorization") !== `Bearer ${BACKUP_TOKEN}`) {
    return res.status(401).json({ error: "Acesso de backup não autorizado." });
  }
  next();
}
function createDatabaseSnapshot() {
  const tables = Object.fromEntries(BACKUP_TABLES.map(name => [name, db.prepare(`SELECT * FROM ${name}`).all()]));
  return { format: "equip-generation-db-snapshot", version: 1, createdAt: new Date().toISOString(), tables };
}
function restoreDatabaseSnapshot(snapshot) {
  const insertOrder = ["users", "keys", "payments", "settings", "credit_orders", "credit_ledger", "support_threads", "support_messages"];
  const deleteOrder = [...insertOrder].reverse();
  const restore = db.transaction(() => {
    for (const table of deleteOrder) db.prepare(`DELETE FROM ${table}`).run();
    for (const table of insertOrder) {
      const columns = db.prepare(`PRAGMA table_info(${table})`).all().map(column => column.name);
      for (const row of snapshot.tables[table]) {
        const rowColumns = columns.filter(column => Object.prototype.hasOwnProperty.call(row, column));
        if (!rowColumns.length) continue;
        const sql = `INSERT INTO ${table} (${rowColumns.map(column => `\"${column}\"`).join(",")}) VALUES (${rowColumns.map(() => "?").join(",")})`;
        db.prepare(sql).run(...rowColumns.map(column => row[column]));
      }
    }
  });
  restore();
}

db.exec(`
CREATE TABLE IF NOT EXISTS keys (
  id TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL UNIQUE,
  label TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  device_hash TEXT,
  device_name TEXT,
  app_id TEXT,
  application_id TEXT,
  duration_ms INTEGER
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  key_limit INTEGER,
  access_until TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  amount REAL,
  renewal_days INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS settings (
  name TEXT PRIMARY KEY,
  value TEXT
);
CREATE TABLE IF NOT EXISTS credit_orders (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, quantity INTEGER NOT NULL,
  unit_price_cents INTEGER NOT NULL, total_cents INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL,
  pix_txid TEXT, pix_payload TEXT, payment_provider TEXT, provider_order_id TEXT, provider_payment_id TEXT, provider_status_detail TEXT,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS credit_ledger (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, delta INTEGER NOT NULL,
  reason TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS support_threads (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS support_messages (
  id TEXT PRIMARY KEY,
  thread_id TEXT NOT NULL,
  sender_role TEXT NOT NULL,
  sender_name TEXT NOT NULL,
  message TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY(thread_id) REFERENCES support_threads(id)
);
`);

const ENC_SECRET = process.env.KEY_ENCRYPTION_SECRET || SESSION_SECRET;
try { db.exec("ALTER TABLE keys ADD COLUMN device_hash TEXT"); } catch {}
try { db.exec("ALTER TABLE keys ADD COLUMN app_id TEXT"); } catch {}
try { db.exec("ALTER TABLE keys ADD COLUMN application_id TEXT"); } catch {}
try { db.exec("ALTER TABLE keys ADD COLUMN device_name TEXT"); } catch {}
try { db.exec("ALTER TABLE keys ADD COLUMN duration_ms INTEGER"); } catch {}
const DEFAULT_KEY_PRODUCTS = [
  { id: "1h", label: "1 hora", hours: 1, days: null, unlimited: false, credits: 2, enabled: true },
  { id: "5h", label: "5 horas", hours: 5, days: null, unlimited: false, credits: 4, enabled: true },
  { id: "10h", label: "10 horas", hours: 10, days: null, unlimited: false, credits: 8, enabled: true },
  { id: "1d", label: "1 dia", hours: null, days: 1, unlimited: false, credits: 16, enabled: true },
  { id: "5d", label: "5 dias", hours: null, days: 5, unlimited: false, credits: 32, enabled: true },
  { id: "15d", label: "15 dias", hours: null, days: 15, unlimited: false, credits: 64, enabled: true },
  { id: "30d", label: "30 dias", hours: null, days: 30, unlimited: false, credits: 128, enabled: true },
  { id: "forever", label: "Permanente", hours: null, days: null, unlimited: true, credits: 256, enabled: true }
];
const DEFAULT_APPLICATIONS = [{ name: "Internal", applicationId: "", enabled: true }, { name: "Basic", applicationId: "", enabled: true }];
function normalizeApplicationNames(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 30) throw new Error("Cadastre de 1 a 30 aplicativos.");
  const apps = input.map(item => ({
    name: String(typeof item === "string" ? item : item?.name || "").trim().slice(0, 60),
    applicationId: String(typeof item === "string" ? "" : item?.applicationId || item?.application_id || "").trim().slice(0, 160),
    enabled: typeof item === "string" ? true : item?.enabled !== false
  }));
  if (apps.some(app => !app.name) || new Set(apps.map(app => app.name.toLowerCase())).size !== apps.length) throw new Error("Informe nomes visuais únicos para os aplicativos.");
  if (apps.some(app => app.applicationId && !/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/.test(app.applicationId))) throw new Error("O application_id deve ser um package ID Android válido, por exemplo com.rdzin.fakelag.");
  if (!apps.some(app => app.enabled)) throw new Error("Deixe pelo menos um APK disponível.");
  return apps;
}
function requireConfiguredApplicationIds(apps) {
  if (apps.some(app => app.enabled && !app.applicationId)) throw new Error("Preencha o application_id de cada APK disponível. Exemplo: com.rdzin.fakelag. O nome visual não substitui o package ID.");
  const ids = apps.filter(app => app.applicationId).map(app => app.applicationId.toLowerCase());
  if (new Set(ids).size !== ids.length) throw new Error("Cada APK precisa ter um application_id único.");
  return apps;
}
function getApplications() {
  try {
    const saved = JSON.parse(setting("key_applications") || "null");
    if (Array.isArray(saved) && saved.length) return normalizeApplicationNames(saved);
  } catch {}
  return normalizeApplicationNames(DEFAULT_APPLICATIONS);
}
function getApplicationNames() { return getApplications().filter(app => app.enabled).map(app => app.name); }
function resetHwidCredits() {
  const creditCents = Math.max(1, Number(setting("key_price_cents") || 50));
  return Math.ceil(400 / creditCents);
}
function getKeyProducts() {
  try {
    const saved = JSON.parse(setting("key_products") || "null");
    if (Array.isArray(saved) && saved.length) return saved;
  } catch {}
  return DEFAULT_KEY_PRODUCTS;
}
function normalizeKeyProducts(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 300) throw new Error("Cadastre de 1 a 300 opções de key.");
  const ids = new Set();
  const products = input.map((item, index) => {
    const id = String(item?.id || `key-${index + 1}`).trim();
    const label = String(item?.label || "").trim().slice(0, 40);
    const hours = item?.hours === null || item?.hours === "" ? null : Number(item.hours);
    const days = item?.days === null || item?.days === "" ? null : Number(item.days);
    const unlimited = item?.unlimited === true;
    const credits = Number(item?.credits);
    if (!/^[a-zA-Z0-9_-]{1,32}$/.test(id) || ids.has(id)) throw new Error("Cada opção precisa ter um identificador único.");
    ids.add(id);
    if (!label) throw new Error("Informe o nome de todas as opções de key.");
    if (unlimited ? (hours !== null || days !== null) : !((Number.isInteger(hours) && hours >= 1 && hours <= 87600 && days === null) || (Number.isInteger(days) && days >= 1 && days <= 3650 && hours === null))) throw new Error(`Validade inválida na opção ${label}.`);
    if (!Number.isInteger(credits) || credits < 1 || credits > 100000) throw new Error(`O custo em créditos de ${label} precisa ser de 1 a 100.000.`);
    const applicationId = String(item?.applicationId || item?.application_id || "").trim().slice(0, 160);
    if (applicationId && !/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/.test(applicationId)) throw new Error(`application_id inválido na opção ${label}.`);
    return { id, label, hours: unlimited ? null : hours, days: unlimited ? null : days, unlimited, credits, enabled: item?.enabled !== false, ...(applicationId ? { applicationId } : {}) };
  });
  if (!products.some(product => product.enabled)) throw new Error("Deixe pelo menos uma opção de key ativa.");
  return products;
}
function encryptKey(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', crypto.createHash('sha256').update(ENC_SECRET).digest(), iv);
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  return [iv.toString('base64'), cipher.getAuthTag().toString('base64'), encrypted.toString('base64')].join('.');
}
function decryptKey(value) {
  if (!value) return null;
  const [iv, tag, data] = value.split('.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', crypto.createHash('sha256').update(ENC_SECRET).digest(), Buffer.from(iv, 'base64'));
  decipher.setAuthTag(Buffer.from(tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]).toString('utf8');
}
try { db.exec('ALTER TABLE keys ADD COLUMN key_encrypted TEXT'); } catch {}
try { db.exec('ALTER TABLE users ADD COLUMN credits INTEGER NOT NULL DEFAULT 0'); } catch {}
try { db.exec('ALTER TABLE users ADD COLUMN credits_unlimited INTEGER NOT NULL DEFAULT 0'); } catch {}
try { db.exec('ALTER TABLE users ADD COLUMN custom_key_access INTEGER NOT NULL DEFAULT 0'); } catch {}
try { db.exec('ALTER TABLE credit_orders ADD COLUMN pix_txid TEXT'); } catch {}
try { db.exec('ALTER TABLE credit_orders ADD COLUMN pix_payload TEXT'); } catch {}
try { db.exec('ALTER TABLE credit_orders ADD COLUMN payment_provider TEXT'); } catch {}
try { db.exec('ALTER TABLE credit_orders ADD COLUMN provider_order_id TEXT'); } catch {}
try { db.exec('ALTER TABLE credit_orders ADD COLUMN provider_payment_id TEXT'); } catch {}
try { db.exec('ALTER TABLE credit_orders ADD COLUMN provider_status_detail TEXT'); } catch {}
const setting = name => db.prepare('SELECT value FROM settings WHERE name=?').get(name)?.value;
const saveSetting = (name, value) => db.prepare(`INSERT INTO settings(name,value) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value`).run(name, String(value));

function emvField(id, value) {
  const text = String(value);
  if (Buffer.byteLength(text, "utf8") > 99) throw new Error("Campo Pix longo demais.");
  return id + String(Buffer.byteLength(text, "utf8")).padStart(2, "0") + text;
}
function crc16Pix(value) {
  let crc = 0xffff;
  for (const byte of Buffer.from(value, "utf8")) {
    crc ^= byte << 8;
    for (let bit = 0; bit < 8; bit++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc.toString(16).toUpperCase().padStart(4, "0");
}
function cleanPixText(value, maxLength) {
  return String(value || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toUpperCase().replace(/[^A-Z0-9 .'-]/g, " ").replace(/\s+/g, " ").trim().slice(0, maxLength);
}
function buildCreditPixPayload({ pixKey, amountCents, txid, recipientName, city }) {
  if (!pixKey) throw new Error("Cadastre a chave Pix no painel do dono.");
  const name = cleanPixText(recipientName, 25), merchantCity = cleanPixText(city, 15);
  if (!name || !merchantCity) throw new Error("Preencha o nome do recebedor e a cidade na configuração Pix.");
  const amount = (Number(amountCents) / 100).toFixed(2);
  let payload = emvField("00", "01")
    + emvField("26", emvField("00", "br.gov.bcb.pix") + emvField("01", pixKey))
    + emvField("52", "0000")
    + emvField("53", "986")
    + emvField("54", amount)
    + emvField("58", "BR")
    + emvField("59", name)
    + emvField("60", merchantCity)
    + emvField("62", emvField("05", txid))
    + "6304";
  payload += crc16Pix(payload);
  return payload;
}

app.get("/backup/status", backupAuth, (req, res) => {
  const counts = Object.fromEntries(BACKUP_TABLES.map(name => [name, Number(db.prepare(`SELECT COUNT(*) AS count FROM ${name}`).get().count)]));
  res.json({ empty: counts.users === 0 && counts.keys === 0, counts });
});

app.get("/backup/export", backupAuth, (req, res) => {
  try {
    const snapshot = createDatabaseSnapshot();
    return res.json({ backup: encryptBackup(snapshot), counts: Object.fromEntries(BACKUP_TABLES.map(name => [name, snapshot.tables[name].length])) });
  } catch (error) {
    console.error("Falha ao criar cópia de segurança:", error.message);
    return res.status(500).json({ error: "Não consegui preparar o backup do gerador." });
  }
});

app.post("/backup/restore", backupAuth, (req, res) => {
  try {
    const snapshot = decryptBackup(req.body?.backup);
    const counts = Object.fromEntries(BACKUP_TABLES.map(name => [name, snapshot.tables[name].length]));
    const currentUsers = Number(db.prepare("SELECT COUNT(*) AS count FROM users").get().count);
    const currentKeys = Number(db.prepare("SELECT COUNT(*) AS count FROM keys").get().count);
    if ((currentUsers || currentKeys) && req.body?.force !== true) {
      return res.status(409).json({ error: "O banco ainda contém dados. A restauração automática só ocorre quando o banco está vazio." });
    }
    restoreDatabaseSnapshot(snapshot);
    return res.json({ restored: true, createdAt: snapshot.createdAt, counts });
  } catch (error) {
    console.error("Falha ao restaurar cópia de segurança:", error.message);
    return res.status(400).json({ error: `Não consegui restaurar o backup: ${String(error.message || error).slice(0, 200)}` });
  }
});

const hashKey = key =>
  crypto.createHash("sha256").update(key).digest("hex");

function createKey(label, expiresAt = null, userId = null, appId = null, durationMs = null, applicationId = null) {
  const key =
    "PHZINNN-" + crypto.randomBytes(18).toString("hex").toUpperCase();

  const id = crypto.randomUUID();

  db.prepare(`
    INSERT INTO keys
    (id, key_hash, label, created_at, expires_at, key_encrypted, app_id, duration_ms, application_id)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    hashKey(key),
    label || "",
    new Date().toISOString(),
    expiresAt,
    encryptKey(key),
    appId,
    durationMs,
    applicationId
  );

  return { id, key, label, expiresAt };
}

function authenticate(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");

  if (!token) {
    return res.status(401).json({ error: "Faça login primeiro." });
  }

  try {
    req.user = jwt.verify(token, SESSION_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Sessão inválida ou expirada." });
  }
}

function ownerOnly(req, res, next) {
  if (req.user.role !== "owner") {
    return res.status(403).json({ error: "Acesso permitido somente ao dono." });
  }

  next();
}

function resellerOnly(req, res, next) {
  if (req.user.role !== "reseller") {
    return res.status(403).json({ error: "Acesso permitido somente a revendedores." });
  }

  const user = db.prepare("SELECT * FROM users WHERE id = ?")
    .get(req.user.id);

  if (!user || !user.active) {
    return res.status(403).json({ error: "Conta desativada." });
  }

  req.reseller = user;
  next();
}

function checkAccess(req, res, next) {
  const user = req.reseller;

  if (user.access_until && Date.now() >= Date.parse(user.access_until)) {
    return res.status(403).json({
      error: "Seu acesso expirou.",
      code: "ACCESS_EXPIRED"
    });
  }

  next();
}

function generateToken(payload) {
  return jwt.sign(payload, SESSION_SECRET, {
    expiresIn: "30d"
  });
}

// HEALTH

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "EQUIP GENERATION API"
  });
});

// CADASTRO PUBLICO DE REVENDEDORES (contas começam com zero créditos)
app.post("/auth/register", async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (typeof username !== "string" || !/^[a-zA-Z0-9_-]{3,30}$/.test(username.trim())) {
      return res.status(400).json({ error: "O usuário deve ter de 3 a 30 caracteres (letras, números, _ ou -)." });
    }
    if (typeof password !== "string" || password.length < 8 || password.length > 100) {
      return res.status(400).json({ error: "A senha deve ter entre 8 e 100 caracteres." });
    }
    const cleanUsername = username.trim();
    if (cleanUsername.toLowerCase() === OWNER_USERNAME.toLowerCase()) {
      return res.status(409).json({ error: "Esse usuário não está disponível." });
    }
    const passwordHash = await bcrypt.hash(password, 12);
    const id = crypto.randomUUID();
    db.prepare(`INSERT INTO users (id, username, password_hash, key_limit, access_until, active, created_at, credits, credits_unlimited) VALUES (?, ?, ?, NULL, NULL, 1, ?, 0, 0)`)
      .run(id, cleanUsername, passwordHash, new Date().toISOString());
    return res.status(201).json({ success: true, message: "Conta criada! Entre e compre créditos para gerar Keys.", username: cleanUsername });
  } catch (error) {
    if (String(error.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({ error: "Esse usuário já existe." });
    console.error(error);
    return res.status(500).json({ error: "Não foi possível criar a conta." });
  }
});

// LOGIN

app.post("/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body || {};

    if (!username || !password) {
      return res.status(400).json({ error: "Informe usuário e senha." });
    }

    // LOGIN DO DONO

    if (
      username === OWNER_USERNAME &&
      password === OWNER_PASSWORD
    ) {
      const token = generateToken({
        id: "owner",
        username: OWNER_USERNAME,
        role: "owner"
      });

      return res.json({
        token,
        role: "owner",
        username: OWNER_USERNAME
      });
    }

    // LOGIN DO REVENDEDOR

    const user = db.prepare(
      "SELECT * FROM users WHERE username = ?"
    ).get(username);

    if (!user) {
      return res.status(401).json({ error: "Usuário ou senha incorretos." });
    }

    const validPassword = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!validPassword) {
      return res.status(401).json({ error: "Usuário ou senha incorretos." });
    }

    // Conta bloqueada: cria uma cobrança pendente e mostra os dados Pix.
    if (!user.active) {
      let payment = db.prepare(`SELECT * FROM payments WHERE user_id = ? AND status = 'pending' ORDER BY created_at DESC LIMIT 1`).get(user.id);
      if (!payment) {
        const paymentId = crypto.randomUUID();
        db.prepare(`INSERT INTO payments (id, user_id, amount, renewal_days, created_at) VALUES (?, ?, ?, ?, ?)`).run(
          paymentId, user.id, null, 30, new Date().toISOString()
        );
        payment = db.prepare('SELECT * FROM payments WHERE id = ?').get(paymentId);
      }
      return res.status(403).json({
        code: "ACCOUNT_BLOCKED",
        error: "Sua conta está bloqueada. Faça o pagamento Pix para solicitar a liberação.",
        username: user.username,
        paymentId: payment.id,
        renewalDays: payment.renewal_days,
        pix: {
          pixCopyPaste: setting('pix_copy_paste') || '',
          pixRecipientName: setting('pix_recipient_name') || '',
          pixCity: setting('pix_city') || ''
        }
      });
    }

    const token = generateToken({
      id: user.id,
      username: user.username,
      role: "reseller"
    });

    res.json({
      token,
      role: "reseller",
      username: user.username
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Erro ao realizar login." });
  }
});

// DONO - CRIAR REVENDEDOR

app.post("/owner/resellers", authenticate, ownerOnly, async (req, res) => {
  try {
    const {
      username,
      password,
      limit = 10,
      unlimited = false,
      accessDays = null
    } = req.body || {};

    if (
      typeof username !== "string" ||
      !/^[a-zA-Z0-9_-]{3,30}$/.test(username)
    ) {
      return res.status(400).json({
        error: "Usuário deve ter de 3 a 30 caracteres."
      });
    }

    if (typeof password !== "string" || password.length < 8) {
      return res.status(400).json({
        error: "A senha deve ter pelo menos 8 caracteres."
      });
    }

    const keyLimit = unlimited ? null : Number(limit);

    if (
      !unlimited &&
      (!Number.isInteger(keyLimit) || keyLimit < 1 || keyLimit > 100000)
    ) {
      return res.status(400).json({ error: "Limite inválido." });
    }

    let accessUntil = null;

    if (accessDays !== null) {
      const days = Number(accessDays);

      if (!Number.isInteger(days) || days < 1 || days > 3650) {
        return res.status(400).json({ error: "Prazo inválido." });
      }

      accessUntil = new Date(
        Date.now() + days * 86400000
      ).toISOString();
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const id = crypto.randomUUID();

    db.prepare(`
      INSERT INTO users
      (id, username, password_hash, key_limit, access_until, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      id,
      username,
      passwordHash,
      keyLimit,
      accessUntil,
      new Date().toISOString()
    );

    res.status(201).json({
      success: true,
      reseller: {
        id,
        username,
        limit: keyLimit,
        unlimited: keyLimit === null,
        accessUntil
      }
    });

  } catch (error) {
    if (String(error.code).includes("SQLITE_CONSTRAINT")) {
      return res.status(409).json({ error: "Esse usuário já existe." });
    }

    console.error(error);
    res.status(500).json({ error: "Erro ao criar revendedor." });
  }
});

// DONO - LISTAR REVENDEDORES

app.get("/owner/resellers", authenticate, ownerOnly, (req, res) => {
  const users = db.prepare(`
    SELECT
      id, username, key_limit, access_until,
      active, created_at, credits, credits_unlimited, custom_key_access
    FROM users
    ORDER BY created_at DESC
  `).all();

  const result = users.map(user => {
    const generated = db.prepare(`
      SELECT COUNT(*) AS total
      FROM keys
      WHERE label LIKE ?
    `).get(`reseller:${user.id}:%`);

    return {
      ...user,
      creditsUnlimited: !!user.credits_unlimited,
      customKeyAccess: !!user.custom_key_access,
      generated: generated.total,
      unlimited: user.key_limit === null
    };
  });

  res.json({ resellers: result });
});

// DONO - EDITAR REVENDEDOR

app.patch("/owner/resellers/:id", authenticate, ownerOnly, (req, res) => {
  const user = db.prepare(
    "SELECT * FROM users WHERE id = ?"
  ).get(req.params.id);

  if (!user) {
    return res.status(404).json({ error: "Revendedor não encontrado." });
  }

  const { limit, unlimited, accessDays, active, customKeyAccess } = req.body || {};

  if (limit !== undefined || unlimited !== undefined) {
    const newLimit = unlimited ? null : Number(limit);

    if (
      newLimit !== null &&
      (!Number.isInteger(newLimit) || newLimit < 1 || newLimit > 100000)
    ) {
      return res.status(400).json({ error: "Limite inválido." });
    }

    db.prepare(
      "UPDATE users SET key_limit = ? WHERE id = ?"
    ).run(newLimit, user.id);
  }

  if (accessDays !== undefined) {
    let accessUntil = null;

    if (accessDays !== null) {
      const days = Number(accessDays);

      if (!Number.isInteger(days) || days < 1 || days > 3650) {
        return res.status(400).json({ error: "Prazo inválido." });
      }

      accessUntil = new Date(
        Date.now() + days * 86400000
      ).toISOString();
    }

    db.prepare(
      "UPDATE users SET access_until = ? WHERE id = ?"
    ).run(accessUntil, user.id);
  }

  if (active !== undefined) {
    db.prepare(
      "UPDATE users SET active = ? WHERE id = ?"
    ).run(active ? 1 : 0, user.id);
  }

  if (customKeyAccess !== undefined) {
    if (typeof customKeyAccess !== "boolean") return res.status(400).json({ error: "Informe customKeyAccess como true ou false." });
    db.prepare("UPDATE users SET custom_key_access=? WHERE id=?").run(customKeyAccess ? 1 : 0, user.id);
  }

  res.json({ success: true });
});

// DONO - REMOVER REVENDEDOR

app.delete("/owner/resellers/:id", authenticate, ownerOnly, (req, res) => {
  const result = db.prepare(
    "DELETE FROM users WHERE id = ?"
  ).run(req.params.id);

  res.json({ removed: result.changes > 0 });
});

// REVENDEDOR - INFORMAÇÕES DA CONTA

app.get("/reseller/me", authenticate, resellerOnly, (req, res) => {
  const user = req.reseller;

  const generated = db.prepare(`
    SELECT COUNT(*) AS total
    FROM keys
    WHERE label LIKE ?
  `).get(`reseller:${user.id}:%`);

  res.json({
    username: user.username,
    limit: user.key_limit,
    unlimited: user.key_limit === null,
    generated: generated.total,
    remaining: user.key_limit === null
      ? null
      : Math.max(0, user.key_limit - generated.total),
    accessUntil: user.access_until,
    active: !!user.active,
    credits: user.credits || 0,
    creditsUnlimited: !!user.credits_unlimited,
    customKeyAccess: !!user.custom_key_access,
    keyPriceCents: Number(setting("key_price_cents") || 50),
    renewalCostCredits: Number(setting("renewal_cost_credits") || 4),
    resetHwidCostCredits: resetHwidCredits(),
    keyProducts: getKeyProducts().filter(product => product.enabled),
    applications: getApplications()
  });
});

app.get("/reseller/support", authenticate, resellerOnly, (req, res) => {
  let thread = db.prepare("SELECT * FROM support_threads WHERE user_id = ? AND status = 'open' ORDER BY updated_at DESC LIMIT 1").get(req.reseller.id);
  if (!thread) {
    const id = crypto.randomUUID(), now = new Date().toISOString();
    db.prepare("INSERT INTO support_threads(id,user_id,status,created_at,updated_at) VALUES(?,?,'open',?,?)").run(id, req.reseller.id, now, now);
    thread = db.prepare("SELECT * FROM support_threads WHERE id = ?").get(id);
  }
  thread = db.prepare("SELECT t.*,u.username FROM support_threads t JOIN users u ON u.id=t.user_id WHERE t.id=? AND t.user_id=?").get(thread.id, req.reseller.id);
  const messages = db.prepare("SELECT id,sender_role,sender_name,message,created_at FROM support_messages WHERE thread_id = ? ORDER BY created_at").all(thread.id);
  res.json({ thread, messages });
});
app.post("/reseller/support/messages", authenticate, resellerOnly, (req, res) => {
  const message = String(req.body?.message || "").trim();
  if (!message || message.length > 2000) return res.status(400).json({ error: "Escreva uma mensagem de até 2.000 caracteres." });
  let thread = db.prepare("SELECT * FROM support_threads WHERE user_id = ? AND status = 'open' ORDER BY updated_at DESC LIMIT 1").get(req.reseller.id);
  if (!thread) {
    const id = crypto.randomUUID(), now = new Date().toISOString();
    db.prepare("INSERT INTO support_threads(id,user_id,status,created_at,updated_at) VALUES(?,?,'open',?,?)").run(id, req.reseller.id, now, now);
    thread = db.prepare("SELECT * FROM support_threads WHERE id = ?").get(id);
  }
  const id = crypto.randomUUID(), createdAt = new Date().toISOString();
  db.prepare("INSERT INTO support_messages(id,thread_id,sender_role,sender_name,message,created_at) VALUES(?,?, 'reseller', ?, ?, ?)").run(id, thread.id, req.reseller.username, message, createdAt);
  db.prepare("UPDATE support_threads SET updated_at = ? WHERE id = ?").run(createdAt, thread.id);
  res.status(201).json({ id, threadId: thread.id, senderRole: "reseller", senderName: req.reseller.username, message, createdAt });
});
app.patch("/reseller/support/messages/:id", authenticate, resellerOnly, (req, res) => {
  const message = String(req.body?.message || "").trim();
  if (!message || message.length > 2000) return res.status(400).json({ error: "Escreva uma mensagem de até 2.000 caracteres." });
  const row = db.prepare("SELECT m.id,m.thread_id FROM support_messages m JOIN support_threads t ON t.id=m.thread_id WHERE m.id=? AND t.user_id=? AND t.status='open' AND m.sender_role='reseller'").get(req.params.id, req.reseller.id);
  if (!row) return res.status(404).json({ error: "Mensagem sua não encontrada nesta conversa." });
  const updatedAt = new Date().toISOString();
  db.prepare("UPDATE support_messages SET message=? WHERE id=?").run(message, row.id);
  db.prepare("UPDATE support_threads SET updated_at=? WHERE id=?").run(updatedAt, row.thread_id);
  res.json({ success: true, id: row.id, message, updatedAt });
});
app.delete("/reseller/support/messages/:id", authenticate, resellerOnly, (req, res) => {
  const row = db.prepare("SELECT m.id,m.thread_id FROM support_messages m JOIN support_threads t ON t.id=m.thread_id WHERE m.id=? AND t.user_id=? AND t.status='open' AND m.sender_role='reseller'").get(req.params.id, req.reseller.id);
  if (!row) return res.status(404).json({ error: "Mensagem sua não encontrada nesta conversa." });
  db.prepare("DELETE FROM support_messages WHERE id=?").run(row.id);
  db.prepare("UPDATE support_threads SET updated_at=? WHERE id=?").run(new Date().toISOString(), row.thread_id);
  res.json({ success: true });
});

app.get("/owner/support", authenticate, ownerOnly, (req, res) => {
  const threads = db.prepare(`SELECT t.id,t.user_id,t.status,t.created_at,t.updated_at,u.username,
    (SELECT message FROM support_messages m WHERE m.thread_id=t.id ORDER BY m.created_at DESC LIMIT 1) AS last_message
    FROM support_threads t JOIN users u ON u.id=t.user_id WHERE t.status='open' ORDER BY t.updated_at DESC`).all();
  res.json({ threads });
});
app.get("/owner/support/:id/messages", authenticate, ownerOnly, (req, res) => {
  const thread = db.prepare("SELECT t.*,u.username FROM support_threads t JOIN users u ON u.id=t.user_id WHERE t.id=? AND t.status='open'").get(req.params.id);
  if (!thread) return res.status(404).json({ error: "Conversa não encontrada." });
  const messages = db.prepare("SELECT id,sender_role,sender_name,message,created_at FROM support_messages WHERE thread_id=? ORDER BY created_at").all(thread.id);
  res.json({ thread, messages });
});
app.post("/owner/support/:id/messages", authenticate, ownerOnly, (req, res) => {
  const message = String(req.body?.message || "").trim();
  if (!message || message.length > 2000) return res.status(400).json({ error: "Escreva uma mensagem de até 2.000 caracteres." });
  const thread = db.prepare("SELECT * FROM support_threads WHERE id=? AND status='open'").get(req.params.id);
  if (!thread) return res.status(404).json({ error: "Conversa não encontrada." });
  const id = crypto.randomUUID(), createdAt = new Date().toISOString();
  db.prepare("INSERT INTO support_messages(id,thread_id,sender_role,sender_name,message,created_at) VALUES(?,?,'owner',?,?,?)").run(id, thread.id, req.user.username, message, createdAt);
  db.prepare("UPDATE support_threads SET updated_at=? WHERE id=?").run(createdAt, thread.id);
  res.status(201).json({ id, threadId: thread.id, senderRole: "owner", senderName: req.user.username, message, createdAt });
});
app.patch("/owner/support/:id/messages/:messageId", authenticate, ownerOnly, (req, res) => {
  const message = String(req.body?.message || "").trim();
  if (!message || message.length > 2000) return res.status(400).json({ error: "Escreva uma mensagem de até 2.000 caracteres." });
  const row = db.prepare("SELECT m.id,m.thread_id FROM support_messages m JOIN support_threads t ON t.id=m.thread_id WHERE m.id=? AND m.thread_id=? AND t.status='open'").get(req.params.messageId, req.params.id);
  if (!row) return res.status(404).json({ error: "Mensagem não encontrada nesta conversa." });
  const updatedAt = new Date().toISOString();
  db.prepare("UPDATE support_messages SET message=? WHERE id=?").run(message, row.id);
  db.prepare("UPDATE support_threads SET updated_at=? WHERE id=?").run(updatedAt, row.thread_id);
  res.json({ success: true, id: row.id, message, updatedAt });
});
app.delete("/owner/support/:id/messages/:messageId", authenticate, ownerOnly, (req, res) => {
  const row = db.prepare("SELECT m.id,m.thread_id FROM support_messages m JOIN support_threads t ON t.id=m.thread_id WHERE m.id=? AND m.thread_id=? AND t.status='open'").get(req.params.messageId, req.params.id);
  if (!row) return res.status(404).json({ error: "Mensagem não encontrada nesta conversa." });
  db.prepare("DELETE FROM support_messages WHERE id=?").run(row.id);
  db.prepare("UPDATE support_threads SET updated_at=? WHERE id=?").run(new Date().toISOString(), row.thread_id);
  res.json({ success: true });
});

// REVENDEDOR - GERAR KEY

app.post(
  "/reseller/keys",
  authenticate,
  resellerOnly,
  checkAccess,
  (req, res) => {
    const user = req.reseller;

    const generated = db.prepare(`
      SELECT COUNT(*) AS total
      FROM keys
      WHERE label LIKE ?
    `).get(`reseller:${user.id}:%`);

    if (
      user.key_limit !== null &&
      generated.total >= user.key_limit
    ) {
      return res.status(403).json({
        error: "Você atingiu seu limite de geração.",
        code: "LIMIT_REACHED"
      });
    }

    const hasNewCustomDuration = req.body?.customDurationValue !== undefined && req.body?.customDurationValue !== null && req.body?.customDurationValue !== "";
    const isCustomDuration = hasNewCustomDuration || (req.body?.customDurationHours !== undefined && req.body?.customDurationHours !== null && req.body?.customDurationHours !== "");
    if (isCustomDuration && !user.custom_key_access) return res.status(403).json({ error: "Sua conta não tem permissão para gerar keys com duração personalizada." });
    let product = getKeyProducts().find(item => item.id === String(req.body?.productId || "") && item.enabled);
    if (!product && !isCustomDuration) return res.status(400).json({ error: "Essa opção de key não está disponível. Atualize o painel e escolha uma opção ativa." });
    const applicationId = String(req.body?.applicationId || "").trim();
    const registeredApp = getApplications().find(app => app.enabled && app.applicationId && app.applicationId.toLowerCase() === applicationId.toLowerCase());
    if (!registeredApp) return res.status(400).json({ error: "Escolha um APK disponível pelo application_id cadastrado." });
    let universalCustomKey = false, customDurationMs = null, customDurationLabel = "";
    if (isCustomDuration) {
      const unit = hasNewCustomDuration ? String(req.body.customDurationUnit || "") : "hours";
      const value = Number(hasNewCustomDuration ? req.body.customDurationValue : req.body.customDurationHours);
      const multipliers = { minutes: 60000, hours: 3600000, days: 86400000 }, labels = { minutes: "minuto(s)", hours: "hora(s)", days: "dia(s)" };
      if (!Number.isInteger(value) || value < 1 || !multipliers[unit] || value * multipliers[unit] > 3650 * 86400000) return res.status(400).json({ error: "Informe uma duração inteira válida entre 1 minuto e 3650 dias." });
      customDurationMs = value * multipliers[unit];
      customDurationLabel = `${value} ${labels[unit]}`;
      const customHours = customDurationMs / 3600000;
      const eligible = getKeyProducts().filter(item => item.enabled && (!item.applicationId || item.applicationId.toLowerCase() === registeredApp.applicationId.toLowerCase())).map(item => ({ item, hours: item.unlimited ? null : (item.hours ? Number(item.hours) : Number(item.days) * 24) })).filter(row => row.hours && row.hours >= customHours).sort((a, b) => a.hours - b.hours);
      const priceTier = eligible[0];
      if (!priceTier) return res.status(400).json({ error: "A duração personalizada ultrapassa a maior validade ativa configurada para este APK." });
      product = { ...priceTier.item, label: `Personalizada • ${customDurationLabel}`, hours: customHours, days: null, applicationId: "*", customDuration: true, priceTier: priceTier.item.label };
      universalCustomKey = true;
    }
    if (!universalCustomKey && product.applicationId && product.applicationId.toLowerCase() !== registeredApp.applicationId.toLowerCase()) return res.status(400).json({ error: "Essa opção de key foi configurada para outro APK." });
    const durationMs = universalCustomKey ? customDurationMs : (product.unlimited ? null : (product.hours ? product.hours * 3600000 : product.days * 86400000));
    // A duração de keys finitas começa somente na primeira ativação válida no APK.
    const expiresAt = null;
    const operation = db.transaction(() => {
      if (!user.credits_unlimited) {
        const debit = db.prepare('UPDATE users SET credits = credits - ? WHERE id = ? AND credits >= ?').run(product.credits, user.id, product.credits);
        if (!debit.changes) throw new Error('NO_CREDITS');
        db.prepare('INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)').run(crypto.randomUUID(), user.id, -product.credits, `Key ${product.label}`, new Date().toISOString());
      }
      const result = createKey(`reseller:${user.id}:${user.username}`, expiresAt, null, universalCustomKey ? "Todos os painéis" : registeredApp.name, durationMs, universalCustomKey ? "*" : registeredApp.applicationId);
      const balance = db.prepare('SELECT credits FROM users WHERE id=?').get(user.id)?.credits || 0;
      return { ...result, credits: user.credits_unlimited ? null : balance, creditsUnlimited: !!user.credits_unlimited, product, application: universalCustomKey ? "Todos os painéis" : registeredApp.name, applicationId: universalCustomKey ? "*" : registeredApp.applicationId, universal: universalCustomKey };
    });
    try {
      const result = operation();
      res.status(201).json(result);
    } catch (error) {
      if (error.message === 'NO_CREDITS') return res.status(403).json({ error: `Créditos insuficientes. Esta key consome ${product.credits} crédito(s).`, code: 'NO_CREDITS', requiredCredits: product.credits });
      throw error;
    }
  }
);

// REVENDEDOR - LISTAR SUAS KEYS

app.get(
  "/reseller/keys",
  authenticate,
  resellerOnly,
  (req, res) => {
    const keys = db.prepare(`
      SELECT id, label, created_at, expires_at, revoked, app_id, application_id, duration_ms
      FROM keys
      WHERE label LIKE ?
      ORDER BY created_at DESC
    `).all(`reseller:${req.reseller.id}:%`);

    res.json({ keys });
  }
);

app.post("/reseller/keys/renew", authenticate, resellerOnly, checkAccess, (req, res) => {
  const rawKey = typeof req.body?.key === "string" ? req.body.key.trim() : "";
  if (!rawKey) return res.status(400).json({ error: "Cole a key que deseja renovar." });
  const row = db.prepare("SELECT * FROM keys WHERE key_hash = ?").get(hashKey(rawKey));
  if (!row || row.revoked || !String(row.label || "").startsWith(`reseller:${req.reseller.id}:`)) {
    return res.status(404).json({ error: "Key não encontrada na sua conta." });
  }
  if (!row.expires_at && Number(row.duration_ms) > 0) return res.status(400).json({ error: "Esta key ainda não foi ativada. A validade começará quando ela for ativada no APK." });
  if (!row.expires_at) return res.status(400).json({ error: "Key permanente não precisa de renovação. Para trocar de aparelho, use Reset HWID." });
  let durationMs = Number(row.duration_ms) || (Date.parse(row.expires_at) - Date.parse(row.created_at));
  if (!Number.isSafeInteger(durationMs) || durationMs < 3600000 || durationMs > 315360000000) {
    return res.status(400).json({ error: "Não consegui identificar a validade original desta key." });
  }
  const renewalCost = 4;
  try {
    const result = db.transaction(() => {
      const current = db.prepare("SELECT expires_at, revoked FROM keys WHERE id = ?").get(row.id);
      if (!current || current.revoked) throw new Error("KEY_UNAVAILABLE");
      if (!req.reseller.credits_unlimited) {
        const debit = db.prepare("UPDATE users SET credits = credits - ? WHERE id = ? AND credits >= ?").run(renewalCost, req.reseller.id, renewalCost);
        if (!debit.changes) throw new Error("NO_CREDITS");
        db.prepare("INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)").run(crypto.randomUUID(), req.reseller.id, -renewalCost, "Renovação de key", new Date().toISOString());
      }
      const base = Math.max(Date.now(), Date.parse(current.expires_at));
      const expiresAt = new Date(base + durationMs).toISOString();
      db.prepare("UPDATE keys SET expires_at = ?, duration_ms = ? WHERE id = ?").run(expiresAt, durationMs, row.id);
      const credits = db.prepare("SELECT credits FROM users WHERE id = ?").get(req.reseller.id)?.credits || 0;
      return { expiresAt, credits: req.reseller.credits_unlimited ? null : credits, creditsUnlimited: !!req.reseller.credits_unlimited };
    })();
    res.json({ success: true, renewalCostCredits: req.reseller.credits_unlimited ? 0 : renewalCost, ...result });
  } catch (error) {
    if (error.message === "NO_CREDITS") return res.status(403).json({ error: `A renovação custa ${renewalCost} créditos.`, code: "NO_CREDITS" });
    if (error.message === "KEY_UNAVAILABLE") return res.status(404).json({ error: "Key revogada ou indisponível." });
    throw error;
  }
});

app.post("/reseller/keys/reset-hwid", authenticate, resellerOnly, checkAccess, (req, res) => {
  const rawKey = typeof req.body?.key === "string" ? req.body.key.trim() : "";
  if (!rawKey) return res.status(400).json({ error: "Cole a key cujo dispositivo deseja trocar." });
  const row = db.prepare("SELECT * FROM keys WHERE key_hash = ?").get(hashKey(rawKey));
  if (!row || row.revoked || !String(row.label || "").startsWith(`reseller:${req.reseller.id}:`)) {
    return res.status(404).json({ error: "Key não encontrada na sua conta." });
  }
  const recordedDuration = Number(row.duration_ms) || (row.expires_at ? Date.parse(row.expires_at) - Date.parse(row.created_at) : null);
  if (row.expires_at && (!Number.isFinite(recordedDuration) || recordedDuration <= 5 * 86400000)) {
    return res.status(400).json({ error: "Reset HWID só está disponível para keys com mais de 5 dias ou permanentes." });
  }
  if (!row.device_hash) return res.status(400).json({ error: "Esta key ainda não foi ativada em um dispositivo." });
  const resetCost = resetHwidCredits();
  try {
    const result = db.transaction(() => {
      if (!req.reseller.credits_unlimited) {
        const debit = db.prepare("UPDATE users SET credits = credits - ? WHERE id = ? AND credits >= ?").run(resetCost, req.reseller.id, resetCost);
        if (!debit.changes) throw new Error("NO_CREDITS");
        db.prepare("INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)").run(crypto.randomUUID(), req.reseller.id, -resetCost, "Reset HWID de key", new Date().toISOString());
      }
      db.prepare("UPDATE keys SET device_hash = NULL WHERE id = ?").run(row.id);
      const credits = db.prepare("SELECT credits FROM users WHERE id = ?").get(req.reseller.id)?.credits || 0;
      return { credits: req.reseller.credits_unlimited ? null : credits, creditsUnlimited: !!req.reseller.credits_unlimited };
    })();
    res.json({ success: true, resetHwidCostCredits: req.reseller.credits_unlimited ? 0 : resetCost, expiresAt: row.expires_at, ...result });
  } catch (error) {
    if (error.message === "NO_CREDITS") return res.status(403).json({ error: `O Reset HWID custa ${resetCost} créditos (equivalente a R$ 4,00).`, code: "NO_CREDITS" });
    throw error;
  }
});

// PIX - DONO CONFIGURA A CHAVE

app.get("/owner/pix", authenticate, ownerOnly, (req, res) => {
  res.json({
    pixKey: setting('pix_key') || '',
    pixCopyPaste: setting('pix_copy_paste') || '',
    pixRecipientName: setting('pix_recipient_name') || '',
    pixCity: setting('pix_city') || '',
    keyPriceCents: Number(setting('key_price_cents') || 50),
    renewalCostCredits: Number(setting('renewal_cost_credits') || 4),
    keyProducts: getKeyProducts(),
    applications: getApplications(),
    paymentProvider: mercadoPagoReady ? "mercadopago" : "manual",
    mercadoPagoConfigured: mercadoPagoReady
  });
});

app.put("/owner/pix", authenticate, ownerOnly, (req, res) => {
  const { pixKey, pixCopyPaste = '', pixQrImage = '', pixRecipientName = '', pixCity = '', keyPriceCents = 50, renewalCostCredits = 4, keyProducts, applications } = req.body || {};

  if (!mercadoPagoReady && (typeof pixKey !== "string" || pixKey.trim().length < 3)) {
    return res.status(400).json({ error: "Chave Pix inválida." });
  }

  const recipientName = cleanPixText(pixRecipientName, 25), city = cleanPixText(pixCity, 15);
  if (!mercadoPagoReady && (!recipientName || !city)) return res.status(400).json({ error: "Preencha o nome do recebedor e a cidade para gerar o QR Pix com valor." });
  if (!Number.isInteger(Number(keyPriceCents)) || Number(keyPriceCents) < 1 || Number(keyPriceCents) > 100000) return res.status(400).json({ error: 'Preço por Key inválido.' });
  if (!Number.isInteger(Number(renewalCostCredits)) || Number(renewalCostCredits) < 1 || Number(renewalCostCredits) > 100000) return res.status(400).json({ error: 'O custo da renovação deve ser de 1 a 100.000 créditos.' });
  if (pixQrImage && (!/^data:image\/(png|jpeg|webp);base64,/.test(pixQrImage) || pixQrImage.length > 1500000)) return res.status(400).json({ error: 'Imagem QR inválida ou muito grande.' });
  let products, appNames;
  try {
    products = keyProducts === undefined ? getKeyProducts() : normalizeKeyProducts(keyProducts);
    appNames = applications === undefined ? getApplications() : normalizeApplicationNames(applications);
  }
  catch (error) { return res.status(400).json({ error: error.message }); }
  try {
    const save = db.transaction(() => {
      saveSetting('pix_key', String(pixKey || '').trim());
      saveSetting('pix_copy_paste', String(pixCopyPaste).trim());
      saveSetting('pix_recipient_name', recipientName);
      saveSetting('pix_city', city);
      saveSetting('key_price_cents', Number(keyPriceCents));
      saveSetting('renewal_cost_credits', Number(renewalCostCredits));
      saveSetting('key_products', JSON.stringify(products));
      saveSetting('key_applications', JSON.stringify(appNames));
    });
    save();
    res.json({ success: true, keyProducts: products, applications: appNames });
  } catch (error) {
    console.error('Falha ao salvar configurações Pix e de keys:', error);
    res.status(500).json({ error: 'Não consegui salvar. Confira o banco de dados da API e tente novamente.' });
  }
});

app.put("/owner/applications", authenticate, ownerOnly, (req, res) => {
  try {
    const names = requireConfiguredApplicationIds(normalizeApplicationNames(req.body?.applications));
    saveSetting("key_applications", JSON.stringify(names));
    res.json({ success: true, applications: names });
  } catch (error) {
    res.status(400).json({ error: error.message || "Não consegui salvar os APKs." });
  }
});

app.get("/owner/key-catalog", authenticate, ownerOnly, (req, res) => {
  res.json({ keyProducts: getKeyProducts(), applications: getApplications() });
});
app.put("/owner/key-catalog", authenticate, ownerOnly, (req, res) => {
  try {
    const keyProducts = normalizeKeyProducts(req.body?.keyProducts);
    const applications = requireConfiguredApplicationIds(normalizeApplicationNames(req.body?.applications));
    const enabledIds = new Set(applications.filter(app => app.enabled).map(app => app.applicationId.toLowerCase()));
    if (keyProducts.some(product => product.enabled && product.applicationId && !enabledIds.has(product.applicationId.toLowerCase()))) return res.status(400).json({ error: "Há uma validade vinculada a um APK que está inativo ou não cadastrado." });
    const save = db.transaction(() => {
      saveSetting("key_products", JSON.stringify(keyProducts));
      saveSetting("key_applications", JSON.stringify(applications));
    });
    save();
    return res.json({ success: true, keyProducts, applications });
  } catch (error) {
    return res.status(400).json({ error: error.message || "Não consegui salvar o catálogo de keys e APKs." });
  }
});

// Configuração do catálogo pelo bot Discord. Usa o mesmo segredo privado do backup;
// o bot só publica este endpoint depois de validar que o usuário Discord é o dono.
app.get("/backup/key-catalog", backupAuth, (req, res) => {
  res.json({ applications: getApplications(), keyProducts: getKeyProducts() });
});
app.put("/backup/key-catalog", backupAuth, (req, res) => {
  try {
    const applications = requireConfiguredApplicationIds(normalizeApplicationNames(req.body?.applications));
    const keyProducts = normalizeKeyProducts(req.body?.keyProducts);
    const enabledIds = new Set(applications.filter(app => app.enabled).map(app => app.applicationId.toLowerCase()));
    if (keyProducts.some(product => product.enabled && product.applicationId && !enabledIds.has(product.applicationId.toLowerCase()))) {
      return res.status(400).json({ error: "Há uma opção de key vinculada a um APK que não está ativo no catálogo." });
    }
    const save = db.transaction(() => {
      saveSetting("key_applications", JSON.stringify(applications));
      saveSetting("key_products", JSON.stringify(keyProducts));
    });
    save();
    return res.json({ success: true, applications, keyProducts });
  } catch (error) {
    return res.status(400).json({ error: error.message || "Não consegui salvar o catálogo de keys." });
  }
});
app.post("/backup/keys/generate", backupAuth, (req, res) => {
  const legacyHours = req.body?.durationHours;
  const durationUnit = String(req.body?.durationUnit || (legacyHours !== undefined ? "hours" : ""));
  const durationValue = Number(req.body?.durationValue ?? legacyHours);
  const requesterId = String(req.body?.requesterId || "").replace(/[^0-9]/g, "").slice(0, 32);
  const multipliers = { minutes: 60000, hours: 3600000, days: 86400000 };
  const labels = { minutes: "minuto(s)", hours: "hora(s)", days: "dia(s)" };
  if (!Number.isInteger(durationValue) || durationValue < 1 || !multipliers[durationUnit] || durationValue * multipliers[durationUnit] > 3650 * 86400000) {
    return res.status(400).json({ error: "Informe uma validade inteira entre 1 minuto e 3650 dias." });
  }
  const durationMs = durationValue * multipliers[durationUnit];
  const result = createKey(`free-claim:${requesterId || "discord"}`, null, null, "Todos os painéis", durationMs, "*");
  return res.status(201).json({ ...result, application: "Todos os painéis", applicationId: "*", universal: true, durationValue, durationUnit, durationLabel: `${durationValue} ${labels[durationUnit]}`, generatedAt: new Date().toISOString() });
});

// PIX - VER CHAVE CADASTRADA

app.get("/pix", authenticate, (req, res) => {
  res.json({
    pixCopyPaste: setting('pix_copy_paste') || '',
    pixRecipientName: setting('pix_recipient_name') || '',
    pixCity: setting('pix_city') || '',
    keyPriceCents: Number(setting('key_price_cents') || 50)
  });
});

// REVENDEDOR - SOLICITAR PAGAMENTO

app.post(
  "/payments/request",
  authenticate,
  resellerOnly,
  (req, res) => {
    const { renewalDays = 30, amount = null } = req.body || {};

    const days = Number(renewalDays);

    if (!Number.isInteger(days) || days < 1 || days > 3650) {
      return res.status(400).json({ error: "Prazo de renovação inválido." });
    }

    if (
      amount !== null &&
      (!Number.isFinite(Number(amount)) || Number(amount) <= 0)
    ) {
      return res.status(400).json({ error: "Valor inválido." });
    }

    const id = crypto.randomUUID();

    db.prepare(`
      INSERT INTO payments
      (id, user_id, amount, renewal_days, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      id,
      req.reseller.id,
      amount === null ? null : Number(amount),
      days,
      new Date().toISOString()
    );

    res.status(201).json({
      success: true,
      paymentId: id,
      status: "pending"
    });
  }
);

// DONO - LISTAR PAGAMENTOS

app.get("/owner/payments", authenticate, ownerOnly, (req, res) => {
  const payments = db.prepare(`
    SELECT
      payments.*,
      users.username
    FROM payments
    JOIN users ON users.id = payments.user_id
    ORDER BY payments.created_at DESC
  `).all();

  res.json({ payments });
});

// DONO - APROVAR OU RECUSAR PAGAMENTO

app.patch(
  "/owner/payments/:id",
  authenticate,
  ownerOnly,
  (req, res) => {
    const { action } = req.body || {};

    if (!["approve", "reject"].includes(action)) {
      return res.status(400).json({ error: "Ação inválida." });
    }

    const payment = db.prepare(
      "SELECT * FROM payments WHERE id = ?"
    ).get(req.params.id);

    if (!payment || payment.status !== "pending") {
      return res.status(404).json({
        error: "Pagamento não encontrado ou já processado."
      });
    }

    if (action === "approve") {
      const user = db.prepare(
        "SELECT * FROM users WHERE id = ?"
      ).get(payment.user_id);

      if (!user) {
        return res.status(404).json({ error: "Revendedor não encontrado." });
      }

      const base = user.access_until &&
        Date.parse(user.access_until) > Date.now()
        ? Date.parse(user.access_until)
        : Date.now();

      const newDate = new Date(
        base + payment.renewal_days * 86400000
      ).toISOString();

      db.prepare(`
        UPDATE users
        SET access_until = ?, active = 1
        WHERE id = ?
      `).run(newDate, user.id);
    }

    db.prepare(
      "UPDATE payments SET status = ? WHERE id = ?"
    ).run(
      action === "approve" ? "approved" : "rejected",
      payment.id
    );

    res.json({ success: true });
  }
);

// COMPRA DE CRÉDITOS POR PIX. Com Mercado Pago configurado, o crédito é liberado pelo webhook verificado.
app.post('/credits/orders', authenticate, resellerOnly, async (req, res) => {
  const quantity = Number(req.body?.quantity);
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10000) return res.status(400).json({ error: 'Quantidade inválida.' });
  const unit = Number(setting('key_price_cents') || 50);
  const totalCents = quantity * unit;
  const payerEmail = String(req.body?.payerEmail || '').trim().toLowerCase();
  if (!mercadoPagoReady) return res.status(503).json({ error: 'A confirmação automática exige MERCADOPAGO_ACCESS_TOKEN e MERCADOPAGO_WEBHOOK_SECRET configurados no Render.' });
  if (mercadoPagoReady && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(payerEmail)) return res.status(400).json({ error: 'Informe um e-mail válido para criar a cobrança Pix.' });
  const id = crypto.randomUUID();
  const txid = crypto.randomBytes(12).toString('hex').toUpperCase();
  if (mercadoPagoReady) {
    db.prepare('INSERT INTO credit_orders(id,user_id,quantity,unit_price_cents,total_cents,created_at,pix_txid,status,payment_provider) VALUES(?,?,?,?,?,?,?,\'pending\',\'mercadopago\')').run(id, req.reseller.id, quantity, unit, totalCents, new Date().toISOString(), txid);
    try {
      const amount = (totalCents / 100).toFixed(2);
      const response = await fetch('https://api.mercadopago.com/v1/orders', {
        method: 'POST',
        headers: { Authorization: `Bearer ${MERCADOPAGO_ACCESS_TOKEN}`, 'Content-Type': 'application/json', Accept: 'application/json', 'X-Idempotency-Key': id },
        body: JSON.stringify({
          type: 'online', total_amount: amount, external_reference: id, processing_mode: 'automatic',
          transactions: { payments: [{ amount, payment_method: { id: 'pix', type: 'bank_transfer' } }] },
          payer: { email: payerEmail }
        }),
        signal: AbortSignal.timeout(25000)
      });
      const remote = await response.json().catch(() => ({}));
      if (!response.ok) {
        const details = String(remote.message || remote.error || `HTTP ${response.status}`).slice(0, 260);
        db.prepare("UPDATE credit_orders SET status='rejected',provider_status_detail=? WHERE id=? AND status='pending'").run(details, id);
        console.error('Mercado Pago recusou a criação de order:', response.status, details);
        return res.status(502).json({ error: 'O Mercado Pago não conseguiu criar o Pix. Confira as credenciais de teste e tente novamente.' });
      }
      const payment = remote.transactions?.payments?.[0] || {}, method = payment.payment_method || {};
      const pixPayload = String(method.qr_code || ''), qrBase64 = String(method.qr_code_base64 || '');
      if (!remote.id || !pixPayload || !qrBase64 || String(remote.external_reference || '') !== id || Math.round(Number(remote.total_amount) * 100) !== totalCents) {
        db.prepare("UPDATE credit_orders SET status='rejected',provider_status_detail='Resposta Pix incompleta ou divergente' WHERE id=? AND status='pending'").run(id);
        console.error('Resposta incompleta ao criar order Mercado Pago:', JSON.stringify({ hasId: Boolean(remote.id), hasPix: Boolean(pixPayload), hasQr: Boolean(qrBase64) }));
        return res.status(502).json({ error: 'O Mercado Pago retornou uma cobrança incompleta. Nenhum crédito foi adicionado.' });
      }
      db.prepare('UPDATE credit_orders SET provider_order_id=?,provider_payment_id=?,provider_status_detail=?,pix_payload=? WHERE id=?').run(String(remote.id), String(payment.id || ''), String(payment.status_detail || remote.status_detail || ''), pixPayload, id);
      return res.status(201).json({ orderId: id, quantity, unitPriceCents: unit, totalCents, status: 'pending', txid, pixCopyPaste: pixPayload, pixQrDataUrl: `data:image/png;base64,${qrBase64}`, ticketUrl: String(method.ticket_url || ''), paymentProvider: 'mercadopago' });
    } catch (error) {
      db.prepare("UPDATE credit_orders SET status='rejected',provider_status_detail=? WHERE id=? AND status='pending'").run(String(error.message || error).slice(0, 240), id);
      console.error('Falha ao criar Pix no Mercado Pago:', error.message);
      return res.status(502).json({ error: 'Não consegui comunicar com o Mercado Pago agora. Tente novamente mais tarde.' });
    }
  }
  const pixKey = String(setting('pix_key') || '').trim();
  const recipientName = setting('pix_recipient_name') || '';
  const city = setting('pix_city') || '';
  let pixPayload, pixQrDataUrl;
  try {
    pixPayload = buildCreditPixPayload({ pixKey, amountCents: totalCents, txid, recipientName, city });
    pixQrDataUrl = await QRCode.toDataURL(pixPayload, { errorCorrectionLevel: 'M', margin: 2, width: 320 });
  } catch (error) {
    return res.status(400).json({ error: error.message || 'Não consegui gerar o Pix deste pedido.' });
  }
  db.prepare('INSERT INTO credit_orders(id,user_id,quantity,unit_price_cents,total_cents,created_at,pix_txid,pix_payload,payment_provider) VALUES(?,?,?,?,?,?,?,?,\'manual\')').run(id, req.reseller.id, quantity, unit, totalCents, new Date().toISOString(), txid, pixPayload);
  res.status(201).json({ orderId: id, quantity, unitPriceCents: unit, totalCents, status: 'pending', txid, pixCopyPaste: pixPayload, pixQrDataUrl, paymentProvider: 'manual' });
});

app.get('/credits/orders/:id', authenticate, resellerOnly, (req, res) => {
  const order = db.prepare('SELECT id,quantity,total_cents,status,created_at,payment_provider,provider_status_detail FROM credit_orders WHERE id=? AND user_id=?').get(String(req.params.id), req.reseller.id);
  if (!order) return res.status(404).json({ error: 'Pedido não encontrado.' });
  res.json({ orderId: order.id, quantity: order.quantity, totalCents: order.total_cents, status: order.status, paymentProvider: order.payment_provider || 'manual', statusDetail: order.provider_status_detail || '', createdAt: order.created_at });
});

function validMercadoPagoWebhook(req, dataId) {
  if (!MERCADOPAGO_WEBHOOK_SECRET) return false;
  const raw = String(req.get('x-signature') || ''), requestId = String(req.get('x-request-id') || ''), parts = Object.fromEntries(raw.split(',').map(item => { const index = item.indexOf('='); return index < 0 ? ['', ''] : [item.slice(0, index).trim(), item.slice(index + 1).trim()]; }).filter(([key]) => key));
  if (!parts.ts || !parts.v1) return false;
  const manifest = `${dataId ? `id:${dataId};` : ''}${requestId ? `request-id:${requestId};` : ''}ts:${parts.ts};`;
  const expected = crypto.createHmac('sha256', MERCADOPAGO_WEBHOOK_SECRET).update(manifest).digest();
  let received; try { received = Buffer.from(parts.v1, 'hex'); } catch { return false; }
  return received.length === expected.length && crypto.timingSafeEqual(received, expected);
}

app.post('/webhooks/mercadopago', async (req, res) => {
  if (!mercadoPagoReady) return res.status(503).json({ error: 'Webhook do Mercado Pago ainda não configurado.' });
  const dataId = String(req.query['data.id'] || req.body?.data?.id || '').trim();
  if (!dataId || !validMercadoPagoWebhook(req, dataId)) return res.status(401).json({ error: 'Assinatura de webhook inválida.' });
  const eventType = String(req.body?.type || req.query.type || '');
  if (eventType && eventType !== 'order') return res.sendStatus(200);
  try {
    const response = await fetch(`https://api.mercadopago.com/v1/orders/${encodeURIComponent(dataId)}`, { headers: { Authorization: `Bearer ${MERCADOPAGO_ACCESS_TOKEN}`, Accept: 'application/json' }, signal: AbortSignal.timeout(20000) });
    const remote = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(`Mercado Pago retornou HTTP ${response.status}.`);
    const localId = String(remote.external_reference || ''), order = db.prepare('SELECT * FROM credit_orders WHERE id=? AND payment_provider=\'mercadopago\'').get(localId);
    if (!order || String(order.provider_order_id || '') !== String(remote.id || dataId)) return res.sendStatus(200);
    const remoteAmount = Math.round(Number(remote.total_amount) * 100);
    if (remoteAmount !== Number(order.total_cents)) return res.status(409).json({ error: 'O valor da cobrança não corresponde ao pedido.' });
    const payment = remote.transactions?.payments?.[0] || {}, detail = String(payment.status_detail || remote.status_detail || ''), paymentId = String(payment.id || '');
    const paid = remote.status === 'processed' || (payment.status === 'processed' && detail === 'accredited');
    const declined = ['canceled','rejected','expired'].includes(String(remote.status || '').toLowerCase()) || ['canceled','rejected','expired'].includes(String(payment.status || '').toLowerCase());
    if (paid) {
      const settle = db.transaction(() => {
        const current = db.prepare('SELECT status FROM credit_orders WHERE id=?').get(order.id);
        if (!current || current.status !== 'pending') return false;
        db.prepare("UPDATE credit_orders SET status='approved',provider_payment_id=?,provider_status_detail=? WHERE id=? AND status='pending'").run(paymentId, detail || 'accredited', order.id);
        db.prepare('UPDATE users SET credits=credits+? WHERE id=?').run(order.quantity, order.user_id);
        db.prepare('INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)').run(crypto.randomUUID(), order.user_id, order.quantity, 'Compra Pix Mercado Pago aprovada', new Date().toISOString());
        return true;
      });
      settle();
    } else if (declined && order.status === 'pending') {
      db.prepare("UPDATE credit_orders SET status='rejected',provider_payment_id=?,provider_status_detail=? WHERE id=? AND status='pending'").run(paymentId, detail || String(remote.status), order.id);
    } else {
      db.prepare('UPDATE credit_orders SET provider_payment_id=?,provider_status_detail=? WHERE id=?').run(paymentId, detail || String(remote.status_detail || ''), order.id);
    }
    return res.sendStatus(200);
  } catch (error) {
    console.error('Falha ao processar webhook Mercado Pago:', error.message);
    return res.status(500).json({ error: 'Não consegui atualizar o pedido.' });
  }
});

app.get('/owner/credit-orders', authenticate, ownerOnly, (req, res) => {
  const orders = db.prepare(`SELECT o.*,u.username FROM credit_orders o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC`).all();
  res.json({ orders });
});
app.patch('/owner/credit-orders/:id', authenticate, ownerOnly, (req, res) => {
  const { action } = req.body || {};
  if (!['approve','reject'].includes(action)) return res.status(400).json({ error: 'Ação inválida.' });
  const order = db.prepare('SELECT * FROM credit_orders WHERE id=?').get(req.params.id);
  if (!order || order.status !== 'pending') return res.status(404).json({ error: 'Pedido não encontrado ou já processado.' });
  return res.status(409).json({ error: 'A confirmação manual foi desativada. Só uma aprovação automática recebida e validada do Mercado Pago libera os créditos.' });
  const tx = db.transaction(() => {
    db.prepare('UPDATE credit_orders SET status=? WHERE id=?').run(action === 'approve' ? 'approved' : 'rejected', order.id);
    if (action === 'approve') {
      db.prepare('UPDATE users SET credits=credits+? WHERE id=?').run(order.quantity, order.user_id);
      db.prepare('INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)').run(crypto.randomUUID(), order.user_id, order.quantity, 'Compra PIX aprovada', new Date().toISOString());
    }
  }); tx(); res.json({ success: true });
});
app.get('/owner/keys', authenticate, ownerOnly, (req, res) => {
  const keys = db.prepare('SELECT id,key_encrypted,label,created_at,expires_at,revoked,app_id,application_id,device_hash,device_name,duration_ms FROM keys ORDER BY created_at DESC').all().map(k => ({...k, deviceUsed: Boolean(k.device_hash), deviceName: k.device_name || "", device_hash: undefined, device_name: undefined, key: decryptKey(k.key_encrypted)}));
  res.json({ keys });
});
app.post('/owner/keys/generate', authenticate, ownerOnly, (req, res) => {
  let product = getKeyProducts().find(item => item.id === String(req.body?.productId || '') && item.enabled);
  const hasNewCustomDuration = req.body?.customDurationValue !== undefined && req.body?.customDurationValue !== null && req.body?.customDurationValue !== '';
  const customDurationHours = Number(req.body?.customDurationHours);
  const isCustomDuration = hasNewCustomDuration || (req.body?.customDurationHours !== undefined && req.body?.customDurationHours !== null && req.body?.customDurationHours !== '');
  const applicationId = String(req.body?.applicationId || '').trim();
  let customDurationMs = null, customDurationLabel = '';
  if (isCustomDuration) {
    const unit = hasNewCustomDuration ? String(req.body?.customDurationUnit || '') : 'hours';
    const value = Number(hasNewCustomDuration ? req.body.customDurationValue : req.body.customDurationHours);
    const multipliers = { minutes: 60000, hours: 3600000, days: 86400000 }, labels = { minutes: 'minuto(s)', hours: 'hora(s)', days: 'dia(s)' };
    if (!Number.isInteger(value) || value < 1 || !multipliers[unit] || value * multipliers[unit] > 3650 * 86400000) return res.status(400).json({ error: 'Informe uma duração inteira válida entre 1 minuto e 3650 dias.' });
    customDurationMs = value * multipliers[unit];
    customDurationLabel = `${value} ${labels[unit]}`;
  }
  const registeredApp = applicationId ? getApplications().find(app => app.enabled && app.applicationId && app.applicationId.toLowerCase() === applicationId.toLowerCase()) : null;
  if (!isCustomDuration && !product) return res.status(400).json({ error: 'Escolha uma validade ativa.' });
  if (!isCustomDuration && !registeredApp) return res.status(400).json({ error: 'Escolha um APK disponível pelo application_id cadastrado.' });
  if (isCustomDuration) product = { id: 'owner-custom', label: `Personalizada • ${customDurationLabel}`, hours: customDurationMs / 3600000, days: null, unlimited: false, credits: 0, enabled: true, customDuration: true };
  const durationMs = isCustomDuration ? customDurationMs : (product.unlimited ? null : (product.hours ? product.hours * 3600000 : product.days * 86400000));
  // A duração começa no primeiro login autorizado do APK, não na emissão.
  const expiresAt = null;
  const result = createKey(`owner:${req.user.username}`, expiresAt, null, isCustomDuration ? 'Todos os painéis' : registeredApp.name, durationMs, isCustomDuration ? '*' : registeredApp.applicationId);
  res.status(201).json({ ...result, application: isCustomDuration ? 'Todos os painéis' : registeredApp.name, applicationId: isCustomDuration ? '*' : registeredApp.applicationId, universal: isCustomDuration, product });
});
app.post('/owner/keys/renew', authenticate, ownerOnly, (req, res) => {
  const rawKey = typeof req.body?.key === 'string' ? req.body.key.trim() : '';
  const row = db.prepare('SELECT * FROM keys WHERE key_hash = ?').get(hashKey(rawKey));
  if (!row || row.revoked) return res.status(404).json({ error: 'Key não encontrada ou revogada.' });
  if (!row.expires_at && Number(row.duration_ms) > 0) return res.status(400).json({ error: 'Esta key ainda não foi ativada. A validade começará quando ela for ativada no APK.' });
  if (!row.expires_at) return res.status(400).json({ error: 'Key permanente não precisa de renovação.' });
  const durationMs = Number(row.duration_ms) || (Date.parse(row.expires_at) - Date.parse(row.created_at));
  if (!Number.isSafeInteger(durationMs) || durationMs < 3600000) return res.status(400).json({ error: 'Não consegui identificar a validade original desta key.' });
  const expiresAt = new Date(Math.max(Date.now(), Date.parse(row.expires_at)) + durationMs).toISOString();
  db.prepare('UPDATE keys SET expires_at = ?, duration_ms = ? WHERE id = ?').run(expiresAt, durationMs, row.id);
  res.json({ success: true, expiresAt, creditsCharged: 0 });
});
app.post('/owner/keys/reset-hwid', authenticate, ownerOnly, (req, res) => {
  const rawKey = typeof req.body?.key === 'string' ? req.body.key.trim() : '';
  const row = db.prepare('SELECT * FROM keys WHERE key_hash = ?').get(hashKey(rawKey));
  if (!row || row.revoked) return res.status(404).json({ error: 'Key não encontrada ou revogada.' });
  const durationMs = Number(row.duration_ms) || (row.expires_at ? Date.parse(row.expires_at) - Date.parse(row.created_at) : null);
  if (row.expires_at && (!Number.isFinite(durationMs) || durationMs <= 5 * 86400000)) return res.status(400).json({ error: 'Reset HWID só está disponível para keys com mais de 5 dias ou permanentes.' });
  if (!row.device_hash) return res.status(400).json({ error: 'Esta key ainda não foi ativada em um dispositivo.' });
  db.prepare('UPDATE keys SET device_hash = NULL WHERE id = ?').run(row.id);
  res.json({ success: true, expiresAt: row.expires_at, creditsCharged: 0 });
});
app.get("/owner/backup/data", authenticate, ownerOnly, (req, res) => {
  try {
    const snapshot = createDatabaseSnapshot();
    const users = snapshot.tables.users.map(({ password_hash, ...user }) => ({ ...user, passwordProtected: Boolean(password_hash) }));
    const keys = snapshot.tables.keys.map(key => ({ ...key, key: decryptKey(key.key_encrypted) }));
    res.json({
      createdAt: snapshot.createdAt,
      counts: Object.fromEntries(Object.entries(snapshot.tables).map(([name, rows]) => [name, rows.length])),
      tables: { ...snapshot.tables, users, keys }
    });
  } catch (error) {
    console.error("Falha ao carregar dados do backup no painel:", error.message);
    res.status(500).json({ error: "Não consegui ler os dados do backup." });
  }
});
app.post('/owner/users/:id/credits', authenticate, ownerOnly, (req, res) => {
  const amount = Number(req.body?.amount);
  if (!Number.isInteger(amount) || amount === 0 || Math.abs(amount) > 100000) return res.status(400).json({error:'Quantidade inválida.'});
  const tx = db.transaction(() => {
    const result = db.prepare('UPDATE users SET credits=MAX(0,credits+?) WHERE id=?').run(amount, req.params.id);
    if (result.changes) db.prepare('INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)').run(crypto.randomUUID(), req.params.id, amount, 'Ajuste manual do administrador', new Date().toISOString());
    return result.changes;
  });
  const changed = tx(); if (!changed) return res.status(404).json({error:'Usuário não encontrado.'}); res.json({success:true});
});
app.patch('/owner/users/:id/credits/unlimited', authenticate, ownerOnly, (req, res) => {
  const unlimited = req.body?.unlimited;
  if (typeof unlimited !== 'boolean') return res.status(400).json({ error: 'Informe unlimited como true ou false.' });
  const result = db.prepare('UPDATE users SET credits_unlimited=? WHERE id=?').run(unlimited ? 1 : 0, req.params.id);
  if (!result.changes) return res.status(404).json({ error: 'Usuário não encontrado.' });
  res.json({ success: true, creditsUnlimited: unlimited });
});

// Validação compartilhada por clientes APK e pela página pública antiga.
function validateIssuedKey({ key, applicationId, deviceId, deviceName = "", req }) {
  if (typeof key !== "string" || !key.trim()) return { status: 400, body: { valid: false, success: false, error: "Informe a key." } };
  const row = db.prepare("SELECT * FROM keys WHERE key_hash = ?").get(hashKey(key.trim()));
  if (!row || row.revoked) return { status: 200, body: { valid: false, success: false, reason: "invalid_key" } };
  if (row.expires_at && Date.now() >= Date.parse(row.expires_at)) return { status: 200, body: { valid: false, success: false, reason: "expired" } };
  if (typeof deviceId !== "string" || deviceId.trim().length < 8 || deviceId.trim().length > 256) {
    return { status: 400, body: { valid: false, success: false, reason: "device_id_required", error: "Envie um device_id persistente entre 8 e 256 caracteres." } };
  }
  const suppliedApplicationId = typeof applicationId === "string" ? applicationId.trim() : "";
  if (!suppliedApplicationId) return { status: 400, body: { valid: false, success: false, reason: "application_id_required", error: "Envie o package ID Android no campo application_id." } };
  const registeredApp = getApplications().find(app => app.enabled && app.applicationId && app.applicationId.toLowerCase() === suppliedApplicationId.toLowerCase());
  if (!registeredApp) return { status: 400, body: { valid: false, success: false, reason: "application_not_registered", error: "Este application_id não está cadastrado como APK disponível no painel." } };

  // Chaves antigas guardavam só o nome visual. Migra esse nome para o package
  // ID cadastrado, sem comparar o nome visual como se fosse package ID.
  let currentKey = db.prepare("SELECT app_id, application_id FROM keys WHERE id = ?").get(row.id);
  if (!currentKey.application_id) {
    const legacyApp = currentKey.app_id
      ? getApplications().find(app => app.enabled && app.name.toLowerCase() === String(currentKey.app_id).toLowerCase())
      : registeredApp;
    if (!legacyApp?.applicationId) return { status: 200, body: { valid: false, success: false, reason: "application_not_configured", error: "Configure o application_id do APK e gere uma nova key para este aplicativo." } };
    db.prepare("UPDATE keys SET application_id = ?, app_id = ? WHERE id = ? AND application_id IS NULL").run(legacyApp.applicationId, legacyApp.name, row.id);
    currentKey = db.prepare("SELECT app_id, application_id FROM keys WHERE id = ?").get(row.id);
  }
  if (String(currentKey.application_id || "").toLowerCase() !== "*" && String(currentKey.application_id || "").toLowerCase() !== registeredApp.applicationId.toLowerCase()) {
    return { status: 200, body: { valid: false, success: false, reason: "app_mismatch", error: "Esta key foi gerada para outro aplicativo." } };
  }

  const stableDeviceId = deviceId.trim();
  const deviceHash = crypto.createHash("sha256").update(`id:${stableDeviceId}`).digest("hex");
  const legacyIdentity = `fallback:${req.ip || "unknown"}|${String(req.get("user-agent") || "unknown").slice(0, 180)}`;
  const legacyDeviceHash = crypto.createHash("sha256").update(legacyIdentity).digest("hex");
  if (!row.device_hash) db.prepare("UPDATE keys SET device_hash = ? WHERE id = ? AND device_hash IS NULL").run(deviceHash, row.id);
  let boundDeviceHash = db.prepare("SELECT device_hash FROM keys WHERE id = ?").get(row.id)?.device_hash;
  if (boundDeviceHash === legacyDeviceHash) {
    db.prepare("UPDATE keys SET device_hash = ? WHERE id = ? AND device_hash = ?").run(deviceHash, row.id, legacyDeviceHash);
    boundDeviceHash = db.prepare("SELECT device_hash FROM keys WHERE id = ?").get(row.id)?.device_hash;
  }
  if (boundDeviceHash !== deviceHash) return { status: 200, body: { valid: false, success: false, reason: "device_mismatch", error: "Esta key já foi ativada em outro dispositivo." } };
  // Inicia a validade uma única vez, depois de validar APK e vincular o primeiro aparelho.
  let activation = db.prepare("SELECT expires_at, duration_ms FROM keys WHERE id = ?").get(row.id);
  if (!activation.expires_at && Number(activation.duration_ms) > 0) {
    const firstExpiry = new Date(Date.now() + Number(activation.duration_ms)).toISOString();
    db.prepare("UPDATE keys SET expires_at = ? WHERE id = ? AND expires_at IS NULL AND device_hash = ?").run(firstExpiry, row.id, deviceHash);
    activation = db.prepare("SELECT expires_at, duration_ms FROM keys WHERE id = ?").get(row.id);
  }
  const cleanDeviceName = String(deviceName || "").replace(/[\r\n\u0000-\u001f]/g, " ").replace(/\s+/g, " ").trim().slice(0, 120);
  if (cleanDeviceName) db.prepare("UPDATE keys SET device_name=? WHERE id=? AND device_hash=?").run(cleanDeviceName, row.id, deviceHash);
  const savedDeviceName = db.prepare("SELECT device_name FROM keys WHERE id=?").get(row.id)?.device_name || "";
  return { status: 200, body: { valid: true, success: true, authenticated: true, expiresAt: activation.expires_at, expires_at: activation.expires_at, deviceBound: true, deviceName: savedDeviceName, application: registeredApp.name, applicationId: registeredApp.applicationId, application_id: registeredApp.applicationId } };
}

const apkChallenges = new Map();
const APK_CHALLENGE_TTL_MS = 90_000;
function readApkIdentity(body = {}) {
  return {
    applicationId: typeof body.application_id === "string" ? body.application_id.trim() : (typeof body.applicationId === "string" ? body.applicationId.trim() : ""),
    deviceId: typeof body.device_id === "string" ? body.device_id.trim() : (typeof body.deviceId === "string" ? body.deviceId.trim() : ""),
    deviceName: typeof body.device_name === "string" ? body.device_name : (typeof body.deviceName === "string" ? body.deviceName : "")
  };
}
function pruneApkChallenges() {
  const now = Date.now();
  for (const [id, challenge] of apkChallenges) if (challenge.expiresAt <= now) apkChallenges.delete(id);
  while (apkChallenges.size > 10000) apkChallenges.delete(apkChallenges.keys().next().value);
}

function apkChallengeHandler(req, res) {
  pruneApkChallenges();
  const { applicationId, deviceId } = readApkIdentity(req.body);
  if (deviceId.length < 8 || deviceId.length > 256) return res.status(400).json({ success: false, error: "Envie um device_id persistente entre 8 e 256 caracteres." });
  const registeredApp = getApplications().find(app => app.enabled && app.applicationId && app.applicationId.toLowerCase() === applicationId.toLowerCase());
  if (!registeredApp) return res.status(400).json({ success: false, error: "application_id não cadastrado ou indisponível." });
  const challengeId = crypto.randomBytes(24).toString("hex");
  const nonce = crypto.randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + APK_CHALLENGE_TTL_MS;
  const { deviceName } = readApkIdentity(req.body);
  apkChallenges.set(challengeId, { challengeId, nonce, applicationId: registeredApp.applicationId, deviceId, deviceName, expiresAt });
  return res.status(200).json({ success: true, challenge_id: challengeId, challengeId, challenge: nonce, nonce, application_id: registeredApp.applicationId, device_id: deviceId, expires_at: new Date(expiresAt).toISOString(), expires_in: Math.floor(APK_CHALLENGE_TTL_MS / 1000) });
}

function apkLoginHandler(req, res) {
  pruneApkChallenges();
  const { applicationId, deviceId, deviceName: requestDeviceName } = readApkIdentity(req.body);
  const rawKey = req.body?.key ?? req.body?.license_key ?? req.body?.licenseKey ?? req.body?.serial ?? req.body?.token;
  const challengeId = req.body?.challenge_id ?? req.body?.challengeId ?? req.body?.challenge_token ?? req.body?.challengeToken;
  let challenge = challengeId ? apkChallenges.get(String(challengeId)) : null;
  if (!challenge && applicationId && deviceId) {
    challenge = Array.from(apkChallenges.values()).reverse().find(item => item.applicationId.toLowerCase() === applicationId.toLowerCase() && item.deviceId === deviceId);
  }
  if (!challenge) return res.status(401).json({ success: false, valid: false, reason: "challenge_required", error: "Faça uma solicitação de challenge antes do login." });
  if (challenge.expiresAt <= Date.now()) { apkChallenges.delete(challenge.challengeId); return res.status(401).json({ success: false, valid: false, reason: "challenge_expired", error: "O challenge expirou. Solicite outro." }); }
  if (challenge.applicationId.toLowerCase() !== applicationId.toLowerCase() || challenge.deviceId !== deviceId) return res.status(401).json({ success: false, valid: false, reason: "challenge_mismatch", error: "O challenge não corresponde ao APK e dispositivo informados." });
  apkChallenges.delete(challenge.challengeId);
  const result = validateIssuedKey({ key: typeof rawKey === "string" ? rawKey : "", applicationId, deviceId, deviceName: requestDeviceName || challenge.deviceName, req });
  return res.status(result.status).json(result.body);
}

app.post("/public/api/v1/auth/challenge", apkChallengeHandler);
app.post("/api/v1/auth/challenge", apkChallengeHandler);
app.post("/auth/challenge", apkChallengeHandler);
app.post("/public/api/v1/auth/login", apkLoginHandler);
app.post("/api/v1/auth/login", apkLoginHandler);

// Compatibilidade com a página antiga de validação de keys.
app.post("/auth/validate", (req, res) => {
  const result = validateIssuedKey({
    key: req.body?.key,
    applicationId: req.body?.application_id ?? req.body?.applicationId,
    deviceId: req.body?.device_id ?? req.body?.deviceId,
    deviceName: req.body?.device_name ?? req.body?.deviceName,
    req
  });
  return res.status(result.status).json(result.body);
});

// ROTAS ADMIN ANTIGAS

function admin(req, res, next) {
  if (req.get("authorization") !== `Bearer ${ADMIN_TOKEN}`) {
    return res.status(401).json({ error: "Não autorizado." });
  }

  next();
}

app.post("/admin/keys", admin, (req, res) => {
  const { label = "", expiresInDays = null } = req.body || {};

  let expiresAt = null;

  if (expiresInDays !== null) {
    const days = Number(expiresInDays);

    if (!Number.isInteger(days) || days < 1 || days > 3650) {
      return res.status(400).json({ error: "Prazo inválido." });
    }

    expiresAt = null;
  }

  const durationMs = expiresInDays === null ? null : Number(expiresInDays) * 86400000;
  const result = createKey(label, expiresAt, null, null, durationMs);

  res.status(201).json(result);
});

app.get("/admin/keys", admin, (req, res) => {
  const keys = db.prepare(`
    SELECT id, label, created_at, expires_at, revoked
    FROM keys
    ORDER BY created_at DESC
  `).all();

  res.json({ keys });
});

app.delete("/admin/keys/:id", admin, (req, res) => {
  const result = db.prepare(
    "UPDATE keys SET revoked = 1 WHERE id = ?"
  ).run(req.params.id);

  res.json({ revoked: result.changes > 0 });
});

function removeKeysExpiredFor24Hours() {
  const cutoff = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  return db.prepare("DELETE FROM keys WHERE expires_at IS NOT NULL AND expires_at <= ?").run(cutoff).changes;
}
try { removeKeysExpiredFor24Hours(); } catch (error) { console.error("Falha ao limpar keys expiradas há mais de 24 horas:", error.message); }
const expiredKeyCleanupTimer = setInterval(() => {
  try {
    const removed = removeKeysExpiredFor24Hours();
    if (removed) console.log(`Limpeza automática removeu ${removed} key(s) expiradas há mais de 24 horas.`);
  } catch (error) { console.error("Falha na limpeza automática de keys expiradas:", error.message); }
}, 15 * 60 * 1000);
expiredKeyCleanupTimer.unref?.();

// INICIAR SERVIDOR

app.listen(PORT, () => {
  console.log("EQUIP GENERATION API online na porta " + PORT);
});
