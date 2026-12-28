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
const OWNER_USERNAME = process.env.OWNER_USERNAME;
const OWNER_PASSWORD = process.env.OWNER_PASSWORD;
const DB_PATH = process.env.DB_PATH || "./keys.db";

if (!ADMIN_TOKEN || !SESSION_SECRET || !OWNER_USERNAME || !OWNER_PASSWORD) {
  console.error("Configure as variáveis de ambiente no Render.");
  process.exit(1);
}

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

const BACKUP_TABLES = ["users", "keys", "payments", "settings", "credit_orders", "credit_ledger"];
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
    if (!Array.isArray(snapshot.tables[table])) throw new Error(`O backup não contém a tabela ${table}.`);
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
  const insertOrder = ["users", "keys", "payments", "settings", "credit_orders", "credit_ledger"];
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
  revoked INTEGER NOT NULL DEFAULT 0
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
  pix_txid TEXT, pix_payload TEXT,
  FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS credit_ledger (
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, delta INTEGER NOT NULL,
  reason TEXT NOT NULL, created_at TEXT NOT NULL
);
`);

const ENC_SECRET = process.env.KEY_ENCRYPTION_SECRET || SESSION_SECRET;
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
try { db.exec('ALTER TABLE credit_orders ADD COLUMN pix_txid TEXT'); } catch {}
try { db.exec('ALTER TABLE credit_orders ADD COLUMN pix_payload TEXT'); } catch {}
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

function createKey(label, expiresAt = null, userId = null) {
  const key =
    "PHZINNN-" + crypto.randomBytes(18).toString("hex").toUpperCase();

  const id = crypto.randomUUID();

  db.prepare(`
    INSERT INTO keys
    (id, key_hash, label, created_at, expires_at, key_encrypted)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(
    id,
    hashKey(key),
    label || "",
    new Date().toISOString(),
    expiresAt,
    encryptKey(key)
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
    db.prepare(`INSERT INTO users (id, username, password_hash, key_limit, access_until, active, created_at, credits, credits_unlimited) VALUES (?, ?, ?, NULL, NULL, 1, ?, 0)`)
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
      active, created_at, credits, credits_unlimited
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

  const { limit, unlimited, accessDays, active } = req.body || {};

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
    keyPriceCents: Number(setting("key_price_cents") || 50)
  });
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

    const { expiresInDays = null, expiresInHours = null } = req.body || {};

    let expiresAt = null;

    if (expiresInDays !== null && expiresInHours !== null) {
      return res.status(400).json({ error: "Informe validade em dias ou em horas, não as duas." });
    }
    if (expiresInHours !== null) {
      const hours = Number(expiresInHours);
      if (!Number.isInteger(hours) || hours < 1 || hours > 87600) {
        return res.status(400).json({ error: "Validade da key inválida. Use de 1 a 87600 horas." });
      }
      expiresAt = new Date(Date.now() + hours * 3600000).toISOString();
    } else if (expiresInDays !== null) {
      const days = Number(expiresInDays);
      if (!Number.isInteger(days) || days < 1 || days > 3650) {
        return res.status(400).json({ error: "Validade da key inválida." });
      }
      expiresAt = new Date(Date.now() + days * 86400000).toISOString();
    }

    if (!user.credits_unlimited) {
      const debit = db.prepare('UPDATE users SET credits = credits - 1 WHERE id = ? AND credits > 0').run(user.id);
      if (!debit.changes) return res.status(403).json({ error: 'Você não tem créditos. Compre mais Keys pelo PIX.', code: 'NO_CREDITS' });
      db.prepare('INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)').run(crypto.randomUUID(), user.id, -1, 'Geração de Key', new Date().toISOString());
    }
    const result = createKey(`reseller:${user.id}:${user.username}`, expiresAt);
    res.status(201).json({ ...result, credits: user.credits_unlimited ? null : user.credits - 1, creditsUnlimited: !!user.credits_unlimited });
  }
);

// REVENDEDOR - LISTAR SUAS KEYS

app.get(
  "/reseller/keys",
  authenticate,
  resellerOnly,
  (req, res) => {
    const keys = db.prepare(`
      SELECT id, label, created_at, expires_at, revoked
      FROM keys
      WHERE label LIKE ?
      ORDER BY created_at DESC
    `).all(`reseller:${req.reseller.id}:%`);

    res.json({ keys });
  }
);

// PIX - DONO CONFIGURA A CHAVE

app.get("/owner/pix", authenticate, ownerOnly, (req, res) => {
  res.json({
    pixKey: setting('pix_key') || '',
    pixCopyPaste: setting('pix_copy_paste') || '',
    pixRecipientName: setting('pix_recipient_name') || '',
    pixCity: setting('pix_city') || '',
    keyPriceCents: Number(setting('key_price_cents') || 50)
  });
});

app.put("/owner/pix", authenticate, ownerOnly, (req, res) => {
  const { pixKey, pixCopyPaste = '', pixQrImage = '', pixRecipientName = '', pixCity = '', keyPriceCents = 50 } = req.body || {};

  if (typeof pixKey !== "string" || pixKey.trim().length < 3) {
    return res.status(400).json({ error: "Chave Pix inválida." });
  }

  const recipientName = cleanPixText(pixRecipientName, 25), city = cleanPixText(pixCity, 15);
  if (!recipientName || !city) return res.status(400).json({ error: "Preencha o nome do recebedor e a cidade para gerar o QR Pix com valor." });
  if (!Number.isInteger(Number(keyPriceCents)) || Number(keyPriceCents) < 1 || Number(keyPriceCents) > 100000) return res.status(400).json({ error: 'Preço por Key inválido.' });
    db.prepare(`
      INSERT INTO settings (name, value)
      VALUES ('pix_key', ?)
      ON CONFLICT(name) DO UPDATE SET value = excluded.value
    `).run(pixKey.trim());
  saveSetting('pix_copy_paste', String(pixCopyPaste).trim());
  saveSetting('pix_recipient_name', recipientName);
  saveSetting('pix_city', city);
  saveSetting('key_price_cents', Number(keyPriceCents));
  res.json({ success: true });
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

// COMPRA DE CRÉDITOS POR PIX (APROVAÇÃO MANUAL)
app.post('/credits/orders', authenticate, resellerOnly, async (req, res) => {
  const quantity = Number(req.body?.quantity);
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 10000) return res.status(400).json({ error: 'Quantidade inválida.' });
  const unit = Number(setting('key_price_cents') || 50);
  const totalCents = quantity * unit;
  const pixKey = String(setting('pix_key') || '').trim();
  const recipientName = setting('pix_recipient_name') || '';
  const city = setting('pix_city') || '';
  const id = crypto.randomUUID();
  const txid = crypto.randomBytes(12).toString('hex').toUpperCase();
  let pixPayload, pixQrDataUrl;
  try {
    pixPayload = buildCreditPixPayload({ pixKey, amountCents: totalCents, txid, recipientName, city });
    pixQrDataUrl = await QRCode.toDataURL(pixPayload, { errorCorrectionLevel: 'M', margin: 2, width: 320 });
  } catch (error) {
    return res.status(400).json({ error: error.message || 'Não consegui gerar o Pix deste pedido.' });
  }
  db.prepare('INSERT INTO credit_orders(id,user_id,quantity,unit_price_cents,total_cents,created_at,pix_txid,pix_payload) VALUES(?,?,?,?,?,?,?,?)').run(id, req.reseller.id, quantity, unit, totalCents, new Date().toISOString(), txid, pixPayload);
  res.status(201).json({ orderId: id, quantity, unitPriceCents: unit, totalCents, status: 'pending', txid, pixCopyPaste: pixPayload, pixQrDataUrl });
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
  const tx = db.transaction(() => {
    db.prepare('UPDATE credit_orders SET status=? WHERE id=?').run(action === 'approve' ? 'approved' : 'rejected', order.id);
    if (action === 'approve') {
      db.prepare('UPDATE users SET credits=credits+? WHERE id=?').run(order.quantity, order.user_id);
      db.prepare('INSERT INTO credit_ledger(id,user_id,delta,reason,created_at) VALUES(?,?,?,?,?)').run(crypto.randomUUID(), order.user_id, order.quantity, 'Compra PIX aprovada', new Date().toISOString());
    }
  }); tx(); res.json({ success: true });
});
app.get('/owner/keys', authenticate, ownerOnly, (req, res) => {
  const keys = db.prepare('SELECT id,key_encrypted,label,created_at,expires_at,revoked FROM keys ORDER BY created_at DESC').all().map(k => ({...k, key: decryptKey(k.key_encrypted)}));
  res.json({ keys });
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

// VALIDAÇÃO ANTIGA DE KEYS

app.post("/auth/validate", (req, res) => {
  const { key } = req.body || {};

  if (typeof key !== "string") {
    return res.status(400).json({ valid: false });
  }

  const row = db.prepare(
    "SELECT * FROM keys WHERE key_hash = ?"
  ).get(hashKey(key));

  if (!row || row.revoked) {
    return res.json({ valid: false });
  }

  if (row.expires_at && Date.now() >= Date.parse(row.expires_at)) {
    return res.json({ valid: false, reason: "expired" });
  }

  res.json({
    valid: true,
    expiresAt: row.expires_at
  });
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

    expiresAt = new Date(Date.now() + days * 86400000).toISOString();
  }

  const result = createKey(label, expiresAt);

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

// INICIAR SERVIDOR

app.listen(PORT, () => {
  console.log("EQUIP GENERATION API online na porta " + PORT);
});
