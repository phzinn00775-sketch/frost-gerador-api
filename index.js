const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();

app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({
  origin: "https://equip-generation-site.vercel.app"
}));
app.use(express.json({ limit: "20kb" }));
app.use(rateLimit({ windowMs: 60000, limit: 120 }));

const PORT = process.env.PORT || 3000;
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;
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
`);

const hashKey = key =>
  crypto.createHash("sha256").update(key).digest("hex");

function createKey(label, expiresAt = null, userId = null) {
  const key =
    "FROST-" + crypto.randomBytes(18).toString("hex").toUpperCase();

  const id = crypto.randomUUID();

  db.prepare(`
    INSERT INTO keys
    (id, key_hash, label, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(
    id,
    hashKey(key),
    label || "",
    new Date().toISOString(),
    expiresAt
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

    if (!user || !user.active) {
      return res.status(401).json({ error: "Usuário ou senha incorretos." });
    }

    const validPassword = await bcrypt.compare(
      password,
      user.password_hash
    );

    if (!validPassword) {
      return res.status(401).json({ error: "Usuário ou senha incorretos." });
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
      active, created_at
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
    active: !!user.active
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

    const { expiresInDays = null } = req.body || {};

    let expiresAt = null;

    if (expiresInDays !== null) {
      const days = Number(expiresInDays);

      if (!Number.isInteger(days) || days < 1 || days > 3650) {
        return res.status(400).json({ error: "Validade da key inválida." });
      }

      expiresAt = new Date(
        Date.now() + days * 86400000
      ).toISOString();
    }

    const result = createKey(
      `reseller:${user.id}:${user.username}`,
      expiresAt
    );

    res.status(201).json(result);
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

app.put("/owner/pix", authenticate, ownerOnly, (req, res) => {
  const { pixKey } = req.body || {};

  if (typeof pixKey !== "string" || pixKey.trim().length < 3) {
    return res.status(400).json({ error: "Chave Pix inválida." });
  }

  db.prepare(`
    INSERT INTO settings (name, value)
    VALUES ('pix_key', ?)
    ON CONFLICT(name) DO UPDATE SET value = excluded.value
  `).run(pixKey.trim());

  res.json({ success: true });
});

// PIX - VER CHAVE CADASTRADA

app.get("/pix", authenticate, (req, res) => {
  const setting = db.prepare(
    "SELECT value FROM settings WHERE name = 'pix_key'"
  ).get();

  res.json({
    pixKey: setting?.value || null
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
