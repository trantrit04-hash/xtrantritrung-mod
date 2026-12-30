const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");

const app = express();

app.use(cors());
app.use(express.json({ limit: "10kb" }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : undefined
});

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS license_keys (
      id SERIAL PRIMARY KEY,
      key_value TEXT UNIQUE NOT NULL,
      expires_at TIMESTAMPTZ,
      active BOOLEAN DEFAULT TRUE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);
}

function adminAuth(req, res, next) {
  const token = req.headers.authorization;

  if (token !== `Bearer ${process.env.ADMIN_SECRET}` ||
      !process.env.ADMIN_SECRET) {
    return res.status(401).json({
      success: false,
      message: "Unauthorized"
    });
  }

  next();
}

// Health check
app.get("/", (req, res) => {
  res.json({ status: "online" });
});

// Check KEY
app.post("/api/validate", async (req, res) => {
  try {
    const { key } = req.body;

    if (typeof key !== "string" || !key.trim()) {
      return res.status(400).json({
        valid: false,
        message: "Missing key"
      });
    }

    const result = await pool.query(
      `SELECT expires_at FROM license_keys
       WHERE key_value = $1
       AND active = TRUE
       AND (expires_at IS NULL OR expires_at > NOW())`,
      [key.trim()]
    );

    if (result.rows.length === 0) {
      return res.json({
        valid: false,
        message: "KEY không hợp lệ hoặc hết hạn"
      });
    }

    res.json({
      valid: true,
      message: "KEY hợp lệ",
      expiresAt: result.rows[0].expires_at
    });
  } catch (error) {
    res.status(500).json({ valid: false, message: "Server error" });
  }
});

// Create KEY
app.post("/api/admin/keys", adminAuth, async (req, res) => {
  try {
    const { key, expiresAt } = req.body;

    if (typeof key !== "string" || !key.trim()) {
      return res.status(400).json({ message: "Invalid key" });
    }

    const expiry = expiresAt || null;

    if (expiry && !Number.isFinite(Date.parse(expiry))) {
      return res.status(400).json({ message: "Invalid expiry date" });
    }

    const result = await pool.query(
      `INSERT INTO license_keys (key_value, expires_at)
       VALUES ($1, $2) RETURNING id, key_value, expires_at`,
      [key.trim(), expiry]
    );

    res.json({ success: true, data: result.rows[0] });
  } catch (error) {
    res.status(500).json({ success: false, message: "Could not create key" });
  }
});

// List KEY
app.get("/api/admin/keys", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, key_value, expires_at, active, created_at
       FROM license_keys ORDER BY id DESC`
    );

    res.json({ success: true, keys: result.rows });
  } catch (error) {
    res.status(500).json({ success: false });
  }
});

// Disable KEY
app.delete("/api/admin/keys/:id", adminAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE license_keys SET active = FALSE
       WHERE id = $1 RETURNING id`,
      [req.params.id]
    );

    res.json({ success: result.rowCount > 0 });
  } catch (error) {
    res.status(500).json({ success: false });
  }
});

const PORT = process.env.PORT || 3000;

setupDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log("KEY SERVER ONLINE");
    });
  })
  .catch((error) => {
    console.error("Database initialization failed");
    process.exit(1);
  });
