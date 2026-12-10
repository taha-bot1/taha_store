
const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();

const PORT = process.env.PORT || 3000;

const CLIENT_ID = process.env.KICK_CLIENT_ID;
const CLIENT_SECRET = process.env.KICK_CLIENT_SECRET;
const SESSION_SECRET = process.env.SESSION_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

const REDIRECT_URI =
  "https://taha-store.onrender.com/auth/callback";

const CHANNEL_SLUG = "tahaff-tv";

// PostgreSQL connection
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl:
    process.env.DATABASE_SSL === "true"
      ? { rejectUnauthorized: false }
      : undefined
});

app.set("trust proxy", 1);

app.use(express.json());

app.use(
  session({
    secret: SESSION_SECRET || "change-this-secret",
    resave: false,
    saveUninitialized: false,
    cookie: {
      secure: true,
      httpOnly: true,
      sameSite: "lax"
    }
  })
);

// Create database table
async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS chat_points (
      id BIGSERIAL PRIMARY KEY,
      kick_user_id BIGINT NOT NULL,
      username TEXT NOT NULL,
      points INTEGER NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE (kick_user_id)
    )
  `);

  console.log("PostgreSQL table ready");
}

// Kick App Access Token
async function getAppAccessToken() {
  const body = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: CLIENT_ID,
    client_secret: CLIENT_SECRET
  });

  const response = await fetch(
    "https://id.kick.com/oauth/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    }
  );

  const data = await response.json();

  if (!response.ok) {
    console.error("Kick app token error:", data);
    throw new Error("Could not get Kick app token");
  }

  return data.access_token;
}

// Home
app.get("/", (req, res) => {
  res.send(`
    <h1>TAHA STORE</h1>
    <p>Welcome to TAHA STORE</p>
    <a href="/auth/login">Login with Kick</a>
  `);
});

// Kick login
app.get("/auth/login", (req, res) => {
  if (!CLIENT_ID || !CLIENT_SECRET) {
    return res.status(500).send(
      "Kick credentials are not configured."
    );
  }

  const verifier = crypto.randomBytes(32).toString("hex");

  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");

  const state = crypto.randomBytes(24).toString("hex");

  req.session.oauth = { verifier, state };

  const params = new URLSearchParams({
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: "user:read",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256"
  });

  res.redirect(
    "https://id.kick.com/oauth/authorize?" +
    params.toString()
  );
});

// Kick callback
app.get("/auth/callback", async (req, res) => {
  try {
    const { code, state, error } = req.query;
    const saved = req.session.oauth;

    if (error) {
      return res.status(400).send(
        "Kick authorization was denied."
      );
    }

    if (!code || !saved || state !== saved.state) {
      return res.status(400).send(
        "Invalid OAuth state."
      );
    }

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code,
      code_verifier: saved.verifier
    });

    const response = await fetch(
      "https://id.kick.com/oauth/token",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body
      }
    );

    const data = await response.json();

    if (!response.ok) {
      console.error("Kick login error:", data);
      return res.status(400).send("Kick login failed.");
    }

    req.session.oauth = null;
    req.session.kickToken = data.access_token;

    res.send(
      "Kick login successful! Welcome to TAHA STORE."
    );

  } catch (err) {
    console.error("Login error:", err);
    res.status(500).send("Server error.");
  }
});

// Get Kick channel information
app.get("/channel", async (req, res) => {
  try {
    const token = await getAppAccessToken();

    const response = await fetch(
      "https://api.kick.com/public/v1/channels?slug=" +
      encodeURIComponent(CHANNEL_SLUG),
      {
        headers: {
          Authorization: "Bearer " + token
        }
      }
    );

    const result = await response.json();

    if (!response.ok) {
      console.error("Channel API error:", result);
      return res.status(response.status).json(result);
    }

    if (!result.data || result.data.length === 0) {
      return res.status(404).json({
        error: "Channel not found"
      });
    }

    res.json(result.data[0]);

  } catch (err) {
    console.error("Channel error:", err);
    res.status(500).json({
      error: "Could not load Kick channel"
    });
  }
});

// Health and database test
app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");

    res.json({
      status: "OK",
      database: "CONNECTED"
    });

  } catch (err) {
    console.error("Database health error:", err);

    res.status(500).json({
      status: "ERROR",
      database: "DISCONNECTED"
    });
  }
});

// Start server
async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(
        "TAHA STORE server running on port " + PORT
      );
    });

  } catch (err) {
    console.error("Startup error:", err);
    process.exit(1);
  }
}

startServer();



