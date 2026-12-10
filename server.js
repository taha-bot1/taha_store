
const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const { Pool } = require("pg");

const app = express();
app.set("trust proxy", 1);

const PORT = process.env.PORT || 3000;
const CLIENT_ID = process.env.KICK_CLIENT_ID;
const CLIENT_SECRET = process.env.KICK_CLIENT_SECRET;
const SESSION_SECRET = process.env.SESSION_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

const REDIRECT_URI = "https://taha-store.onrender.com/auth/callback";
const CHANNEL_SLUG = "tahaff-tv";
const CHANNEL_ID = "134649221";

if (!CLIENT_ID || !CLIENT_SECRET || !SESSION_SECRET || !DATABASE_URL) {
  throw new Error("Missing required environment variables.");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes("sslmode=require")
    ? { rejectUnauthorized: false }
    : false
});

app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: true,
    httpOnly: true,
    sameSite: "lax",
    maxAge: 24 * 60 * 60 * 1000
  }
}));

// Database tables
async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS chat_points (
      user_id TEXT PRIMARY KEY,
      username TEXT NOT NULL,
      points INTEGER NOT NULL DEFAULT 0,
      last_earned_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS processed_events (
      message_id TEXT PRIMARY KEY,
      processed_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
}

// Kick app token
async function getAppToken() {
  const response = await fetch("https://id.kick.com/oauth/token", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({
      grant_type: "client_credentials",
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET
    })
  });

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("Kick app token failed");
  }

  return data.access_token;
}

// Home
app.get("/", (req, res) => {
  res.sendFile("index.html", { root: __dirname });
});

// Kick login
app.get("/auth/login", (req, res) => {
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
    scope: "user:read channel:read",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256"
  });

  res.redirect("https://id.kick.com/oauth/authorize?" + params);
});

// OAuth callback
app.get("/auth/callback", async (req, res) => {
  try {
    const { code, state, error } = req.query;
    const saved = req.session.oauth;

    if (error || !code || !saved || state !== saved.state) {
      return res.status(400).send("Kick login failed. Please try again.");
    }

    const response = await fetch("https://id.kick.com/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        code,
        code_verifier: saved.verifier
      })
    });

    const data = await response.json();

    if (!response.ok || !data.access_token) {
      console.error("Kick login error:", data);
      return res.status(400).send("Could not complete Kick login.");
    }

    req.session.kickToken = data.access_token;
    req.session.oauth = null;

    res.redirect("/");
  } catch (error) {
    console.error("OAuth callback:", error.message);
    res.status(500).send("Login server error.");
  }
});

// Get channel information
app.get("/channel", async (req, res) => {
  try {
    const token = await getAppToken();

    const response = await fetch(
      "https://api.kick.com/public/v1/channels?slug=" +
      encodeURIComponent(CHANNEL_SLUG),
      {
        headers: { Authorization: "Bearer " + token }
      }
    );

    const data = await response.json();

    if (!response.ok) {
      console.error("Channel API error:", data);
      return res.status(400).json({ error: "Could not load channel" });
    }

    const channel = data.data && data.data[0];

    if (!channel) {
      return res.status(404).json({ error: "Channel not found" });
    }

    res.json(channel);
  } catch (error) {
    console.error("Channel error:", error.message);
    res.status(500).json({ error: "Channel server error" });
  }
});

// Verify Kick webhook signature
async function verifyKickSignature(req) {
  const messageId = req.get("Kick-Event-Message-Id");
  const timestamp = req.get("Kick-Event-Message-Timestamp");
  const signature = req.get("Kick-Event-Signature");

  if (!messageId || !timestamp || !signature || !Buffer.isBuffer(req.body)) {
    return false;
  }

  const keyResponse = await fetch(
    "https://api.kick.com/public/v1/public-key"
  );

  if (!keyResponse.ok) return false;

  const keyText = await keyResponse.text();
  let publicKey = keyText;

  try {
    const parsed = JSON.parse(keyText);
    publicKey =
      parsed.data?.public_key ||
      parsed.public_key ||
      parsed.data ||
      keyText;
  } catch (_) {}

  if (typeof publicKey !== "string" || !publicKey.includes("BEGIN PUBLIC KEY")) {
    return false;
  }

  const signedMessage = Buffer.concat([
    Buffer.from(messageId + "." + timestamp + "."),
    req.body
  ]);

  return crypto.verify(
    "RSA-SHA256",
    signedMessage,
    publicKey,
    Buffer.from(signature, "base64")
  );
}

// Kick webhook - raw body must be preserved for signature verification
app.post(
  "/webhook/kick",
  express.raw({ type: "application/json" }),
  async (req, res) => {
    try {
      const valid = await verifyKickSignature(req);

      if (!valid) {
        return res.status(401).send("Invalid webhook signature");
      }

      const eventType = req.get("Kick-Event-Type");
      const messageId = req.get("Kick-Event-Message-Id");
      const payload = JSON.parse(req.body.toString("utf8"));

      if (eventType !== "chat.message.sent") {
        return res.status(200).send("Event received");
      }

      if (String(payload.broadcaster?.user_id) !== CHANNEL_ID) {
        return res.status(200).send("Different channel");
      }

      const sender = payload.sender;
      if (!sender?.user_id || !sender?.username || sender.is_anonymous) {
        return res.status(200).send("No eligible sender");
      }

      const client = await pool.connect();

      try {
        await client.query("BEGIN");

        const event = await client.query(
          `INSERT INTO processed_events (message_id)
           VALUES ($1) ON CONFLICT DO NOTHING`,
          [messageId]
        );

        if (event.rowCount > 0) {
          await client.query(
            `INSERT INTO chat_points
              (user_id, username, points, last_earned_at)
             VALUES ($1, $2, 1, NOW())
             ON CONFLICT (user_id) DO UPDATE SET
               username = EXCLUDED.username,
               points = chat_points.points + 1,
               last_earned_at = NOW()
             WHERE chat_points.last_earned_at IS NULL
                OR chat_points.last_earned_at < NOW() - INTERVAL '10 seconds'`,
            [String(sender.user_id), sender.username]
          );
        }

        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }

      res.status(200).send("OK");
    } catch (error) {
      console.error("Webhook error:", error.message);
      res.status(500).send("Webhook processing failed");
    }
  }
);

// Leaderboard
app.get("/api/leaderboard", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT username, points
       FROM chat_points
       ORDER BY points DESC
       LIMIT 20`
    );

    res.json(result.rows);
  } catch (error) {
    console.error("Leaderboard error:", error.message);
    res.status(500).json({ error: "Could not load leaderboard" });
  }
});

// Health check
app.get("/health", async (req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "OK", database: "connected" });
  } catch (error) {
    res.status(500).json({ status: "ERROR", database: "disconnected" });
  }
});

app.use(express.json());

initDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log("TAHA STORE running on port " + PORT);
    });
  })
  .catch((error) => {
    console.error("Database startup error:", error);
    process.exit(1);
  });





