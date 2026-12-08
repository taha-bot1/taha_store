
const express = require("express");
const session = require("express-session");
const crypto = require("crypto");

const app = express();

app.set("trust proxy", 1);

const PORT = process.env.PORT || 3000;
const CLIENT_ID = process.env.KICK_CLIENT_ID;
const CLIENT_SECRET = process.env.KICK_CLIENT_SECRET;
const SESSION_SECRET = process.env.SESSION_SECRET;

const REDIRECT_URI = "https://taha-store.onrender.com/auth/callback";
const CHANNEL_SLUG = "tahaff-tv";

if (!CLIENT_ID || !CLIENT_SECRET || !SESSION_SECRET) {
  throw new Error("Missing environment variables.");
}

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

// Generate an App Access Token for public channel data
async function getAppAccessToken() {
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
    console.error("App token error:", data);
    throw new Error("Could not obtain Kick app token.");
  }

  return data.access_token;
}

// Home page
app.get("/", (req, res) => {
  res.send(`
    <h1>TAHA STORE</h1>
    <p>Welcome to TAHA STORE</p>
    <a href="/auth/login">Login with Kick</a>
    <br><br>
    <a href="/channel">View TAHAFF-TV Channel</a>
    <br><br>
    <a href="https://kick.com/tahaff-tv">Open Kick Channel</a>
  `);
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

  res.redirect(
    "https://id.kick.com/oauth/authorize?" + params.toString()
  );
});

// Kick login callback
app.get("/auth/callback", async (req, res) => {
  try {
    const { code, state, error } = req.query;
    const saved = req.session.oauth;

    if (error) {
      return res.status(400).send("Kick authorization denied.");
    }

    if (!code || !saved || state !== saved.state) {
      return res.status(400).send("Invalid OAuth state.");
    }

    const body = new URLSearchParams({
      grant_type: "authorization_code",
      client_id: CLIENT_ID,
      client_secret: CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      code,
      code_verifier: saved.verifier
    });

    const response = await fetch("https://id.kick.com/oauth/token", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body
    });

    const data = await response.json();

    if (!response.ok || !data.access_token) {
      console.error("Login token error:", data);
      return res.status(400).send("Kick login failed.");
    }

    req.session.kickToken = data.access_token;
    req.session.oauth = null;

    res.send(`
      <h1>Kick login successful!</h1>
      <p>Welcome to TAHA STORE.</p>
      <a href="/channel">View TAHAFF-TV Channel</a>
    `);

  } catch (err) {
    console.error("Callback error:", err.message);
    res.status(500).send("Login server error.");
  }
});

// Get public channel information
app.get("/channel", async (req, res) => {
  try {
    const token = await getAppAccessToken();

    const params = new URLSearchParams({
      slug: CHANNEL_SLUG
    });

    const response = await fetch(
      "https://api.kick.com/public/v1/channels?" + params.toString(),
      {
        headers: {
          "Authorization": "Bearer " + token
        }
      }
    );

    const result = await response.json();

    if (!response.ok) {
      console.error("Channel API error:", result);
      return res.status(400).send("Could not load Kick channel.");
    }

    const channel = result.data && result.data[0];

    if (!channel) {
      return res.status(404).send("Channel not found.");
    }

    res.json(channel);

  } catch (err) {
    console.error("Channel error:", err.message);
    res.status(500).send("Channel server error.");
  }
});

// Health check
app.get("/health", (req, res) => {
  res.json({ status: "OK" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log("TAHA STORE server running on port " + PORT);
});


