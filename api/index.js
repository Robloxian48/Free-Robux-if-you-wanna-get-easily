
const { Pool } = require("pg");
const crypto = require("crypto");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 3
});

const SESSION_COOKIE = "tomadmin_session";
const SESSION_DURATION = 8 * 60 * 60;

function send(res, status, data) {
  return res.status(status).json(data);
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));

  return x.length === y.length &&
    crypto.timingSafeEqual(x, y);
}

function sign(value) {
  return crypto
    .createHmac("sha256", process.env.SESSION_SECRET)
    .update(value)
    .digest("base64url");
}

function createSession() {
  const payload = Buffer.from(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + SESSION_DURATION
  })).toString("base64url");

  return payload + "." + sign(payload);
}

function getSession(req) {
  const cookie = req.headers.cookie || "";
  const entry = cookie.split(";").map(v => v.trim())
    .find(v => v.startsWith(SESSION_COOKIE + "="));

  if (!entry) return false;

  const token = entry.slice(SESSION_COOKIE.length + 1);
  const parts = token.split(".");

  if (parts.length !== 2) return false;

  const [payload, signature] = parts;

  if (!safeEqual(signature, sign(payload))) return false;

  try {
    const data = JSON.parse(
      Buffer.from(payload, "base64url").toString()
    );

    return data.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function setSessionCookie(res, token) {
  res.setHeader("Set-Cookie",
    `${SESSION_COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION}`
  );
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie",
    `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
  );
}

module.exports = async (req, res) => {
  try {
    if (!process.env.DATABASE_URL ||
        !process.env.ADMIN_USERNAME ||
        !process.env.ADMIN_PASSWORD ||
        !process.env.SESSION_SECRET ||
        process.env.SESSION_SECRET.length < 32) {
      return send(res, 500, {
        error: "Server configuration is incomplete"
      });
    }

    const action = req.query.action;

    if (req.method === "POST" && action === "login") {
      const { username, password } = req.body || {};

      if (
        !safeEqual(username || "", process.env.ADMIN_USERNAME) ||
        !safeEqual(password || "", process.env.ADMIN_PASSWORD)
      ) {
        return send(res, 401, { error: "Invalid login details" });
      }

      setSessionCookie(res, createSession());

      return send(res, 200, {
        message: "Login successful"
      });
    }

    if (req.method === "POST" && action === "logout") {
      clearSessionCookie(res);

      return send(res, 200, {
        message: "Logged out"
      });
    }

    if (req.method === "POST" && action === "submit") {
      const { alphabet, number } = req.body || {};

      if (
        typeof alphabet !== "string" ||
        !/^[a-z]$/i.test(alphabet) ||
        number === "" ||
        number === null ||
        number === undefined ||
        !Number.isSafeInteger(Number(number))
      ) {
        return send(res, 400, {
          error: "Enter one alphabet and a valid whole number"
        });
      }

      await pool.query(`
        CREATE TABLE IF NOT EXISTS submissions (
          id SERIAL PRIMARY KEY,
          alphabet VARCHAR(1) NOT NULL,
          number BIGINT NOT NULL,
          created_at TIMESTAMPTZ DEFAULT NOW()
        )
      `);

      await pool.query(
        "INSERT INTO submissions (alphabet, number) VALUES ($1, $2)",
        [alphabet.toUpperCase(), Number(number)]
      );

      return send(res, 201, {
        message: "Submission saved successfully"
      });
    }

    if (req.method === "GET" && action === "submissions") {
      if (!getSession(req)) {
        return send(res, 401, {
          error: "Please log in as administrator"
        });
      }

      await pool.query(`
        CREATE TABLE IF NOT EXISTS submissions (
          id SERIAL PRIMARY KEY,
          alphabet VARCHAR(1) NOT NULL,
          number BIGINT NOT NULL,
          created_at TIMESTAMPTZ DEFAULT NOW()
        )
      `);

      const result = await pool.query(`
        SELECT id, alphabet, number, created_at
        FROM submissions
        ORDER BY id DESC
        LIMIT 1000
      `);

      return send(res, 200, {
        submissions: result.rows
      });
    }

    return send(res, 404, {
      error: "API action not found"
    });

  } catch (error) {
    console.error("API error:", error);
    return send(res, 500, {
      error: "Something went wrong on the server"
    });
  }
};

