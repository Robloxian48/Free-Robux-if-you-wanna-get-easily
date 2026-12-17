const { Pool } = require("pg");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

function send(res, status, data) {
  res.status(status).json(data);
}

module.exports = async (req, res) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }

  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS submissions (
        id SERIAL PRIMARY KEY,
        alphabet VARCHAR(1) NOT NULL,
        number INTEGER NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);

    const action = req.query.action;

    if (req.method === "POST" && action === "submit") {
      const { alphabet, number } = req.body || {};

      if (
        typeof alphabet !== "string" ||
        !/^[a-z]$/i.test(alphabet) ||
        !Number.isSafeInteger(Number(number)) ||
        String(number).trim() === ""
      ) {
        return send(res, 400, { error: "Invalid alphabet or number" });
      }

      await pool.query(
        "INSERT INTO submissions (alphabet, number) VALUES ($1, $2)",
        [alphabet.toUpperCase(), Number(number)]
      );

      return send(res, 201, { message: "Submission saved!" });
    }

    if (req.method === "POST" && action === "login") {
      const { username, password } = req.body || {};

      if (
        !process.env.ADMIN_USERNAME ||
        !process.env.ADMIN_PASSWORD ||
        username !== process.env.ADMIN_USERNAME ||
        password !== process.env.ADMIN_PASSWORD
      ) {
        return send(res, 401, { error: "Access denied" });
      }

      return send(res, 200, { message: "Login successful" });
    }

    if (req.method === "GET" && action === "submissions") {
      const auth = req.headers.authorization || "";
      const expected = process.env.ADMIN_TOKEN;

      if (!expected || auth !== `Bearer ${expected}`) {
        return send(res, 401, { error: "Unauthorized" });
      }

      const result = await pool.query(
        "SELECT id, alphabet, number, created_at FROM submissions ORDER BY id DESC"
      );

      return send(res, 200, { submissions: result.rows });
    }

    return send(res, 404, { error: "Action not found" });

  } catch (error) {
    console.error(error);
    return send(res, 500, { error: "Server error" });
  }
};
