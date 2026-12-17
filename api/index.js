
const { Pool } = require("pg");
const crypto = require("crypto");

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: { rejectUnauthorized: false },
    max: 3
});

const COOKIE = "tomadmin_session";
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

function sign(payload) {
    return crypto
        .createHmac("sha256", process.env.SESSION_SECRET)
        .update(payload)
        .digest("base64url");
}

function createSession() {
    const payload = Buffer.from(JSON.stringify({
        exp: Math.floor(Date.now() / 1000) + SESSION_DURATION
    })).toString("base64url");

    return payload + "." + sign(payload);
}

function validSession(req) {
    const cookies = req.headers.cookie || "";

    const entry = cookies.split(";")
        .map(v => v.trim())
        .find(v => v.startsWith(COOKIE + "="));

    if (!entry) return false;

    const token = entry.slice(COOKIE.length + 1);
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

function setCookie(res, token) {
    res.setHeader(
        "Set-Cookie",
        `${COOKIE}=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${SESSION_DURATION}`
    );
}

function clearCookie(res) {
    res.setHeader(
        "Set-Cookie",
        `${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`
    );
}

let initialized;

async function initializeDatabase() {
    if (!initialized) {
        initialized = (async () => {
            await pool.query(`
                CREATE TABLE IF NOT EXISTS submissions (
                    id BIGSERIAL PRIMARY KEY,
                    alphabet VARCHAR(1) NOT NULL,
                    number TEXT NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
            `);

            // Supports databases created by the earlier numeric version.
            await pool.query(`
                ALTER TABLE submissions
                ALTER COLUMN number TYPE TEXT
                USING number::TEXT
            `);
        })().catch(error => {
            initialized = null;
            throw error;
        });
    }

    return initialized;
}

module.exports = async (req, res) => {
    try {
        if (
            !process.env.DATABASE_URL ||
            !process.env.ADMIN_USERNAME ||
            !process.env.ADMIN_PASSWORD ||
            !process.env.SESSION_SECRET ||
            process.env.SESSION_SECRET.length < 32
        ) {
            return send(res, 500, {
                error: "Server environment variables are incomplete"
            });
        }

        const action = req.query.action;

        if (req.method === "POST") {
            const origin = req.headers.origin;
            const host = req.headers.host;

            if (origin) {
                try {
                    if (new URL(origin).host !== host) {
                        return send(res, 403, {
                            error: "Invalid request origin"
                        });
                    }
                } catch {
                    return send(res, 403, {
                        error: "Invalid request origin"
                    });
                }
            }
        }

        if (req.method === "POST" && action === "login") {
            const { username, password } = req.body || {};

            if (
                typeof username !== "string" ||
                typeof password !== "string" ||
                !safeEqual(username, process.env.ADMIN_USERNAME) ||
                !safeEqual(password, process.env.ADMIN_PASSWORD)
            ) {
                return send(res, 401, {
                    error: "Invalid admin username or password"
                });
            }

            setCookie(res, createSession());

            return send(res, 200, {
                message: "Login successful"
            });
        }

        if (req.method === "POST" && action === "logout") {
            clearCookie(res);

            return send(res, 200, {
                message: "Logged out"
            });
        }

        if (req.method === "POST" && action === "submit") {
            const { alphabet, number } = req.body || {};

            if (
                typeof alphabet !== "string" ||
                !/^[a-z]$/i.test(alphabet)
            ) {
                return send(res, 400, {
                    error: "Enter one alphabet from A to Z"
                });
            }

            if (
                typeof number !== "string" ||
                number.trim().length === 0 ||
                number.length > 500
            ) {
                return send(res, 400, {
                    error: "Enter text of up to 500 characters"
                });
            }

            await initializeDatabase();

            await pool.query(
                `INSERT INTO submissions (alphabet, number)
                 VALUES ($1, $2)`,
                [alphabet.toUpperCase(), number]
            );

            return send(res, 201, {
                message: "Submission saved successfully"
            });
        }

        if (req.method === "GET" && action === "submissions") {
            if (!validSession(req)) {
                return send(res, 401, {
                    error: "Please log in as administrator"
                });
            }

            await initializeDatabase();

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
            error: "Server error. Check Vercel function logs."
        });
    }
};
