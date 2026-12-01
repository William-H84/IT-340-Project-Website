// server.js

const express = require("express");
const crypto = require("crypto");

const pool = require("./database");
const { hashPassword, verifyPassword } = require("./password");

const app = express();
const PORT = 3000;

// Secret used to sign login session cookies.
// Set SESSION_SECRET as an environment variable before starting the server.
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
    throw new Error("SESSION_SECRET must be set to a random value of at least 32 characters.");
}

// Allow the server to receive JSON requests
app.use(express.json({ limit: "10kb" }));

// Create a signed session token
function createSession(userId) {
    const expires = Math.floor(Date.now() / 1000) + (60 * 60 * 2);

    const payload = `${userId}.${expires}`;

    const signature = crypto
        .createHmac("sha256", SESSION_SECRET)
        .update(payload)
        .digest("base64url");

    return `${payload}.${signature}`;
}

// Verify a session token
function verifySession(token) {
    if (typeof token !== "string") {
        return null;
    }

    const parts = token.split(".");

    if (parts.length !== 3) {
        return null;
    }

    const userId = Number(parts[0]);
    const expires = Number(parts[1]);
    const signature = parts[2];

    if (
        !Number.isSafeInteger(userId) ||
        userId <= 0 ||
        !Number.isSafeInteger(expires) ||
        expires <= Math.floor(Date.now() / 1000)
    ) {
        return null;
    }

    const payload = `${parts[0]}.${parts[1]}`;

    const expectedSignature = crypto
        .createHmac("sha256", SESSION_SECRET)
        .update(payload)
        .digest();

    let actualSignature;

    try {
        actualSignature = Buffer.from(signature, "base64url");
    } catch {
        return null;
    }

    if (
        actualSignature.length !== expectedSignature.length ||
        !crypto.timingSafeEqual(actualSignature, expectedSignature)
    ) {
        return null;
    }

    return userId;
}

// Read the Walstore session cookie
function getSessionToken(req) {
    const cookies = req.headers.cookie || "";

    const sessionCookie = cookies
        .split(";")
        .map(cookie => cookie.trim())
        .find(cookie => cookie.startsWith("walstore_session="));

    if (!sessionCookie) {
        return null;
    }

    return sessionCookie.substring("walstore_session=".length);
}

// Require a valid login session
function requireLogin(req, res, next) {
    const token = getSessionToken(req);
    const userId = verifySession(token);

    if (!userId) {
        return res.status(401).json({
            message: "Please log in to continue."
        });
    }

    req.userId = userId;
    next();
}

// Health check
app.get("/api/health", (req, res) => {
    res.json({
        message: "Walstore backend is running."
    });
});

// Register a new account
app.post("/api/register", async (req, res) => {
    try {
        const { username, email, password } = req.body;

        // Validate required fields
        if (
            typeof username !== "string" ||
            typeof email !== "string" ||
            typeof password !== "string"
        ) {
            return res.status(400).json({
                message: "Please provide a username, email, and password."
            });
        }

        const cleanUsername = username.trim();
        const cleanEmail = email.trim().toLowerCase();

        // Validate username
        if (!/^[A-Za-z0-9_]{3,50}$/.test(cleanUsername)) {
            return res.status(400).json({
                message: "Username must be 3-50 characters and contain only letters, numbers, and underscores."
            });
        }

        // Validate email
        if (
            cleanEmail.length > 255 ||
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)
        ) {
            return res.status(400).json({
                message: "Please provide a valid email address."
            });
        }

        // Validate password
        if (password.length < 12 || password.length > 128) {
            return res.status(400).json({
                message: "Password must be between 12 and 128 characters."
            });
        }

        // Generate the password hash and salt
        const passwordData = await hashPassword(password);

        // Save the new account using a parameterized query
        const sql = `
            INSERT INTO users
            (username, email, password_hash, password_salt)
            VALUES (?, ?, ?, ?)
        `;

        const [result] = await pool.execute(sql, [
            cleanUsername,
            cleanEmail,
            passwordData.hash,
            passwordData.salt
        ]);

        return res.status(201).json({
            message: "Account created successfully.",
            user: {
                id: result.insertId,
                username: cleanUsername,
                email: cleanEmail
            }
        });

    } catch (error) {
        if (error.code === "ER_DUP_ENTRY") {
            return res.status(409).json({
                message: "That username or email is already registered."
            });
        }

        console.error("Registration error:", error.message);

        return res.status(500).json({
            message: "Unable to create your account."
        });
    }
});

// Log in to an existing account
app.post("/api/login", async (req, res) => {
    try {
        const { identifier, password } = req.body;

        if (
            typeof identifier !== "string" ||
            typeof password !== "string" ||
            identifier.trim() === "" ||
            password.length === 0
        ) {
            return res.status(400).json({
                message: "Please provide your username or email and password."
            });
        }

        const cleanIdentifier = identifier.trim();

        // Find the account by username or email
        const sql = `
            SELECT id, username, email, password_hash, password_salt
            FROM users
            WHERE username = ? OR email = ?
            LIMIT 1
        `;

        const [rows] = await pool.execute(sql, [
            cleanIdentifier,
            cleanIdentifier.toLowerCase()
        ]);

        if (rows.length === 0) {
            return res.status(401).json({
                message: "Invalid username/email or password."
            });
        }

        const user = rows[0];

        // Verify the entered password
        const passwordMatches = await verifyPassword(
            password,
            user.password_hash,
            user.password_salt
        );

        if (!passwordMatches) {
            return res.status(401).json({
                message: "Invalid username/email or password."
            });
        }

        // Create a login session
        const token = createSession(user.id);

        const secureCookie = process.env.NODE_ENV === "production"
            ? "; Secure"
            : "";

        res.setHeader(
            "Set-Cookie",
            `walstore_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=7200${secureCookie}`
        );

        return res.json({
            message: "Login successful.",
            user: {
                id: user.id,
                username: user.username,
                email: user.email
            }
        });

    } catch (error) {
        console.error("Login error:", error.message);

        return res.status(500).json({
            message: "Unable to log in."
        });
    }
});

// Check whether the user is logged in
app.get("/api/me", requireLogin, async (req, res) => {
    try {
        const sql = `
            SELECT id, username, email
            FROM users
            WHERE id = ?
            LIMIT 1
        `;

        const [rows] = await pool.execute(sql, [req.userId]);

        if (rows.length === 0) {
            return res.status(401).json({
                message: "Account not found."
            });
        }

        return res.json({
            user: rows[0]
        });

    } catch (error) {
        console.error("Account lookup error:", error.message);

        return res.status(500).json({
            message: "Unable to retrieve account information."
        });
    }
});

// Log out
app.post("/api/logout", (req, res) => {
    res.setHeader(
        "Set-Cookie",
        "walstore_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
    );

    res.json({
        message: "Logout successful."
    });
});

// Start the backend server
app.listen(PORT, "0.0.0.0", () => {
    console.log(`Walstore backend running on port ${PORT}.`);
});
