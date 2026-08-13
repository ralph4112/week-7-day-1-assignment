import express from "express";
import bcrypt from "bcryptjs";
import crypto from "crypto";

const app = express();
const PORT = 3000;
const BCRYPT_COST = 10;
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MS = 15 * 60 * 1000; // 15 minutes

// In-memory store for registered users (passwordHash is never sent in responses)
const users = [];

// Tracks failed logins per email: { count, lockedUntil }
const loginAttempts = new Map();

// Stores one-time password reset tokens until used or expired
const resetTokens = new Map(); // token -> { email, expiresAt }

let nextUserId = 1;

app.use(express.json());

// Basic email shape: local-part @ domain with at least one dot
const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function isValidEmail(email) {
  return typeof email === "string" && emailRegex.test(email.trim());
}

// Password must be 8+ chars with at least one uppercase letter and one digit
function isValidPassword(password) {
  return (
    typeof password === "string" &&
    password.length >= 8 &&
    /[A-Z]/.test(password) &&
    /[0-9]/.test(password)
  );
}

function isValidName(name) {
  return typeof name === "string" && name.trim().length >= 2;
}

// Strip the hash so API clients never see stored credentials
function publicUser(user) {
  return { id: user.id, email: user.email, name: user.name };
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function findUserByEmail(email) {
  const normalized = normalizeEmail(email);
  return users.find((u) => u.email === normalized);
}

// Returns remaining lockout minutes (rounded up) or null if not locked
function getLockoutMinutesRemaining(attempts) {
  if (!attempts?.lockedUntil) return null;
  const remainingMs = attempts.lockedUntil.getTime() - Date.now();
  if (remainingMs <= 0) return null;
  return Math.ceil(remainingMs / 60000);
}

function recordFailedLogin(email) {
  const current = loginAttempts.get(email) || { count: 0, lockedUntil: null };
  const count = current.count + 1;
  const lockedUntil =
    count >= MAX_FAILED_ATTEMPTS ? new Date(Date.now() + LOCKOUT_MS) : null;
  loginAttempts.set(email, { count, lockedUntil });
  return { count, lockedUntil };
}

// --- Task 2: Secure registration ---
app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, password, name } = req.body ?? {};

    if (!isValidEmail(email)) {
      return res.status(400).json({
        error: "Email must be a valid format (contains @ and a domain)",
      });
    }

    if (!isValidPassword(password)) {
      return res.status(400).json({
        error:
          "Password must be at least 8 characters, contain one uppercase letter and one number",
      });
    }

    if (!isValidName(name)) {
      return res.status(400).json({
        error: "Name must be at least 2 characters",
      });
    }

    const normalizedEmail = normalizeEmail(email);

    // Case-insensitive duplicate check against the in-memory users list
    if (users.some((u) => u.email === normalizedEmail)) {
      return res.status(409).json({ error: "Email already registered" });
    }

    // Hash before storing — never keep the plain password
    const passwordHash = await bcrypt.hash(password, BCRYPT_COST);
    const user = {
      id: nextUserId++,
      email: normalizedEmail,
      name: name.trim(),
      passwordHash,
    };
    users.push(user);

    return res.status(201).json({ user: publicUser(user) });
  } catch (err) {
    console.error("Register error:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// --- Task 3: Login with rate limiting ---
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body ?? {};

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required" });
    }

    const normalizedEmail = normalizeEmail(email);
    const attempts = loginAttempts.get(normalizedEmail);

    // Reject early if this email is still inside the lockout window
    const minutesLeft = getLockoutMinutesRemaining(attempts);
    if (minutesLeft !== null) {
      return res.status(429).json({
        error: `Account locked. Try again in ${minutesLeft} minutes.`,
      });
    }

    // Clear a stale lockout record once the lock window has passed
    if (attempts?.lockedUntil && attempts.lockedUntil <= new Date()) {
      loginAttempts.delete(normalizedEmail);
    }

    const user = findUserByEmail(normalizedEmail);
    // Same generic error for missing user or bad password (no enumeration)
    const invalidCreds = { error: "Invalid email or password" };

    // Compare only when the user exists; otherwise treat as a failed attempt
    const match = user
      ? await bcrypt.compare(password, user.passwordHash)
      : false;

    if (!match) {
      // 5th failure still returns 401; lock applies on the next request
      const updated = recordFailedLogin(normalizedEmail);
      return res.status(401).json({
        ...invalidCreds,
        attemptsRemaining: Math.max(0, MAX_FAILED_ATTEMPTS - updated.count),
      });
    }

    // Successful login clears the failure counter for this email
    loginAttempts.delete(normalizedEmail);

    return res.status(200).json({
      message: "Login successful",
      user: publicUser(user),
    });
  } catch (err) {
    console.error("Login error:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// --- Bonus: Forgot password — create a one-hour reset token ---
app.post("/api/auth/forgot-password", (req, res) => {
  try {
    const { email } = req.body ?? {};

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: "Valid email is required" });
    }

    const normalizedEmail = normalizeEmail(email);
    const user = findUserByEmail(normalizedEmail);

    // Always respond the same way so attackers cannot probe which emails exist
    const genericMessage = {
      message: "If that email is registered, a reset token has been sent",
    };

    if (!user) {
      return res.status(200).json(genericMessage);
    }

    // 32 random bytes as hex = 64-char unguessable reset token
    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 hour
    resetTokens.set(token, { email: normalizedEmail, expiresAt });

    // Simulate sending the token by email
    console.log(`[password-reset] token for ${normalizedEmail}: ${token}`);
    console.log(`[password-reset] expires at: ${expiresAt.toISOString()}`);

    return res.status(200).json(genericMessage);
  } catch (err) {
    console.error("Forgot password error:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

// --- Bonus: Reset password with a single-use token ---
app.post("/api/auth/reset-password", async (req, res) => {
  try {
    const { token, newPassword } = req.body ?? {};

    if (!token || typeof token !== "string") {
      return res.status(400).json({ error: "Reset token is required" });
    }

    if (!isValidPassword(newPassword)) {
      return res.status(400).json({
        error:
          "Password must be at least 8 characters, contain one uppercase letter and one number",
      });
    }

    const record = resetTokens.get(token);
    if (!record) {
      return res.status(400).json({ error: "Invalid or already used reset token" });
    }

    if (record.expiresAt < new Date()) {
      resetTokens.delete(token);
      return res.status(400).json({ error: "Reset token has expired" });
    }

    const user = findUserByEmail(record.email);
    if (!user) {
      resetTokens.delete(token);
      return res.status(400).json({ error: "Invalid or already used reset token" });
    }

    user.passwordHash = await bcrypt.hash(newPassword, BCRYPT_COST);
    // Invalidate so the token cannot be reused
    resetTokens.delete(token);
    // Clear any lockout so the user can sign in with the new password
    loginAttempts.delete(record.email);

    return res.status(200).json({ message: "Password reset successful" });
  } catch (err) {
    console.error("Reset password error:", err);
    return res.status(500).json({ error: "Internal server error" });
  }
});

app.listen(PORT, () => {
  console.log(`Auth server running at http://localhost:${PORT}`);
});
