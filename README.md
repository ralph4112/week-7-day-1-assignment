# Week 7, Day 1 Assignment: Password Hashing

Authentication utilities with **bcrypt** hashing, secure registration, login rate limiting, and an optional password-reset flow.

## Setup

```bash
npm install
```

Add `"type": "module"` to `package.json` (already set). Run:

```bash
# Task 1 demo
node hash-demo.js
# or
npm run hash-demo

# Tasks 2–3 + bonus API
node server.js
# or
npm start
```

Server listens on `http://localhost:3000`.

## Project Structure

```
week-7-day-1-assignment/
├── hash-demo.js    # Task 1: bcrypt hash / compare demo
├── server.js       # Tasks 2–3 + bonus auth API
├── package.json
└── README.md
```

## Task 1 — Hash Demo

```bash
node hash-demo.js
```

Sample output (hashes change every run because bcrypt salts):

```text
Password: "Nairobi2026!" -> Hash: $2b$10$...
Password: "securePass123" -> Hash: $2b$10$...
...

Same password, different hashes:
"Nairobi2026!" -> Hash 1: $2b$10$...
"Nairobi2026!" -> Hash 2: $2b$10$...
Hashes are different: true

Verification:
"Nairobi2026!" vs Hash: true
"wrongPassword" vs Hash: false
...
```

## Task 2 — Register

```bash
# Valid registration
curl -s -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "wanjiku@mail.com", "password": "Secure123", "name": "Wanjiku"}'
```

Sample response (`201`):

```json
{ "user": { "id": 1, "email": "wanjiku@mail.com", "name": "Wanjiku" } }
```

```bash
# Duplicate email
curl -s -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "wanjiku@mail.com", "password": "AnotherPass1", "name": "Another Wanjiku"}'
```

Sample response (`409`):

```json
{ "error": "Email already registered" }
```

```bash
# Weak password
curl -s -X POST http://localhost:3000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email": "ochieng@mail.com", "password": "short", "name": "Ochieng"}'
```

Sample response (`400`):

```json
{
  "error": "Password must be at least 8 characters, contain one uppercase letter and one number"
}
```

## Task 3 — Login + Rate Limiting

```bash
# Correct login
curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "wanjiku@mail.com", "password": "Secure123"}'
```

Sample response (`200`):

```json
{
  "message": "Login successful",
  "user": { "id": 1, "email": "wanjiku@mail.com", "name": "Wanjiku" }
}
```

```bash
# Wrong password (repeat up to 5 times)
curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "wanjiku@mail.com", "password": "wrongPassword"}'
```

Sample response (`401`, attempts 1–5):

```json
{ "error": "Invalid email or password", "attemptsRemaining": 4 }
```

```bash
# 6th failed attempt (account locked)
curl -s -X POST http://localhost:3000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "wanjiku@mail.com", "password": "wrongPassword"}'
```

Sample response (`429`):

```json
{ "error": "Account locked. Try again in 15 minutes." }
```

##  Password Reset

```bash
# Request reset (token is printed in the server console)
curl -s -X POST http://localhost:3000/api/auth/forgot-password \
  -H "Content-Type: application/json" \
  -d '{"email": "wanjiku@mail.com"}'
```

Sample response (`200`):

```json
{ "message": "If that email is registered, a reset token has been sent" }
```

```bash
# Reset with the token from the server logs
curl -s -X POST http://localhost:3000/api/auth/reset-password \
  -H "Content-Type: application/json" \
  -d '{"token": "PASTE_TOKEN_HERE", "newPassword": "NewSecure1"}'
```

Sample response (`200`):

```json
{ "message": "Password reset successful" }
```

Expired token → `400` `{ "error": "Reset token has expired" }`.

## Security Notes

- Passwords are hashed with bcrypt (cost factor 10); plain text is never stored or returned.
- Login failures use one generic message to avoid user enumeration.
- After 5 failed attempts per email, the account locks for 15 minutes.
- Reset tokens are random (`crypto.randomBytes(32)`), expire in 1 hour, and are single-use.
