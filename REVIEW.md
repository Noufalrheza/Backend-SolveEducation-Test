# REVIEW.md — Code Review & Fix Report

## Issues Found (PR Review)

### 🔴 Blocker

| # | Issue | Location | Why It Matters | Fix |
|---|-------|----------|----------------|-----|
| 1 | **SQL Injection** — string interpolation in SQL queries | `auth.ts:13`, `users.ts:10`, `notes.ts:12,22` | Attacker can bypass auth, dump or delete the entire database with a single request. OWASP A03. | Replaced all with parameterized queries (`?` placeholders) |
| 2 | **MD5 password hashing** — fast, unsalted, broken | `db.ts:22` | A leaked DB can be fully cracked in seconds. MD5 is not a password algorithm. | Replaced with `bcrypt` (via `bcryptjs`), 10 rounds, auto-salted |
| 3 | **Broken authorization (IDOR)** — no ownership check on notes | `notes.ts:8,20-24` | Any authenticated user can read every other user's private notes. | Added `WHERE user_id = ?` filter using JWT `userId` on all note queries |

### 🟠 Should-Fix

| # | Issue | Location | Why It Matters | Fix |
|---|-------|----------|----------------|-----|
| 4 | **Stack trace leaked to client** | `index.ts:18` | Reveals file paths, library versions, code structure — information disclosure. | Log server-side, return generic `"internal server error"` to client |
| 5 | **JWT has no expiry** | `auth.ts:23` | Stolen tokens live forever with no way to force logout. | Added `{ expiresIn: "1h" }` |
| 6 | **Token logged to console** | `auth.ts:24` | Anyone with log access can steal user sessions. | Removed the log line entirely |
| 7 | **No input validation** | `auth.ts`, `users.ts`, `notes.ts` | Missing fields crash the server (DoS); garbage data enters DB. | Added checks: required fields, email format, password min length 8, title/body required |
| 8 | **CORS `origin:"*"` + `credentials:true`** | `index.ts:11` | Contradictory config — browsers reject this combo. Either broken or dangerously permissive. | Simplified to `cors()` (sensible defaults) |
| 9 | **N+1 query in GET /notes** | `notes.ts:10-14` | Runs 1 + N queries. Degrades linearly with data. | Replaced with a single `JOIN` query |

### 🟡 Nice-to-Have

| # | Issue | Location | Fix Applied? |
|---|-------|----------|-------------|
| 10 | Email column missing `UNIQUE` constraint | `db.ts:10` | ✅ Added `UNIQUE NOT NULL` |
| 11 | `.env` with secrets not in `.gitignore` | `.env`, `.gitignore` | ✅ Added `.env`, `*.db`, `dist/` to `.gitignore`; created `.env.example` |
| 12 | TypeScript `strict: false`, `any` everywhere | `tsconfig.json:5` | ❌ Not fixed — would require touching every file, low ROI for this time box |
| 13 | Test suite only checks `1+1=2` | `tests/notes.test.ts` | ✅ Replaced with 25 integration tests |

---

## Files Changed

| File | What Changed |
|------|-------------|
| `src/config.ts` | Added `bcryptRounds`; switched to getters so env vars are read at access time (test-friendly) |
| `src/db.ts` | MD5 → bcrypt; added `verifyPassword()`; `UNIQUE NOT NULL` on email; `FOREIGN KEY` on notes; WAL mode |
| `src/auth.ts` | Parameterized query; bcrypt verify; JWT expiry 1h; removed token log; input validation |
| `src/users.ts` | Parameterized query; bcrypt hash; email format + password length validation; returns 201 |
| `src/notes.ts` | Ownership filter on all queries (IDOR fix); parameterized queries; JOIN replaces N+1; 404 on missing; input validation; returns 201 |
| `src/index.ts` | Stack trace removed from error response; CORS simplified; exported `app` for testing; conditional `listen` |
| `.gitignore` | Added `.env`, `*.db`, `dist/` |
| `.env.example` | New — secret template without real values |
| `tests/notes.test.ts` | 25 integration tests covering auth, SQL injection, IDOR, validation, bcrypt, error handling |
| `package.json` | Added `bcryptjs`, `@types/bcryptjs`, `supertest`, `@types/supertest` |

---

## Test Output (`npm test`)

```
> notes-api@1.0.0 test
> vitest run

 RUN  v1.6.1

 ✓ tests/notes.test.ts  (25 tests) 849ms
   ✓ POST /auth/login
     ✓ returns a token for valid credentials
     ✓ returns a token for bob too
     ✓ rejects wrong password
     ✓ rejects non-existent user
     ✓ returns 400 when email or password is missing
     ✓ blocks SQL injection in email field
     ✓ blocks SQL injection with UNION attack
   ✓ POST /users/register
     ✓ registers a new user
     ✓ rejects duplicate email
     ✓ returns 400 for missing fields
     ✓ rejects invalid email format
     ✓ rejects short password
     ✓ blocks SQL injection in registration
     ✓ stores password as bcrypt hash, not plaintext or MD5
   ✓ GET /notes
     ✓ returns 401 without auth token
     ✓ returns only the authenticated user's notes (not all notes)
   ✓ GET /notes/:id
     ✓ returns a note owned by the user
     ✓ returns 404 when accessing another user's note (IDOR protection)
     ✓ returns 404 for non-existent note
     ✓ returns 400 for non-numeric id
     ✓ blocks SQL injection in note id
   ✓ POST /notes
     ✓ creates a new note for the authenticated user
     ✓ returns 400 when title or body is missing
     ✓ created note is only visible to its author
   ✓ Error handling
     ✓ does not leak stack traces in error responses

 Test Files  1 passed (1)
      Tests  25 passed (25)
```

---

## If This API Were Going to Production Tomorrow

If I could only insist on three things before deploying:

1. **Rate limiting on `/auth/login`** — Without it, an attacker can brute-force passwords at thousands of attempts per second. A simple `express-rate-limit` middleware (e.g., 5 attempts per 15 minutes per IP) would make this infeasible. This is the single highest-risk gap remaining after the fixes above.

2. **HTTPS everywhere** — Passwords, JWT tokens, and note content are all transmitted in plaintext over HTTP. Anyone on the same network (coffee shop WiFi, corporate proxy) can intercept them. TLS termination via a reverse proxy (nginx, Caddy) or a managed load balancer is table stakes for any API handling authentication.

3. **Structured logging and monitoring** — The current `console.log` approach loses context in production. Structured JSON logs (with request IDs, user IDs, timestamps) piped to a log aggregator, plus an error tracker like Sentry, would be essential for detecting attacks, debugging incidents, and meeting any compliance requirements.

---

## What I'd Do With More Time

- **Enable TypeScript `strict: true`** and replace all `any` casts with proper interfaces — this catches bugs at compile time.
- **Add `DELETE /notes/:id` and `PUT /notes/:id`** endpoints with ownership checks.
- **Add pagination** to `GET /notes` to prevent unbounded result sets.
- **Implement refresh tokens** so access tokens can be short-lived (15 min) without forcing re-login.
- **Add request ID middleware** for correlating logs across a single request lifecycle.
- **Use a validation library** like `zod` for consistent, declarative input validation.
- **Add database migrations** instead of `CREATE TABLE IF NOT EXISTS` for schema evolution.
