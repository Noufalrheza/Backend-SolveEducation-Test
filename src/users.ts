import { Router, Request, Response } from "express";
import { db, hashPassword } from "./db";

export const usersRouter = Router();

// [ADDED] Regex sederhana untuk validasi format email
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

usersRouter.post("/register", (req: Request, res: Response) => {
  const { email, password } = req.body ?? {};

  // 
  // [ADDED] Input validation — kode asli tidak ada validasi sama sekali.
  // Tanpa ini:
  //   - Request kosong bisa crash server (DoS)
  //   - Email tidak valid bisa masuk DB (misal "abc123")
  //   - Password 1 karakter bisa lolos
  // 
  if (!email || !password) {
    return res.status(400).json({ error: "email and password are required" });
  }
  if (typeof email !== "string" || !EMAIL_REGEX.test(email)) {
    return res.status(400).json({ error: "invalid email format" });
  }
  if (typeof password !== "string" || password.length < 8) {
    return res.status(400).json({ error: "password must be at least 8 characters" });
  }

  // 
  // [CHANGED] Kode asli (BLOCKER — SQL Injection):
  //   const existing = db
  //     .prepare(`SELECT * FROM users WHERE email = '${email}'`)
  //     .get();
  //
  // [FIX] Parameterized query (?) — mencegah SQL injection.
  //       Juga ganti SELECT * ke SELECT id (lebih efisien, kita cuma perlu tahu ada/tidak).
  // 
  const existing = db
    .prepare("SELECT id FROM users WHERE email = ?")
    .get(email);
  if (existing) {
    return res.status(409).json({ error: "email taken" });
  }

  db.prepare("INSERT INTO users (email, password) VALUES (?, ?)").run(
    email,
    hashPassword(password)
  );
  // 
  // [CHANGED] Kode asli: res.json({ ok: true });
  // [FIX] Ganti ke status 201 (Created) — lebih sesuai REST convention.
  //       200 OK untuk GET/PUT, 201 Created untuk POST yang membuat resource baru.
  // 
  res.status(201).json({ ok: true });
});
