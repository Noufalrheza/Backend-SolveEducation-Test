import { Router, Request, Response } from "express";
import jwt from "jsonwebtoken";

// [CHANGED] Kode asli: import { db, hashPassword } from "./db";
// [FIX] Ganti hashPassword ke verifyPassword — karena sekarang pakai bcrypt,
//       kita tidak bisa compare hash langsung di SQL (bcrypt hash berbeda tiap kali).
//       Harus ambil user dulu, lalu compare hash pakai bcrypt.compareSync().

import { db, verifyPassword } from "./db";
import { config } from "./config";

export const authRouter = Router();

authRouter.post("/login", (req: Request, res: Response) => {
  const { email, password } = req.body ?? {};

  
  // [ADDED] Input validation — kode asli tidak ada validasi sama sekali.
  // Tanpa ini, request tanpa body bisa crash server (DoS).
  
  if (!email || !password) {
    return res.status(400).json({ error: "email and password are required" });
  }

  
  // [CHANGED] Kode asli (BLOCKER — SQL Injection):
  //   const row = db
  //     .prepare(
  //       `SELECT * FROM users WHERE email = '${email}' AND password = '${hashPassword(password)}'`
  //     )
  //     .get() as any;
  //
  // [FIX] 2 perubahan:
  //   1. Parameterized query (?) — mencegah SQL injection
  //   2. Query hanya by email, lalu verify password terpisah pakai bcrypt
  //      (karena bcrypt hash berbeda tiap kali, tidak bisa compare di SQL)
  
  const row = db
    .prepare("SELECT * FROM users WHERE email = ?")
    .get(email) as any;

  if (!row || !verifyPassword(password, row.password)) {
    return res.status(401).json({ error: "invalid credentials" });
  }

  
  // [CHANGED] Kode asli:
  //   const token = jwt.sign({ userId: row.id, email: row.email }, config.jwtSecret);
  // [FIX] Tambah { expiresIn: "1h" } — token asli berlaku SELAMANYA.
  //       Kalau token dicuri, tidak bisa di-revoke atau expire.
  
  const token = jwt.sign(
    { userId: row.id, email: row.email },
    config.jwtSecret,
    { expiresIn: "1h" }
  );

  
  // [REMOVED] Kode asli:
  //   console.log("issued token for", email, token);
  // [FIX] Token lengkap dicetak di log = siapapun yang akses log bisa
  //       mencuri session user. Baris ini dihapus sepenuhnya.
  

  res.json({ token });
});

export function authMiddleware(req: any, res: any, next: any) {
  const header = req.headers.authorization || "";
  const token = header.replace("Bearer ", "");
  try {
    const payload = jwt.verify(token, config.jwtSecret);
    req.user = payload;
    next();
  } catch (e) {
    res.status(401).json({ error: "unauthorized" });
  }
}
