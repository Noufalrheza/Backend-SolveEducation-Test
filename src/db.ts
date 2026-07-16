import Database from "better-sqlite3";
// 
// [CHANGED] Kode asli: import crypto from "crypto";
// [FIX] Ganti dari crypto (MD5) ke bcryptjs untuk password hashing yang aman.
//       MD5 terlalu cepat, tanpa salt, dan sudah dianggap broken sejak 2004.
//       Bcrypt sengaja lambat (10 rounds ≈ 100ms) dan otomatis pakai salt unik.
// 
import bcrypt from "bcryptjs";
import { config } from "./config";

export const db = new Database(config.dbPath);

// [ADDED] Enable WAL mode for better concurrent read performance
db.pragma("journal_mode = WAL");
// [ADDED] Enable foreign key enforcement (SQLite defaults to OFF)
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- 
    -- [CHANGED] Kode asli: email TEXT,
    -- [FIX] Tambah UNIQUE NOT NULL — mencegah duplikat email di level database
    --       dan memastikan email tidak boleh null.
    --       Kode asli hanya cek duplikat di level aplikasi (race condition possible).
    -- 
    email TEXT UNIQUE NOT NULL,
    -- [CHANGED] Kode asli: password TEXT
    -- [FIX] Tambah NOT NULL
    password TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    -- [CHANGED] Kode asli: user_id INTEGER,
    -- [FIX] Tambah NOT NULL + FOREIGN KEY untuk integritas data
    user_id INTEGER NOT NULL,
    -- [CHANGED] Kode asli: title TEXT, body TEXT (tanpa NOT NULL)
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    -- [ADDED] Foreign key memastikan user_id selalu merujuk ke user yang ada
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
`);

// 
// [CHANGED] Kode asli (BLOCKER — MD5 hashing):
//   export function hashPassword(s: string): string {
//     return crypto.createHash("md5").update(s).digest("hex");
//   }


// [FIX] Ganti ke bcrypt:
//   - bcrypt sengaja lambat (mencegah brute force)
//   - otomatis pakai salt unik per password
//   - 10 rounds = standar industri yang aman

export function hashPassword(plain: string): string {
  return bcrypt.hashSync(plain, config.bcryptRounds);
}

// [ADDED] Fungsi baru untuk verifikasi password saat login
// Kode asli langsung compare hash di SQL query (juga rentan SQL injection).
// Sekarang: ambil user by email dulu, lalu compare hash pakai bcrypt.

export function verifyPassword(plain: string, hash: string): boolean {
  return bcrypt.compareSync(plain, hash);
}

// Seed data — only runs on first startup when DB is empty
const count = db.prepare("SELECT COUNT(*) as c FROM users").get() as any;
if (count.c === 0) {
  db.prepare("INSERT INTO users (email, password) VALUES (?, ?)").run(
    "alice@example.com",
    hashPassword("password1")
  );
  db.prepare("INSERT INTO users (email, password) VALUES (?, ?)").run(
    "bob@example.com",
    hashPassword("password2")
  );
  db.prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)").run(
    1,
    "Alice note",
    "private thoughts"
  );
  db.prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)").run(
    2,
    "Bob note",
    "bob's secrets"
  );
}
