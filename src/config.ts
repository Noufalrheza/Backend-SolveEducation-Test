
// [CHANGED] Kode asli menggunakan static properties:
//   export const config = {
//     jwtSecret: process.env.JWT_SECRET || "supersecret",
//     dbPath: process.env.DB_PATH || "notes.db",
//     port: Number(process.env.PORT) || 3000,
//   };

// [FIX] Diganti ke getter supaya env vars dibaca saat akses, bukan saat module load.
//       Ini penting agar test bisa set process.env.DB_PATH sebelum config dipakai.
//       Juga ditambah bcryptRounds untuk konfigurasi cost factor bcrypt.

export const config = {
  get jwtSecret() { return process.env.JWT_SECRET || "supersecret"; },
  get dbPath() { return process.env.DB_PATH || "notes.db"; },
  get port() { return Number(process.env.PORT) || 3000; },
  get bcryptRounds() { return Number(process.env.BCRYPT_ROUNDS) || 10; },
};
