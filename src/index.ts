import express from "express";
import cors from "cors";
import { authRouter } from "./auth";
import { usersRouter } from "./users";
import { notesRouter } from "./notes";
import { config } from "./config";

const app = express();

app.use(express.json());

// 
// [CHANGED] Kode asli:
//   app.use(cors({ origin: "*", credentials: true }));
//
// [FIX] Kombinasi origin:"*" + credentials:true itu kontradiktif.
//       Browser akan menolak credentials (cookie/auth header) kalau origin wildcard.
//       Diganti ke cors() saja (default: allow all origins, tanpa credentials).
//       Di production, sebaiknya set origin spesifik: cors({ origin: "https://myapp.com" })
// 
app.use(cors());

app.use("/auth", authRouter);
app.use("/users", usersRouter);
app.use("/notes", notesRouter);

// 
// [CHANGED] Kode asli (Information Disclosure):
//   app.use((err: any, req: any, res: any, next: any) => {
//     res.status(500).json({ error: err.message, stack: err.stack });
//   });
//
// [FIX] Stack trace mengungkapkan path file, versi library, dan struktur kode.
//       Sekarang: log di server (untuk debugging), kirim pesan generik ke client.
// 
app.use((err: any, _req: any, res: any, _next: any) => {
  console.error(err.stack);
  res.status(500).json({ error: "internal server error" });
});

// [ADDED] Export app supaya bisa di-import oleh test suite (supertest)
export { app };

// [ADDED] Conditional listen — hanya start server kalau dijalankan langsung (npm start),
// tidak saat di-import oleh test. Tanpa ini, test akan menjalankan server sungguhan.
if (require.main === module) {
  app.listen(config.port, () => {
    console.log(`listening on ${config.port}`);
  });
}
