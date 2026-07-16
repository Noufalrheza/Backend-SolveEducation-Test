import { Router, Request, Response } from "express";
import { db } from "./db";
import { authMiddleware } from "./auth";

export const notesRouter = Router();

// 
// [CHANGED] GET /notes
// Kode asli (BLOCKER — IDOR + N+1 Query):
//
//   notesRouter.get("/", authMiddleware, (req: any, res) => {
//     const notes = db.prepare("SELECT * FROM notes").all() as any[];
//     const result = notes.map((n) => {
//       const author = db
//         .prepare(`SELECT email FROM users WHERE id = ${n.user_id}`)
//         .get() as any;
//       return { ...n, author: author ? author.email : null };
//     });
//     res.json(result);
//   });
//
// Masalah:
//   1. IDOR: Mengembalikan SEMUA catatan dari SEMUA user — Alice bisa lihat catatan Bob
//   2. N+1 Query: 1 query ambil notes + N query ambil author = 1001 query untuk 1000 notes
//   3. String interpolation: `${n.user_id}` (dari DB, risiko lebih rendah tapi tetap bad practice)
//
// [FIX]:
//   1. Tambah WHERE user_id = ? — hanya catatan milik user yang login
//   2. Pakai JOIN — 1 query saja, tidak peduli berapa banyak notes
//   3. Parameterized query (?)
// 
notesRouter.get("/", authMiddleware, (req: any, res: Response) => {
  const notes = db
    .prepare(
      `SELECT notes.id, notes.title, notes.body, notes.user_id, users.email AS author
       FROM notes
       JOIN users ON notes.user_id = users.id
       WHERE notes.user_id = ?`
    )
    .all(req.user.userId);

  res.json(notes);
});

// 
// [CHANGED] GET /notes/:id
// Kode asli (BLOCKER — IDOR + SQL Injection):
//
//   notesRouter.get("/:id", authMiddleware, (req: any, res) => {
//     const note = db
//       .prepare(`SELECT * FROM notes WHERE id = ${req.params.id}`)
//       .get();
//     res.json(note);
//   });
//
// Masalah:
//   1. IDOR: Siapapun bisa akses catatan siapapun asal tahu ID-nya
//   2. SQL Injection: `${req.params.id}` langsung dari user input
//   3. Tidak ada 404: Kalau note tidak ada, response-nya `null/undefined`
//   4. Tidak ada validasi: ID non-numerik bisa crash atau error
//
// [FIX]:
//   1. Tambah AND user_id = ? — cek ownership
//   2. Parameterized query (?)
//   3. Return 404 kalau note tidak ditemukan
//   4. Validasi ID harus numerik
// 
notesRouter.get("/:id", authMiddleware, (req: any, res: Response) => {
  const id = Number(req.params.id);
  if (isNaN(id)) {
    return res.status(400).json({ error: "invalid note id" });
  }

  const note = db
    .prepare("SELECT * FROM notes WHERE id = ? AND user_id = ?")
    .get(id, req.user.userId);

  if (!note) {
    return res.status(404).json({ error: "note not found" });
  }

  res.json(note);
});

// 
// [CHANGED] POST /notes
// Kode asli:
//
//   notesRouter.post("/", authMiddleware, (req: any, res) => {
//     const { title, body } = req.body as any;
//     const info = db
//       .prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)")
//       .run(req.user.userId, title, body);
//     res.json({ id: info.lastInsertRowid });
//   });
//
// Masalah (minor):
//   1. Tidak ada validasi: title/body kosong bisa masuk DB
//   2. Status 200 bukan 201 Created
//
// [FIX]:
//   1. Validasi title dan body wajib diisi
//   2. Return 201 Created (REST convention)
// 
notesRouter.post("/", authMiddleware, (req: any, res: Response) => {
  const { title, body } = req.body ?? {};

  if (!title || !body) {
    return res.status(400).json({ error: "title and body are required" });
  }

  const info = db
    .prepare("INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)")
    .run(req.user.userId, title, body);

  res.status(201).json({ id: info.lastInsertRowid });
});
