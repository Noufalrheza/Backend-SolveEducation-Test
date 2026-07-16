import { describe, it, expect, afterAll } from "vitest";
import request from "supertest";
import fs from "fs";
import type { Express } from "express";
import type Database from "better-sqlite3";

// Use a unique test database per run to avoid stale data
const TEST_DB = `test-notes-${Date.now()}.db`;
process.env.DB_PATH = TEST_DB;

let app: Express;
let db: InstanceType<typeof Database>;

let aliceToken: string;
let bobToken: string;

// Dynamic import so process.env.DB_PATH is set before modules load
const setup = (async () => {
  const indexMod = await import("../src/index");
  const dbMod = await import("../src/db");
  app = indexMod.app;
  db = dbMod.db;
})();

afterAll(() => {
  if (db) db.close();
  try { fs.unlinkSync(TEST_DB); } catch {}
  try { fs.unlinkSync(TEST_DB + "-wal"); } catch {}
  try { fs.unlinkSync(TEST_DB + "-shm"); } catch {}
});

//  AUTH 

describe("POST /auth/login", () => {
  it("returns a token for valid credentials", async () => {
    await setup;
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "alice@example.com", password: "password1" });
    expect(res.status).toBe(200);
    expect(res.body.token).toBeDefined();
    aliceToken = res.body.token;
  });

  it("returns a token for bob too", async () => {
    await setup;
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "bob@example.com", password: "password2" });
    expect(res.status).toBe(200);
    expect(res.body.token).toBeDefined();
    bobToken = res.body.token;
  });

  it("rejects wrong password", async () => {
    await setup;
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "alice@example.com", password: "wrongpassword" });
    expect(res.status).toBe(401);
  });

  it("rejects non-existent user", async () => {
    await setup;
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "nobody@example.com", password: "password1" });
    expect(res.status).toBe(401);
  });

  it("returns 400 when email or password is missing", async () => {
    await setup;
    const res1 = await request(app).post("/auth/login").send({ email: "alice@example.com" });
    expect(res1.status).toBe(400);

    const res2 = await request(app).post("/auth/login").send({ password: "password1" });
    expect(res2.status).toBe(400);

    const res3 = await request(app).post("/auth/login").send({});
    expect(res3.status).toBe(400);
  });

  it("blocks SQL injection in email field", async () => {
    await setup;
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "' OR '1'='1' --", password: "anything" });
    expect(res.status).toBe(401);
    expect(res.body.token).toBeUndefined();
  });

  it("blocks SQL injection with UNION attack", async () => {
    await setup;
    const res = await request(app)
      .post("/auth/login")
      .send({ email: "' UNION SELECT 1,'admin@hack.com','fakehash' --", password: "x" });
    expect(res.status).toBe(401);
    expect(res.body.token).toBeUndefined();
  });
});

//  REGISTRATION 

describe("POST /users/register", () => {
  it("registers a new user", async () => {
    await setup;
    const res = await request(app)
      .post("/users/register")
      .send({ email: "newuser@example.com", password: "securepassword123" });
    expect(res.status).toBe(201);
    expect(res.body.ok).toBe(true);
  });

  it("rejects duplicate email", async () => {
    await setup;
    const res = await request(app)
      .post("/users/register")
      .send({ email: "alice@example.com", password: "securepassword123" });
    expect(res.status).toBe(409);
  });

  it("returns 400 for missing fields", async () => {
    await setup;
    const res = await request(app).post("/users/register").send({});
    expect(res.status).toBe(400);
  });

  it("rejects invalid email format", async () => {
    await setup;
    const res = await request(app)
      .post("/users/register")
      .send({ email: "not-an-email", password: "securepassword123" });
    expect(res.status).toBe(400);
  });

  it("rejects short password", async () => {
    await setup;
    const res = await request(app)
      .post("/users/register")
      .send({ email: "short@example.com", password: "123" });
    expect(res.status).toBe(400);
  });

  it("blocks SQL injection in registration", async () => {
    await setup;
    const res = await request(app)
      .post("/users/register")
      .send({ email: "'; DROP TABLE users; --", password: "securepassword123" });
    // Should be rejected by email validation, not executed as SQL
    expect(res.status).toBe(400);
  });

  it("stores password as bcrypt hash, not plaintext or MD5", async () => {
    await setup;
    const row = db.prepare("SELECT password FROM users WHERE email = ?").get("alice@example.com") as any;

    // bcrypt hashes start with $2a$ or $2b$
    expect(row.password).toMatch(/^\$2[ab]\$/);
    // Verify it's NOT an MD5 hash (32 hex chars)
    expect(row.password).not.toMatch(/^[a-f0-9]{32}$/);
  });
});

//  NOTES CRUD 

describe("GET /notes", () => {
  it("returns 401 without auth token", async () => {
    await setup;
    const res = await request(app).get("/notes");
    expect(res.status).toBe(401);
  });

  it("returns only the authenticated user's notes (not all notes)", async () => {
    await setup;
    // Alice should only see her own notes
    const aliceRes = await request(app)
      .get("/notes")
      .set("Authorization", `Bearer ${aliceToken}`);
    expect(aliceRes.status).toBe(200);
    expect(aliceRes.body).toBeInstanceOf(Array);

    // Every returned note should belong to Alice
    for (const note of aliceRes.body) {
      expect(note.author).toBe("alice@example.com");
    }

    // Bob should only see his own notes
    const bobRes = await request(app)
      .get("/notes")
      .set("Authorization", `Bearer ${bobToken}`);
    expect(bobRes.status).toBe(200);
    for (const note of bobRes.body) {
      expect(note.author).toBe("bob@example.com");
    }
  });
});

describe("GET /notes/:id", () => {
  it("returns a note owned by the user", async () => {
    await setup;
    // Alice's seeded note is id 1
    const res = await request(app)
      .get("/notes/1")
      .set("Authorization", `Bearer ${aliceToken}`);
    expect(res.status).toBe(200);
    expect(res.body.title).toBe("Alice note");
  });

  it("returns 404 when accessing another user's note (IDOR protection)", async () => {
    await setup;
    // Alice tries to access Bob's note (id 2)
    const res = await request(app)
      .get("/notes/2")
      .set("Authorization", `Bearer ${aliceToken}`);
    expect(res.status).toBe(404);
  });

  it("returns 404 for non-existent note", async () => {
    await setup;
    const res = await request(app)
      .get("/notes/9999")
      .set("Authorization", `Bearer ${aliceToken}`);
    expect(res.status).toBe(404);
  });

  it("returns 400 for non-numeric id", async () => {
    await setup;
    const res = await request(app)
      .get("/notes/abc")
      .set("Authorization", `Bearer ${aliceToken}`);
    expect(res.status).toBe(400);
  });

  it("blocks SQL injection in note id", async () => {
    await setup;
    const res = await request(app)
      .get("/notes/1 OR 1=1")
      .set("Authorization", `Bearer ${aliceToken}`);
    expect(res.status).toBe(400);
  });
});

describe("POST /notes", () => {
  it("creates a new note for the authenticated user", async () => {
    await setup;
    const res = await request(app)
      .post("/notes")
      .set("Authorization", `Bearer ${aliceToken}`)
      .send({ title: "Test note", body: "Test body" });
    expect(res.status).toBe(201);
    expect(res.body.id).toBeDefined();
  });

  it("returns 400 when title or body is missing", async () => {
    await setup;
    const res1 = await request(app)
      .post("/notes")
      .set("Authorization", `Bearer ${aliceToken}`)
      .send({ title: "No body" });
    expect(res1.status).toBe(400);

    const res2 = await request(app)
      .post("/notes")
      .set("Authorization", `Bearer ${aliceToken}`)
      .send({ body: "No title" });
    expect(res2.status).toBe(400);
  });

  it("created note is only visible to its author", async () => {
    await setup;
    // Alice creates a note
    const createRes = await request(app)
      .post("/notes")
      .set("Authorization", `Bearer ${aliceToken}`)
      .send({ title: "Alice private", body: "Secret content" });
    const noteId = createRes.body.id;

    // Bob cannot see it
    const bobRes = await request(app)
      .get(`/notes/${noteId}`)
      .set("Authorization", `Bearer ${bobToken}`);
    expect(bobRes.status).toBe(404);

    // Alice can see it
    const aliceRes = await request(app)
      .get(`/notes/${noteId}`)
      .set("Authorization", `Bearer ${aliceToken}`);
    expect(aliceRes.status).toBe(200);
    expect(aliceRes.body.title).toBe("Alice private");
  });
});

//  ERROR HANDLING 

describe("Error handling", () => {
  it("does not leak stack traces in error responses", async () => {
    await setup;
    // Send invalid JSON to trigger an error
    const res = await request(app)
      .post("/auth/login")
      .set("Content-Type", "application/json")
      .send("{ invalid json");
    // Even if it errors, the response should not contain a stack property
    if (res.status === 400 || res.status === 500) {
      expect(res.body.stack).toBeUndefined();
    }
  });
});
