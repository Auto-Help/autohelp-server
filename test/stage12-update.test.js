// Updating a database of the previous version: a copy is made first, nothing
// in it is lost, and sign-ins keep working.
const { describe, test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const Database = require("better-sqlite3");
const { startServer, headIndexCopy, api } = require("./helpers");

const PREVIOUS = "d91d3bf"; // the version live before this one
const TABLES = ["users", "companies", "ratings", "vehicles", "service_plans", "service_records"];

describe("update from the previous version", () => {
  test("copy first, all old rows unchanged, one copy only, sign-in works", async () => {
    const old = headIndexCopy(PREVIOUS);
    let kept;
    try {
      const srv = await startServer({ script: old.file });
      try {
        const u = await api(srv.base, "POST", "/api/auth/register-user", { json: { firstName: "Ana", lastName: "B", username: "ana", email: "ana@example.at", password: "secret123", car_make: "VW", car_model: "Golf" } });
        assert.ok(u.status < 300, JSON.stringify(u.json));
        const c = await api(srv.base, "POST", "/api/auth/register-company", { json: { companyName: "Shop", phone: "+436601234567", address: "Ring 1, 1010 Wien", email: "shop@example.at", password: "secret123", categories: ["service"] } });
        assert.ok(c.status < 300, JSON.stringify(c.json));
        const r = await api(srv.base, "PUT", `/api/ratings/${c.json.company.id}`, { token: u.json.token, json: { value: 4 } });
        assert.ok(r.status < 300, JSON.stringify(r.json));
        kept = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "ah-old-"));
        const db = new Database(path.join(srv.dir, "test.sqlite"));
        db.prepare("VACUUM INTO ?").run(path.join(kept, "old.sqlite"));
        db.close();
      } finally {
        await srv.stop();
      }
      const rows = (file) => {
        const db = new Database(file, { readonly: true });
        try {
          return Object.fromEntries(TABLES.map((t) => [t, db.prepare(`SELECT * FROM ${t}`).all()]));
        } finally {
          db.close();
        }
      };
      const before = rows(path.join(kept, "old.sqlite"));
      assert.ok(before.users.length === 1 && before.companies.length === 1 && before.ratings.length === 1 && before.vehicles.length === 1);

      const now = await startServer({ prepare: ({ dir }) => fs.copyFileSync(path.join(kept, "old.sqlite"), path.join(dir, "test.sqlite")) });
      try {
        const copy = path.join(now.dir, "test.sqlite.before-2026-12");
        assert.deepEqual(rows(copy), before, "the copy is the old database");
        assert.equal((await api(now.base, "GET", "/health")).json.updateBackup, true);
        const after = rows(path.join(now.dir, "test.sqlite"));
        for (const t of TABLES) after[t].forEach((row, i) => assert.deepEqual({ ...row, ...before[t][i] }, row, t));
        for (const t of TABLES) assert.equal(after[t].length, before[t].length, t);
        const login = await api(now.base, "POST", "/api/auth/login-user", { json: { email: "ana@example.at", emailOrUsername: "ana@example.at", identifier: "ana@example.at", password: "secret123" } });
        assert.equal(login.status, 200, JSON.stringify(login.json));
      } finally {
        await now.stop();
      }
    } finally {
      old.cleanup();
      if (kept) fs.rmSync(kept, { recursive: true, force: true });
    }
  });

  test("a new, empty database needs no copy", async () => {
    const srv = await startServer();
    try {
      assert.equal((await api(srv.base, "GET", "/health")).json.updateBackup, false);
    } finally {
      await srv.stop();
    }
  });
});
