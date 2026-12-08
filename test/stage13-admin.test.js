// The owner's statistics page: password, correct numbers, and no personal data.
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Database = require("better-sqlite3");
const { startServer, headIndexCopy, api, request } = require("./helpers");

const PASSWORD = "owner-test-password";
const form = (p, fields, headers = {}) => ({
  method: "POST",
  path: p,
  headers: { "Content-Type": "application/x-www-form-urlencoded", ...headers },
  body: new URLSearchParams(fields).toString(),
});
async function signIn(srv, password = PASSWORD) {
  const r = await request(srv.base, form("/admin/login", { password }));
  return { status: r.status, text: r.text, cookie: String(r.headers["set-cookie"] || "").split(";")[0], raw: String(r.headers["set-cookie"] || "") };
}
const table = (html, id) =>
  [...html.match(new RegExp(`<table id="${id}">[\\s\\S]*?</table>`))[0].split("<tbody>")[1].matchAll(/<tr>([\s\S]*?)<\/tr>/g)].map((m) =>
    [...m[1].matchAll(/<t[hd][^>]*>([\s\S]*?)<\/t[hd]>/g)].map((c) => c[1].replace(/<[^>]+>/g, ""))
  );
const page = async (srv, cookie) => (await request(srv.base, { path: "/admin", headers: { Cookie: cookie } })).text;
const ip = (n) => ({ "X-Forwarded-For": `198.51.100.${n}` });
const newUser = async (srv, n) => {
  const r = await api(srv.base, "POST", "/api/auth/register-user", { headers: ip(n), json: { firstName: "Vorname", lastName: "Geheim", username: `person${n}`, email: `person${n}@example.at`, password: "secret123" } });
  assert.ok(r.status < 300, JSON.stringify(r.json));
  return r.json;
};
const newShop = async (srv, n, companyName) => {
  const r = await api(srv.base, "POST", "/api/auth/register-company", { headers: ip(n), json: { companyName, phone: "+436601234567", address: "Ring 1, 1010 Wien", email: `shop${n}@example.at`, password: "secret123", categories: ["service"] } });
  assert.ok(r.status < 300, JSON.stringify(r.json));
  return r.json;
};

describe("owner statistics: access", () => {
  let srv;
  before(async () => (srv = await startServer({ env: { ADMIN_PASSWORD: PASSWORD } })));
  after(async () => srv?.stop());

  test("without password only the sign-in form; wrong password and forged cookies are refused", async () => {
    const r = await request(srv.base, { path: "/admin" });
    assert.ok(r.text.includes('type="password"') && !r.text.includes("По месеци"));
    assert.match(r.headers["content-security-policy"], /default-src 'none'/);
    assert.equal(r.headers["cache-control"], "no-store");
    const bad = await signIn(srv, "wrong");
    assert.equal(bad.status, 401);
    assert.equal(bad.cookie, "");
    const u = await newUser(srv, 1);
    for (const c of ["ah_admin=x", `ah_admin=${u.token}`]) assert.ok(!(await page(srv, c)).includes("По месеци"));
  });

  test("right password (form posted by the page itself): page, safe cookie, sign-out", async () => {
    const r = await request(srv.base, form("/admin/login", { password: PASSWORD }, { Origin: "https://autohelp-server.onrender.com" }));
    assert.equal(r.status, 303);
    const raw = String(r.headers["set-cookie"]);
    for (const part of ["HttpOnly", "SameSite=Strict", "Secure", "Path=/admin"]) assert.ok(raw.includes(part), raw);
    assert.ok((await page(srv, raw.split(";")[0])).includes("По месеци"));
    const out = await request(srv.base, form("/admin/logout", {}));
    assert.match(String(out.headers["set-cookie"]), /ah_admin=; .*Max-Age=0/);
    // the owner's session is no app session
    const t = raw.split(";")[0].split("=")[1];
    assert.equal((await api(srv.base, "GET", "/api/user/me", { token: t })).status, 401);
    assert.ok(!srv.logs.includes(PASSWORD));
  });

  test("guessing is slowed down", async () => {
    let last;
    for (let i = 0; i < 8; i++) last = await request(srv.base, form("/admin/login", { password: `guess${i}` }, ip(50 + i)));
    assert.equal(last.status, 429);
  });

  test("off without a password or with a short one", async () => {
    for (const ADMIN_PASSWORD of [undefined, "short"]) {
      const off = await startServer({ env: { ADMIN_PASSWORD } });
      try {
        assert.equal((await request(off.base, { path: "/admin" })).status, 404);
        assert.equal((await request(off.base, form("/admin/login", { password: ADMIN_PASSWORD || "" }))).status, 404);
      } finally {
        await off.stop();
      }
    }
  });
});

describe("owner statistics: numbers", () => {
  test("each account once per day and month; totals survive deleted accounts; nobody is named", async () => {
    const srv = await startServer({ env: { ADMIN_PASSWORD: PASSWORD }, fakeClock: true });
    try {
      await srv.setNow(Date.UTC(2027, 0, 30, 10));
      const a = await newUser(srv, 1);
      const b = await newUser(srv, 2);
      const shop = await newShop(srv, 3, "Werk <b>Statt</b>");
      for (let i = 0; i < 3; i++) await api(srv.base, "GET", "/api/user/me", { token: a.token });
      await api(srv.base, "POST", `/api/companies/${shop.company.id}/view`);
      await api(srv.base, "POST", `/api/companies/${shop.company.id}/view`);
      await api(srv.base, "POST", `/api/companies/${shop.company.id}/call`);
      const q = await api(srv.base, "POST", `/api/companies/${shop.company.id}/inquiries`, { token: a.token, json: { message: "Haben Sie morgen Zeit?" } });
      assert.equal(q.status, 201);

      let html = await page(srv, (await signIn(srv)).cookie);
      // month | new drivers | new companies | active drivers | active companies | views | calls | enquiries | ratings | deleted
      assert.deepEqual(table(html, "months")[0], ["януари 2027", "2", "1", "2", "1", "2", "1", "1", "0", "0"]);
      assert.deepEqual(table(html, "days")[0].slice(0, 4), ["30.01.", "2", "1", "3"]);
      assert.deepEqual(table(html, "shops"), [["Werk &lt;b&gt;Statt&lt;/b&gt;", "2", "2", "1", "1", "1", "1"]]);
      for (const secret of ["Geheim", "person1", "example.at", "morgen Zeit", a.user.id]) assert.ok(!html.includes(secret), secret);

      // next day: one driver comes back; the month still counts them once
      await srv.setNow(Date.UTC(2027, 0, 31, 10));
      await api(srv.base, "GET", "/api/user/me", { token: a.token });
      html = await page(srv, (await signIn(srv)).cookie);
      assert.deepEqual(table(html, "days").slice(0, 2).map((r) => r.slice(0, 4)), [["31.01.", "1", "0", "1"], ["30.01.", "2", "1", "3"]]);
      assert.equal(table(html, "months")[0][3], "2");

      // next month: driver b and the company delete their accounts; January keeps its numbers
      await srv.setNow(Date.UTC(2027, 1, 2, 10));
      assert.equal((await api(srv.base, "DELETE", "/api/auth/delete-user", { token: b.token })).status, 200);
      assert.equal((await api(srv.base, "DELETE", "/api/auth/delete-company", { token: shop.token })).status, 200);
      html = await page(srv, (await signIn(srv)).cookie);
      const [feb, jan] = table(html, "months");
      assert.deepEqual(feb, ["февруари 2027", "0", "0", "1", "1", "0", "0", "0", "0", "2"]);
      assert.deepEqual(jan, ["януари 2027", "2", "1", "2", "1", "2", "1", "1", "0", "0"]);

      // marks and keys of finished periods are gone, and no mark contains an id
      const db = new Database(path.join(srv.dir, "test.sqlite"), { readonly: true });
      try {
        for (const t of ["usage_seen", "usage_keys"]) {
          const periods = db.prepare(`SELECT DISTINCT period FROM ${t}`).all().map((r) => r.period).sort();
          assert.deepEqual(periods, ["2027-02", "2027-02-02"], t);
        }
        const dump = JSON.stringify([db.prepare("SELECT * FROM usage_seen").all(), db.prepare("SELECT * FROM app_usage").all()]);
        assert.ok(!dump.includes(a.user.id) && !dump.includes(b.user.id));
      } finally {
        db.close();
      }
    } finally {
      await srv.stop();
    }
  });

  test("a restart on the same day does not count anybody twice", async () => {
    const keep = fs.mkdtempSync(path.join(os.tmpdir(), "ah-usage-"));
    const JWT_SECRET = "test-only-same-secret-for-both";
    try {
      const one = await startServer({ env: { ADMIN_PASSWORD: PASSWORD, JWT_SECRET } });
      let u;
      try {
        u = await newUser(one, 1);
        const db = new Database(path.join(one.dir, "test.sqlite"));
        db.prepare("VACUUM INTO ?").run(path.join(keep, "a.sqlite"));
        db.close();
      } finally {
        await one.stop();
      }
      const two = await startServer({ env: { ADMIN_PASSWORD: PASSWORD, JWT_SECRET }, prepare: ({ dir }) => fs.copyFileSync(path.join(keep, "a.sqlite"), path.join(dir, "test.sqlite")) });
      try {
        assert.equal((await api(two.base, "GET", "/api/user/me", { token: u.token })).status, 200);
        assert.equal(table(await page(two, (await signIn(two)).cookie), "days")[0][1], "1");
      } finally {
        await two.stop();
      }
    } finally {
      fs.rmSync(keep, { recursive: true, force: true });
    }
  });

  test("database of the version live before: old registrations by month, old views and calls as totals, this month's counts taken over", async () => {
    const old = headIndexCopy("28e2a1f");
    const keep = fs.mkdtempSync(path.join(os.tmpdir(), "ah-usage-"));
    try {
      const srv = await startServer({ script: old.file });
      try {
        await newUser(srv, 1);
        await newUser(srv, 2);
        const shop = await newShop(srv, 3, "Alt");
        await api(srv.base, "POST", `/api/companies/${shop.company.id}/view`);
        const db = new Database(path.join(srv.dir, "test.sqlite"));
        db.prepare("UPDATE companies SET viewCount = 1234, callCount = 56").run();
        db.prepare("UPDATE users SET createdAt = ? WHERE username = 'person1'").run(Date.UTC(2026, 5, 15));
        db.prepare("VACUUM INTO ?").run(path.join(keep, "a.sqlite"));
        db.close();
      } finally {
        await srv.stop();
      }
      const now = await startServer({ env: { ADMIN_PASSWORD: PASSWORD }, prepare: ({ dir }) => fs.copyFileSync(path.join(keep, "a.sqlite"), path.join(dir, "test.sqlite")) });
      try {
        const html = await page(now, (await signIn(now)).cookie);
        const months = table(html, "months");
        assert.deepEqual(months.at(-1), ["юни 2026", "1", "0", "–", "–", "–", "–", "–", "0", "–"]);
        assert.equal(months[0][5], "1", "views counted this month");
        assert.deepEqual(table(html, "shops")[0].slice(0, 4).map((x) => x.replace(/\D*(\d)\D*/g, "$1") || x), ["Alt", "1234", "1", "56"]);
      } finally {
        await now.stop();
      }
    } finally {
      old.cleanup();
      fs.rmSync(keep, { recursive: true, force: true });
    }
  });
});
