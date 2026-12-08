// Search, map, nearest without car washes, review texts with moderation,
// enquiries, monthly statistics and the one-time position fix.
"use strict";
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const { startServer, startFakeSmtp, smtpEnv, api, request, waitFor, SERVER_DIR } = require("./helpers");
const Database = require(path.join(SERVER_DIR, "node_modules", "better-sqlite3"));

// Readable text of a captured mail (nodemailer picks quoted-printable or base64).
function mailText(mail) {
  const [head, ...rest] = mail.split("\n\n");
  const body = rest.join("\n\n");
  if (/Content-Transfer-Encoding: base64/i.test(head)) return Buffer.from(body, "base64").toString("utf8");
  const bytes = body.replace(/=\n/g, "").replace(/=([0-9A-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  return Buffer.from(bytes, "latin1").toString("utf8");
}

describe("search, reviews, enquiries, statistics", () => {
  let s;
  let smtp;
  let ip = 0;
  const call = (method, p, o = {}) => api(s.base, method, p, { ...o, headers: { "X-Forwarded-For": `10.1.0.${++ip % 250}`, ...o.headers } });
  const company = async (companyName, address, categories, lat, lng) => {
    const r = await call("POST", "/api/auth/register-company", {
      json: { companyName, address, phone: "+436601234567", email: `c${ip}@example.com`, password: "secret12", categories, lat, lng },
    });
    assert.equal(r.status, 200, r.text);
    return { id: r.json.company.id, token: r.json.token, email: r.json.company.email };
  };
  const user = async (firstName, lastName) => {
    const n = ip;
    const r = await call("POST", "/api/auth/register-user", { json: { firstName, lastName, username: `user${n}`, email: `u${n}@example.com`, password: "secret12" } });
    assert.equal(r.status, 200, r.text);
    return { token: r.json.token, email: `u${n}@example.com` };
  };
  let voes, wash, tires, noPos, ana, ben;
  before(async () => {
    smtp = await startFakeSmtp();
    s = await startServer({ env: { ...smtpEnv(smtp), MODERATION_EMAIL: "owner@example.com" }, fakeClock: true });
    voes = await company("Müller KFZ", "Ortsstraße 18a, 2331 Vösendorf", ["service"], 48.1247, 16.3222);
    wash = await company("Blitz Wash", "Stephansplatz 1, 1010 Wien", ["wash"], 48.2085, 16.3731);
    tires = await company("Reifen Wien", "Ring 5, 1010 Wien", ["tires", "wash"], 48.215, 16.36);
    noPos = await company("Ohne Position", "Gasse 1, 1100 Wien", ["service"]);
    ana = await user("Ana", "ivanova");
    ben = await user("Ben", "Bauer");
  });
  after(async () => {
    await s?.stop();
    await smtp?.close();
  });
  const names = (r) => r.json.items.map((i) => i.companyName).sort();

  test("search by name or town: accents, ß and foreign city names; all words must match", async () => {
    const q = async (text, extra = "") => names(await call("GET", `/api/companies?q=${encodeURIComponent(text)}${extra}`));
    assert.deepEqual(await q("vosendorf"), ["Müller KFZ"]);
    assert.deepEqual(await q("MULLER ortsstrasse"), ["Müller KFZ"]);
    assert.deepEqual(await q("Виена"), ["Blitz Wash", "Ohne Position", "Reifen Wien"]);
    assert.deepEqual(await q("beč reifen"), ["Reifen Wien"]);
    assert.deepEqual(await q("1010", "&category=tires"), ["Reifen Wien"]);
    assert.deepEqual(await q("graz"), []);
    assert.equal((await q("")).length, 4);
    assert.equal((await q("%_'\"")).length, 4, "only punctuation = no filter");
  });

  test("map: only companies with a position, no contact data", async () => {
    const r = await call("GET", "/api/companies/map");
    assert.deepEqual(names(r), ["Blitz Wash", "Müller KFZ", "Reifen Wien"]);
    assert.ok(r.json.items.every((i) => !("email" in i) && !("phone" in i)));
    assert.deepEqual(names(await call("GET", "/api/companies/map?category=service")), ["Müller KFZ"]);
  });

  test("nearest: ?exclude=wash skips pure car washes; without it nothing changes", async () => {
    const at = "/api/companies/nearest?lat=48.2085&lng=16.3731";
    assert.equal((await call("GET", at)).json.item.id, wash.id);
    assert.equal((await call("GET", `${at}&exclude=wash`)).json.item.id, tires.id);
  });

  test("review text: optional, kept when only the stars change, removable; author shortened", async () => {
    const put = (u, json) => call("PUT", `/api/ratings/${voes.id}`, { token: u.token, json });
    const list = async () => (await call("GET", `/api/companies/${voes.id}/reviews`)).json;
    assert.equal((await put(ben, { value: 4 })).status, 200);
    assert.equal((await list()).total, 0, "stars only is not a review");
    assert.equal((await put(ana, { value: 5, comment: "  Бързо и <b>точно</b>\u0000  " })).status, 200);
    let l = await list();
    assert.deepEqual(l.items.map((i) => [i.author, i.value, i.comment]), [["Ana I.", 5, "Бързо и <b>точно</b>"]]);
    await put(ana, { value: 3 });
    l = await list();
    assert.deepEqual([l.items[0].value, l.items[0].comment], [3, "Бързо и <b>точно</b>"]);
    assert.equal((await put(ana, { value: 3, comment: "visit www.spam.com" })).json.error, "LINKS_NOT_ALLOWED");
    assert.equal((await put(ana, { value: 3, comment: "x".repeat(1001) })).json.error, "INVALID_COMMENT");
    assert.equal((await put(ana, { value: 3, comment: { a: 1 } })).json.error, "INVALID_COMMENT");
    await put(ana, { value: 3, comment: "" });
    assert.equal((await list()).total, 0);
    assert.equal((await call("GET", `/api/ratings/stats/${voes.id}`)).json.votes, 2, "the stars stay");
  });

  test("report: one mail to the operator; opening the link changes nothing, the button hides the text for good", async () => {
    await call("PUT", `/api/ratings/${voes.id}`, { token: ana.token, json: { value: 1, comment: "<script>alert(1)</script> schlecht" } });
    const id = (await call("GET", `/api/companies/${voes.id}/reviews`)).json.items[0].id;
    assert.equal((await call("POST", `/api/reviews/${id}/report`)).status, 401);
    smtp.mails.length = 0;
    assert.equal((await call("POST", `/api/reviews/${id}/report`, { token: voes.token })).status, 200);
    assert.equal((await call("POST", `/api/reviews/${id}/report`, { token: ben.token })).status, 200);
    assert.ok(await waitFor(() => smtp.mails.length >= 1));
    const token = mailText(smtp.mails[0]).match(/moderation\/review\?token=(\S+)/)[1];
    const page = await request(s.base, { path: `/moderation/review?token=${token}` });
    assert.equal(page.status, 200);
    assert.ok(!page.text.includes("<script>") && page.text.includes("&lt;script&gt;"));
    assert.equal((await call("GET", `/api/companies/${voes.id}/reviews`)).json.total, 1);

    const post = (tok, action) =>
      request(s.base, { method: "POST", path: "/moderation/review", headers: { "Content-Type": "application/x-www-form-urlencoded", Origin: "null" }, body: `token=${tok}&action=${action}` });
    assert.equal((await post(ana.token, "hide")).status, 400, "a login token is no moderation token");
    assert.equal((await call("GET", "/api/user/me", { token })).status, 401, "and the other way round");
    assert.equal((await post(token, "hide")).status, 200);
    assert.equal((await call("GET", `/api/companies/${voes.id}/reviews`)).json.total, 0);
    await call("PUT", `/api/ratings/${voes.id}`, { token: ana.token, json: { value: 1, comment: "noch einmal" } });
    assert.equal((await call("GET", `/api/companies/${voes.id}/reviews`)).json.total, 0);
    await new Promise((r) => setTimeout(r, 200));
    assert.equal(smtp.mails.length, 1, "a second report sends no second mail");
  });

  test("enquiry: sent, read, answered once; private to the two sides; no e-mail address shown", async () => {
    smtp.mails.length = 0;
    const url = `/api/companies/${tires.id}/inquiries`;
    const json = { message: "Haben Sie Winterreifen 205/55 R16?", phone: "0660 123 45 67", lang: "bg", clientRef: "ref-12345678" };
    assert.equal((await call("POST", url, { json })).status, 401);
    assert.equal((await call("POST", url, { token: tires.token, json })).status, 401, "companies can't enquire");
    assert.equal((await call("POST", url, { token: ana.token, json: { message: "kurz" } })).json.error, "INVALID_MESSAGE");
    assert.equal((await call("POST", url, { token: ana.token, json: { ...json, phone: "abc" } })).json.error, "PHONE_INVALID");
    const a = await call("POST", url, { token: ana.token, json });
    assert.equal(a.status, 201);
    assert.equal((await call("POST", url, { token: ana.token, json })).json.inquiry.id, a.json.inquiry.id, "resent request: no duplicate");

    const inbox = (await call("GET", "/api/company/inquiries", { token: tires.token })).json;
    assert.deepEqual([inbox.items.length, inbox.unread], [1, 1]);
    assert.deepEqual([inbox.items[0].customerName, inbox.items[0].phone], ["Ana ivanova", "06601234567"]);
    assert.ok(!JSON.stringify(inbox).includes(ana.email));
    const own = `/api/company/inquiries/${a.json.inquiry.id}`;
    for (const [m, p, j] of [["POST", "/read"], ["POST", "/reply", { text: "hi" }], ["DELETE", ""]]) {
      assert.equal((await call(m, own + p, { token: wash.token, json: j })).status, 404, "another company");
    }
    assert.equal((await call("POST", `${own}/read`, { token: tires.token })).status, 200);
    assert.equal((await call("GET", "/api/company/inquiries", { token: tires.token })).json.unread, 0);
    assert.equal((await call("POST", `${own}/reply`, { token: tires.token, json: { text: "Ja, 4 Stück lagernd." } })).status, 200);
    assert.equal((await call("POST", `${own}/reply`, { token: tires.token, json: { text: "x" } })).json.error, "ALREADY_REPLIED");

    const mine = () => call("GET", "/api/user/inquiries", { token: ana.token });
    let r = (await mine()).json.items[0];
    assert.deepEqual([r.reply, r.isNew, r.companyName], ["Ja, 4 Stück lagernd.", true, "Reifen Wien"]);
    assert.equal((await mine()).json.items[0].isNew, false);
    assert.equal((await call("GET", "/api/user/inquiries", { token: ben.token })).json.items.length, 0);

    assert.ok(await waitFor(() => smtp.mails.length === 2));
    const texts = smtp.mails.map(mailText);
    assert.ok(texts.every((t) => !t.includes("205/55") && !t.includes("lagernd")), "no message text in e-mails");
    assert.ok(texts.some((t) => t.includes("Моите запитвания")), "reply mail in the driver's language");

    assert.equal((await call("DELETE", own, { token: tires.token })).status, 200);
    assert.equal((await call("GET", "/api/company/inquiries", { token: tires.token })).json.items.length, 0);
    assert.equal((await mine()).json.items.length, 1, "the driver keeps it");
    assert.equal((await call("DELETE", `/api/user/inquiries/${a.json.inquiry.id}`, { token: ben.token })).status, 404);
    assert.equal((await call("DELETE", `/api/user/inquiries/${a.json.inquiry.id}`, { token: ana.token })).status, 200);
    assert.equal((await mine()).json.items.length, 0);
  });

  test("enquiry limits: 3 per company and day, 5 per hour", async () => {
    const send = (c) => call("POST", `/api/companies/${c.id}/inquiries`, { token: ben.token, json: { message: "Bitte um einen Termin" } });
    for (let i = 0; i < 3; i++) assert.equal((await send(voes)).status, 201);
    assert.equal((await send(voes)).status, 429);
    assert.equal((await send(wash)).status, 201);
    assert.equal((await send(wash)).status, 201);
    assert.equal((await send(noPos)).status, 429);
  });

  test("monthly statistics: own company only, six months, a new month starts at zero", async () => {
    const c = await company("Stat GmbH", "Weg 1, 1010 Wien", ["service"], 48.2, 16.3);
    const months = async () => (await call("GET", "/api/company/stats/monthly", { token: c.token })).json.months;
    assert.equal((await call("GET", "/api/company/stats/monthly", { token: ana.token })).status, 401);
    await s.setNow(Date.UTC(2027, 0, 31, 22, 30)); // 23:30 on 31 January in Vienna
    const token = (await call("POST", "/api/auth/login-company", { json: { email: c.email, password: "secret12" } })).json.token;
    c.token = token;
    await call("POST", `/api/companies/${c.id}/view`);
    await call("POST", `/api/companies/${c.id}/view`);
    await call("POST", `/api/companies/${c.id}/call`);
    await s.setNow(Date.UTC(2027, 0, 31, 23, 30)); // already February in Vienna
    await call("POST", `/api/companies/${c.id}/view`);
    const m = await months();
    assert.deepEqual(m.map((x) => x.month), ["2026-09", "2026-10", "2026-11", "2026-12", "2027-01", "2027-02"]);
    assert.deepEqual(m.slice(-2), [{ month: "2027-01", views: 2, calls: 1, inquiries: 0 }, { month: "2027-02", views: 1, calls: 0, inquiries: 0 }]);
    const total = (await call("GET", `/api/ratings/stats/${c.id}`)).json;
    assert.deepEqual([total.views, total.calls], [3, 1], "all-time totals as before");
  });

  test("deleting an account removes its reviews, enquiries and statistics", async () => {
    const c = await company("Weg GmbH", "Weg 2, 1010 Wien", ["service"], 48.2, 16.3);
    const u = await user("Cem", "Can");
    await call("PUT", `/api/ratings/${c.id}`, { token: u.token, json: { value: 5, comment: "Sehr gut gemacht" } });
    await call("POST", `/api/companies/${c.id}/inquiries`, { token: u.token, json: { message: "Bitte um einen Termin" } });
    assert.equal((await call("DELETE", "/api/auth/delete-user", { token: u.token })).status, 200);
    assert.equal((await call("GET", `/api/companies/${c.id}/reviews`)).json.total, 0);
    assert.equal((await call("GET", "/api/company/inquiries", { token: c.token })).json.items.length, 0);
    assert.equal((await call("DELETE", "/api/auth/delete-company", { token: c.token })).status, 200);
    const db = new Database(path.join(s.dir, "test.sqlite"), { readonly: true });
    assert.equal(db.prepare("SELECT COUNT(*) n FROM company_monthly_stats WHERE companyId = ?").get(c.id).n, 0);
    db.close();
  });
});

test("position fix: only an unchanged address without a position; once per database", async () => {
  const rows = [
    ["c_24dedcd93d977b6efdda", "Muhrengasse 55, 1100 Wien, Österreich", null, null],
    ["c_716b8ba681291a841c7d", "Triester Straße 220, 1230 Wien, Österreich", 48.5, 16.5], // set by the company
    ["c_94952d3d5d66ff4db4b8", "Umgezogen 1, 1010 Wien", null, null], // moved since
  ];
  const s = await startServer({
    prepare: ({ dir }) => {
      const db = new Database(path.join(dir, "test.sqlite"));
      db.exec("CREATE TABLE companies (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, companyName TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL, passwordHash TEXT NOT NULL, categoriesJson TEXT NOT NULL, createdAt INTEGER NOT NULL, lat REAL, lng REAL)");
      for (const [id, address, lat, lng] of rows) db.prepare("INSERT INTO companies VALUES (?,?,?,?,?,?,?,?,?,?)").run(id, `${id}@example.com`, id, "+43660123456", address, "x", '["service"]', 1, lat, lng);
      db.close();
    },
  });
  try {
    const pos = async (i) => {
      const c = (await api(s.base, "GET", `/api/companies/${rows[i][0]}`)).json.item;
      return [c.lat, c.lng];
    };
    assert.deepEqual(await pos(0), [48.169351, 16.37223]);
    assert.deepEqual(await pos(1), [48.5, 16.5]);
    assert.deepEqual(await pos(2), [null, null]);
    const db = new Database(path.join(s.dir, "test.sqlite"), { readonly: true });
    assert.equal(db.prepare("SELECT COUNT(*) n FROM data_fixes WHERE name = 'positions-2026-12'").get().n, 1);
    db.close();
  } finally {
    await s.stop();
  }
});
