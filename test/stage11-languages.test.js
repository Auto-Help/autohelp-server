// The password-reset e-mail and the page behind its link in all eight app languages.
const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { startServer, startFakeSmtp, smtpEnv, request, api, waitFor } = require("./helpers");

const WORDS = {
  de: ["Passwort zurücksetzen", "30 Minuten"],
  en: ["Reset password", "30 minutes"],
  bg: ["Смяна на парола", "30 минути"],
  ro: ["Resetarea parolei", "30 de minute"],
  ru: ["Смена пароля", "30 минут"],
  sr: ["Promena lozinke", "30 minuta"],
  tr: ["Şifre sıfırlama", "30 dakika"],
  pl: ["Zmiana hasła", "30 minut"],
};

// body of a plain-text mail, quoted-printable or base64
function mailText(raw) {
  const [head, ...rest] = raw.split(/\r?\n\r?\n/);
  const body = rest.join("\n\n");
  if (/Content-Transfer-Encoding: base64/i.test(head)) return Buffer.from(body, "base64").toString("utf8");
  const bytes = body.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
  return Buffer.from(bytes, "latin1").toString("utf8");
}

describe("eight languages on the server", () => {
  let srv;
  let smtp;
  before(async () => {
    smtp = await startFakeSmtp();
    srv = await startServer({ env: { ...smtpEnv(smtp), TRUST_PROXY_HOPS: "1" } });
  });
  after(async () => {
    await srv?.stop();
    await smtp?.close();
  });

  for (const [i, [lang, [title, minutes]]] of Object.entries(Object.entries(WORDS))) {
    test(`${lang}: reset e-mail, its link and the page are in this language; the link works`, async () => {
      const headers = { "X-Forwarded-For": `198.51.100.${Number(i) + 1}` };
      const email = `user-${lang}@example.at`;
      const reg = await api(srv.base, "POST", "/api/auth/register-user", { headers, json: { firstName: "A", lastName: "B", username: `user${lang}`, email, password: "oldpass123" } });
      assert.ok(reg.status < 300, JSON.stringify(reg.json));
      const start = smtp.mails.length;
      await api(srv.base, "POST", "/api/auth/forgot-password", { headers, json: { email, lang } });
      await waitFor(() => smtp.mails.length > start);
      const text = mailText(smtp.mails.at(-1));
      assert.ok(text.includes(minutes), text);
      assert.ok(text.includes(`&lang=${lang}`), text);
      const token = text.match(/reset-password\?token=([0-9a-f]+)&/)[1];
      const page = await request(srv.base, { path: `/reset-password?token=${token}&lang=${lang}` });
      assert.ok(page.text.includes(`<html lang="${lang}">`) && page.text.includes(`<h2 style="margin:0 0 8px 0;">${title}</h2>`));
      assert.ok(page.text.includes(`autohelp:///reset-password?token=${token}"`), "the app link carries only the token");
      const reset = await api(srv.base, "POST", "/api/auth/reset-password", { headers, json: { token, newPassword: "newpass123" } });
      assert.equal(reset.status, 200);
    });
  }

  test("page without or with a strange language: browser language, else English", async () => {
    const lang = async (path, headers) => (await request(srv.base, { path, headers })).text.match(/<html lang="([^"]*)"/)[1];
    assert.equal(await lang("/reset-password?token=abc", { "Accept-Language": "pl-PL,pl;q=0.9" }), "pl");
    assert.equal(await lang("/reset-password?token=abc"), "en");
    assert.equal(await lang("/reset-password?token=abc&lang=%22%3E%3Cscript%3E"), "en");
    assert.equal(await lang("/reset-password?token=abc&lang=constructor"), "en");
  });
});
