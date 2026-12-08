// AutoHelp-server/index.js
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const nodemailer = require("nodemailer");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const morgan = require("morgan");
const helmet = require("helmet");
const fs = require("fs");
const path = require("path");

// ✅ UPLOAD (LOCAL /data/uploads on Render Persistent Disk)
const multer = require("multer");
const { imageSize } = require("image-size");

const app = express();

// Security headers (helmet). Two of its defaults would break the apps and are
// changed on purpose:
//  - no global Content-Security-Policy: the API answers JSON, and the only
//    HTML/files it serves set their own (/uploads, /reset-password);
//  - Cross-Origin-Resource-Policy "cross-origin": the Android/iOS WebViews
//    (https://localhost, capacitor://localhost) load company images from here.
app.use(
  helmet({
    contentSecurityPolicy: false,
    crossOriginResourcePolicy: { policy: "cross-origin" },
  })
);

// Body parsers
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ======================
// CONFIG (.env)
// ======================
const PORT = process.env.PORT || 4000;

// Web origin (for CORS)
const RAW_APP_BASE_URL = process.env.APP_BASE_URL || "http://localhost:5173";
const looksLikeScheme =
  String(RAW_APP_BASE_URL).includes("://") && !String(RAW_APP_BASE_URL).startsWith("http");

const WEB_ORIGIN =
  process.env.WEB_ORIGIN ||
  process.env.CORS_ORIGIN ||
  (looksLikeScheme ? "http://localhost:5173" : RAW_APP_BASE_URL);

// Deep links
const APP_DEEP_LINK_BASE =
  process.env.APP_DEEP_LINK_BASE || (looksLikeScheme ? RAW_APP_BASE_URL : "autohelp://");

const EXP_DEEP_LINK_BASE = String(process.env.EXP_DEEP_LINK_BASE || "").trim().replace(/\/+$/, "");

// JWT
const NODE_ENV = String(process.env.NODE_ENV || "development").toLowerCase();
const IS_PROD = NODE_ENV === "production";

const JWT_SECRET_RAW = String(process.env.JWT_SECRET || "").trim();
if (IS_PROD && !JWT_SECRET_RAW) {
  console.error("❌ JWT_SECRET is missing in production. Server refused to start.");
  process.exit(1);
}
const JWT_SECRET = JWT_SECRET_RAW || "CHANGE_ME_DEV_SECRET";
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "30d";

// SMTP
const SMTP_HOST = process.env.SMTP_HOST;
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_USER = process.env.SMTP_USER;
const SMTP_PASS = process.env.SMTP_PASS;
const SMTP_FROM = process.env.SMTP_FROM || SMTP_USER;

// DB (Render: use /data + Persistent Disk)
const DB_FILE = process.env.DB_FILE || "/data/autohelp.sqlite";

// Uploads directory (Render persistent disk)
const UPLOAD_DIR = process.env.UPLOAD_DIR || "/data/uploads";

// Reset token config
const RESET_TOKEN_TTL_MS = Number(process.env.RESET_TOKEN_TTL_MS || 30 * 60 * 1000); // 30 min

// Nearby defaults
const DEFAULT_RADIUS_KM = Number(process.env.DEFAULT_RADIUS_KM || 50);

// Public base URL of THIS server, used in password-reset e-mail links and in
// uploaded image URLs. It must never be derived from request headers in
// production (Host / X-Forwarded-Host are client-controlled): otherwise a
// forged header puts an attacker's domain into a real reset e-mail.
// Order: PUBLIC_BASE_URL -> RENDER_EXTERNAL_URL (set by Render itself) ->
// the known production URL. A missing/invalid value only logs a warning; it
// never stops the server from starting.
const PROD_FALLBACK_BASE_URL = "https://autohelp-server.onrender.com";

function parseBaseUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  try {
    const u = new URL(s);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (u.username || u.password || u.search || u.hash) return null;
    return `${u.origin}${u.pathname}`.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

const PUBLIC_BASE_URL_ENV = parseBaseUrl(process.env.PUBLIC_BASE_URL);
const RENDER_EXTERNAL_URL_ENV = parseBaseUrl(process.env.RENDER_EXTERNAL_URL);
const FIXED_PUBLIC_BASE_URL =
  PUBLIC_BASE_URL_ENV || RENDER_EXTERNAL_URL_ENV || (IS_PROD ? PROD_FALLBACK_BASE_URL : null);

if (String(process.env.PUBLIC_BASE_URL || "").trim() && !PUBLIC_BASE_URL_ENV) {
  console.warn("⚠️ PUBLIC_BASE_URL is not a valid http(s) URL and is ignored.");
}
if (IS_PROD && !PUBLIC_BASE_URL_ENV) {
  console.warn(`⚠️ PUBLIC_BASE_URL is not set; using ${FIXED_PUBLIC_BASE_URL} for links.`);
}

// Reverse proxy. TRUST_PROXY_HOPS = number of proxies in front of the app
// (verify on the real deployment before setting it). When set, req.ip is
// taken from X-Forwarded-For counted from the right, so a client-supplied
// value can't be used to dodge rate limits. When NOT set, the previous
// behaviour (left-most X-Forwarded-For) is kept so real users are never
// lumped together behind one proxy address; the account-based limits below
// protect login and password-reset regardless of the IP.
const TRUST_PROXY_HOPS_RAW = String(process.env.TRUST_PROXY_HOPS || "").trim();
const TRUST_PROXY_HOPS = /^\d+$/.test(TRUST_PROXY_HOPS_RAW) ? Number(TRUST_PROXY_HOPS_RAW) : null;
if (TRUST_PROXY_HOPS !== null) {
  app.set("trust proxy", TRUST_PROXY_HOPS);
} else if (IS_PROD) {
  console.warn("⚠️ TRUST_PROXY_HOPS is not set; IP rate limits use the left-most X-Forwarded-For.");
}

// ======================
// LOGS
// ======================
// Password-reset tokens must never end up in the logs.
morgan.token("safe-url", (req) => String(req.originalUrl || req.url).replace(/([?&]token=)[^&]*/gi, "$1***"));
app.use(morgan(":method :safe-url :status - :response-time ms"));

// ======================
// SIMPLE RATE LIMIT (in-memory)
// ======================
function clientIp(req) {
  if (TRUST_PROXY_HOPS !== null) return String(req.ip || "unknown");
  return String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown")
    .split(",")[0]
    .trim();
}

function createRateLimiter({ windowMs, max, keyPrefix }) {
  const hits = new Map();
  const cleanupEveryMs = Math.max(30_000, Math.floor(windowMs / 2));

  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits.entries()) {
      if (!v || now >= v.resetAt) hits.delete(k);
    }
  }, cleanupEveryMs).unref?.();

  return function rateLimit(req, res, next) {
    const now = Date.now();
    const ip = clientIp(req);
    const key = `${keyPrefix}:${ip}`;

    const v = hits.get(key);
    if (!v || now >= v.resetAt) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }

    v.count += 1;
    if (v.count > max) {
      return res.status(429).json({ ok: false, error: "RATE_LIMIT" });
    }
    return next();
  };
}

const rlLogin    = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 20, keyPrefix: "login" });
const rlForgot   = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 5,  keyPrefix: "forgot" });
const rlReset    = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10, keyPrefix: "reset" });
const rlRegister = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10, keyPrefix: "register" });

// Reset e-mails per address, independent of the client IP (which may be forged).
function createKeyLimiter({ windowMs, max }) {
  const hits = new Map();
  setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits.entries()) {
      if (!v || now >= v.resetAt) hits.delete(k);
    }
  }, Math.max(30_000, Math.floor(windowMs / 2))).unref?.();

  return {
    isBlocked(key) {
      const v = hits.get(key);
      return !!v && Date.now() < v.resetAt && v.count >= max;
    },
    hit(key) {
      const now = Date.now();
      const v = hits.get(key);
      if (!v || now >= v.resetAt) hits.set(key, { count: 1, resetAt: now + windowMs });
      else v.count += 1;
    },
    reset(key) {
      hits.delete(key);
    },
  };
}

const resetMailsPerEmail = createKeyLimiter({ windowMs: 60 * 60 * 1000, max: 3 });

// Progressive throttling of failed password checks (instead of a hard
// lock-out that anyone knowing an e-mail could trigger). The first 5 failures
// are free; after that the next attempt is only accepted after 1, 2, 4, 8, 16,
// 32, 64, then at most 120 seconds — about 40 guesses per hour, the same as
// the former 10-per-15-minutes lock. Earlier attempts get 429 RATE_LIMIT with
// a Retry-After header and the password is not checked. A success, or one
// hour without failures, forgets the failures.
//
// Request handlers check, verify (bcrypt compareSync) and record in one
// synchronous run, so parallel requests can't slip in between.
const THROTTLE_FREE_FAILURES = 5;
const THROTTLE_BASE_DELAY_MS = 1000;
const THROTTLE_MAX_DELAY_MS = 120 * 1000;
const THROTTLE_FORGET_AFTER_MS = 60 * 60 * 1000;

function createFailureThrottle() {
  const state = new Map(); // key -> { failures, lastFailureAt, nextAllowedAt }
  const live = (key, now) => {
    const s = state.get(key);
    if (s && now - s.lastFailureAt >= THROTTLE_FORGET_AFTER_MS) {
      state.delete(key);
      return null;
    }
    return s || null;
  };
  setInterval(() => {
    const now = Date.now();
    for (const key of state.keys()) live(key, now);
  }, 5 * 60 * 1000).unref?.();

  return {
    retryAfterMs(key) {
      const now = Date.now();
      const s = live(key, now);
      if (!s || s.failures < THROTTLE_FREE_FAILURES) return 0;
      return Math.max(0, s.nextAllowedAt - now);
    },
    fail(key) {
      const now = Date.now();
      const s = live(key, now) || { failures: 0 };
      s.failures += 1;
      s.lastFailureAt = now;
      const over = s.failures - THROTTLE_FREE_FAILURES;
      s.nextAllowedAt = over >= 0 ? now + Math.min(THROTTLE_BASE_DELAY_MS * 2 ** over, THROTTLE_MAX_DELAY_MS) : now;
      state.set(key, s);
    },
    clear(key) {
      state.delete(key);
    },
  };
}

const loginThrottle = createFailureThrottle();
const passwordChangeThrottle = createFailureThrottle();

function sendRateLimited(res, retryAfterMs) {
  res.setHeader("Retry-After", String(Math.max(1, Math.ceil(retryAfterMs / 1000))));
  return res.status(429).json({ ok: false, error: "RATE_LIMIT" });
}

// Unknown accounts still cost one bcrypt check, so "no such account" and
// "wrong password" take about the same time.
const DUMMY_PASSWORD_HASH = bcrypt.hashSync(crypto.randomBytes(16).toString("hex"), 10);

// Password check shared by user and company login. Returns true on success;
// otherwise it has already answered 401 INVALID_LOGIN or 429 RATE_LIMIT.
// The answer is the same whether or not the account exists. One counter per
// account: the client IP (forgeable until TRUST_PROXY_HOPS is verified) gives
// no privilege.
function checkLoginPassword(res, accountKey, row, password) {
  const wait = loginThrottle.retryAfterMs(accountKey);
  if (wait > 0) {
    sendRateLimited(res, wait);
    return false;
  }

  const matches = bcrypt.compareSync(password, row ? row.passwordHash : DUMMY_PASSWORD_HASH);
  if (!row || !matches) {
    loginThrottle.fail(accountKey);
    res.status(401).json({ ok: false, error: "INVALID_LOGIN" });
    return false;
  }

  loginThrottle.clear(accountKey);
  return true;
}

// ======================
// CORS
// ======================
function isAllowedOrigin(origin) {
  if (!origin) return true; // native apps / some webviews send no Origin

  const o = String(origin).trim();

  // Allow Capacitor/Ionic app origins (important for iOS/Android WebView)
  if (o === "capacitor://localhost") return true;
  if (o === "ionic://localhost") return true;
  if (o === "http://localhost") return true;
  if (o === "https://localhost") return true;

  // Allow Render preview / localhost in dev
  if (!IS_PROD) {
    if (o.startsWith("http://localhost:")) return true;
    if (o.startsWith("http://127.0.0.1:")) return true;
    if (o.startsWith("https://localhost:")) return true;
  }

  // Allow configured WEB_ORIGIN exact match (web app)
  if (WEB_ORIGIN && (WEB_ORIGIN.startsWith("http://") || WEB_ORIGIN.startsWith("https://"))) {
    return o === WEB_ORIGIN;
  }

  return false;
}

function httpError(status, code) {
  const err = new Error(code);
  err.status = status;
  err.code = code;
  return err;
}

const corsOptions = {
  origin: (origin, cb) => {
    if (isAllowedOrigin(origin)) return cb(null, true);
    return cb(httpError(403, "CORS_NOT_ALLOWED"), false);
  },
  credentials: true,
  allowedHeaders: ["Content-Type", "Authorization"],
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
};

// The moderation form (opened from an e-mail) posts from this server's own
// page; the signed token in it is the permission, not the origin. The owner's
// statistics page works the same way (password, then a SameSite cookie).
const corsMiddleware = cors(corsOptions);
app.use((req, res, next) => (req.path === "/moderation/review" || /^\/admin(\/|$)/.test(req.path) ? next() : corsMiddleware(req, res, next)));

// Preflight (same origin rules as the actual requests)
app.options("*", cors(corsOptions));

// ======================
// UPLOADS: ensure dir + serve static
// ======================
function ensureDir(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch (e) {
    console.error("❌ Cannot create upload dir:", dir, e?.message || e);
  }
}
ensureDir(UPLOAD_DIR);

// Image types served inline. Anything else already on the disk (e.g. a file
// stored by an older version under a client-chosen extension) is only ever
// offered as a download, so it can't run as HTML/SVG on this origin.
const UPLOAD_CONTENT_TYPES = new Map([
  [".jpg", "image/jpeg"],
  [".jpeg", "image/jpeg"],
  [".jfif", "image/jpeg"],
  [".png", "image/png"],
  [".webp", "image/webp"],
  [".gif", "image/gif"],
  [".heic", "image/heic"],
  [".heif", "image/heif"],
]);

// ✅ serve: https://your-server.onrender.com/uploads/<file>
app.use(
  "/uploads",
  (req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "default-src 'none'; sandbox");
    next();
  },
  express.static(UPLOAD_DIR, {
    maxAge: "7d",
    etag: true,
    index: false,
    dotfiles: "ignore",
    setHeaders: (res, filePath) => {
      const type = UPLOAD_CONTENT_TYPES.get(path.extname(filePath).toLowerCase());
      if (type) {
        res.setHeader("Content-Type", type);
      } else {
        res.setHeader("Content-Type", "application/octet-stream");
        res.setHeader("Content-Disposition", "attachment");
      }
    },
  })
);

function hasUploads() {
  try {
    fs.accessSync(UPLOAD_DIR, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

// The stored type is decided by the file's own bytes (signature), never by
// the client's MIME type or file name. Same formats as before: JPEG, PNG,
// WebP, GIF and HEIC/HEIF (iPhone photos). Returns the extension or null.
const HEIC_BRANDS = new Set(["heic", "heix", "hevc", "hevx", "heim", "heis"]);
const HEIF_BRANDS = new Set(["mif1", "msf1"]);

function detectImageExt(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;

  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return ".jpg";
  if (buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return ".png";
  const head6 = buf.toString("latin1", 0, 6);
  if (head6 === "GIF87a" || head6 === "GIF89a") return ".gif";
  if (buf.toString("latin1", 0, 4) === "RIFF" && buf.toString("latin1", 8, 12) === "WEBP") return ".webp";

  // ISO-BMFF: [size][ftyp][major brand][minor version][compatible brands...]
  if (buf.toString("latin1", 4, 8) === "ftyp") {
    const boxSize = Math.min(buf.readUInt32BE(0), buf.length);
    const brands = [buf.toString("latin1", 8, 12)];
    for (let i = 16; i + 4 <= boxSize; i += 4) brands.push(buf.toString("latin1", i, i + 4));
    if (brands.includes("avif") || brands.includes("avis")) return null; // not supported before either
    if (brands.some((b) => HEIC_BRANDS.has(b))) return ".heic";
    if (brands.some((b) => HEIF_BRANDS.has(b))) return ".heif";
  }
  return null;
}

// Pixel limits, checked from the image's own header before anything is
// written. 12 000 px per side and 60 MP cover the 48–50 MP modes of current
// phones (8064×6048, 8160×6120) but stop "pixel bombs" — tiny files that
// claim huge dimensions and exhaust a phone's memory when displayed.
const MAX_IMAGE_SIDE = 12000;
const MAX_IMAGE_PIXELS = 60 * 1000 * 1000;

// image-size reports HEIC/HEIF by the file's major brand (heic, mif1, ...).
const HEIF_MAJOR_BRANDS = ["heic", "heix", "hevc", "hevx", "mif1", "msf1"];
const IMAGE_SIZE_TYPES = {
  ".jpg": ["jpg"],
  ".png": ["png"],
  ".gif": ["gif"],
  ".webp": ["webp"],
  ".heic": HEIF_MAJOR_BRANDS,
  ".heif": HEIF_MAJOR_BRANDS,
};

// Returns null when the image is fine, otherwise the API error code. A file
// whose dimensions can't be read reliably (damaged, truncated, or a HEIC/HEIF
// without size information) is rejected like any other non-image.
function checkImageDimensions(buf, ext) {
  let info;
  try {
    info = imageSize(buf);
  } catch {
    return "ONLY_IMAGES_ALLOWED";
  }
  if (!IMAGE_SIZE_TYPES[ext]?.includes(info?.type)) return "ONLY_IMAGES_ALLOWED";

  // HEIC/HEIF hold several sizes (thumbnail, tiles, full image): the largest counts.
  const sizes = Array.isArray(info.images) && info.images.length ? info.images : [info];
  let maxW = 0;
  let maxH = 0;
  for (const s of sizes) {
    const w = Number(s?.width);
    const h = Number(s?.height);
    if (!Number.isInteger(w) || !Number.isInteger(h) || w < 1 || h < 1) return "ONLY_IMAGES_ALLOWED";
    maxW = Math.max(maxW, w);
    maxH = Math.max(maxH, h);
    if (w * h > MAX_IMAGE_PIXELS) return "IMAGE_TOO_LARGE";
  }
  if (maxW > MAX_IMAGE_SIDE || maxH > MAX_IMAGE_SIDE) return "IMAGE_TOO_LARGE";
  return null;
}

function safeFileName(companyId, kind, ext) {
  const rand = crypto.randomBytes(12).toString("hex");
  const owner = String(companyId || "unknown").replace(/[^A-Za-z0-9_-]/g, "");
  return `${owner}_${kind}_${Date.now()}_${rand}${ext}`;
}

// Files are held in memory, checked, and only then written to UPLOAD_DIR —
// a rejected file never touches the disk. 4 files x 8 MB at most per request.
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 4, fields: 20, parts: 30 },
});

// ======================
// DB INIT (SQLite)
// ======================
const db = new Database(DB_FILE);
db.pragma("journal_mode = WAL");

// One copy of an existing database, made before this version changes anything
// in it. It lies next to the database (never served) and is deleted after 30
// days, as it contains personal data. A failed copy never stops the start:
// the changes below only add to the database.
const PRE_UPDATE_BACKUP = `${DB_FILE}.before-2026-12`;
function deleteOldBackup() {
  try {
    if (Date.now() - fs.statSync(PRE_UPDATE_BACKUP).mtimeMs > 30 * 24 * 60 * 60 * 1000) fs.unlinkSync(PRE_UPDATE_BACKUP);
  } catch {}
}
try {
  const hasTable = (name) => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name);
  if (hasTable("companies") && !hasTable("data_fixes") && !fs.existsSync(PRE_UPDATE_BACKUP)) {
    db.prepare("VACUUM INTO ?").run(PRE_UPDATE_BACKUP);
    console.log("✅ Database copied before the update");
  }
} catch (e) {
  console.log("⚠️ Backup warning:", e?.message || e);
}
deleteOldBackup();
setInterval(deleteOldBackup, 12 * 60 * 60 * 1000).unref?.();

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL,
    firstName TEXT NOT NULL,
    lastName TEXT NOT NULL,
    passwordHash TEXT NOT NULL,
    createdAt INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS companies (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    companyName TEXT NOT NULL,
    phone TEXT NOT NULL,
    address TEXT NOT NULL,
    passwordHash TEXT NOT NULL,
    categoriesJson TEXT NOT NULL,
    createdAt INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS ratings (
    id TEXT PRIMARY KEY,
    userId TEXT NOT NULL,
    serviceId TEXT NOT NULL,
    value INTEGER NOT NULL,
    createdAt INTEGER NOT NULL,
    UNIQUE(userId, serviceId)
  );

  CREATE INDEX IF NOT EXISTS idx_ratings_serviceId ON ratings(serviceId);
  CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
  CREATE INDEX IF NOT EXISTS idx_companies_email ON companies(email);

  CREATE TABLE IF NOT EXISTS password_resets (
    tokenHash TEXT PRIMARY KEY,
    accountType TEXT NOT NULL CHECK (accountType IN ('user','company')),
    accountId TEXT NOT NULL,
    expiresAt INTEGER NOT NULL,
    createdAt INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_password_resets_expiresAt ON password_resets(expiresAt);
  CREATE INDEX IF NOT EXISTS idx_password_resets_account ON password_resets(accountType, accountId);

  CREATE TABLE IF NOT EXISTS vehicles (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         TEXT NOT NULL,
    make            TEXT,
    model           TEXT,
    reg_month       INTEGER,
    reg_year        INTEGER,
    gtp_custom_data TEXT,
    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE INDEX IF NOT EXISTS idx_vehicles_user_id ON vehicles(user_id);
`);

function hasColumn(table, col) {
  const rows = db.prepare(`PRAGMA table_info(${table})`).all();
  return rows.some((r) => r.name === col);
}
function addColumnIfMissing(table, colDef) {
  const colName = String(colDef).trim().split(/\s+/)[0];
  if (!hasColumn(table, colName)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${colDef}`);
  }
}

// Companies location & working hours & media (migration)
try {
  addColumnIfMissing("companies", "lat REAL");
  addColumnIfMissing("companies", "lng REAL");
  addColumnIfMissing("companies", "workingHoursJson TEXT");
  addColumnIfMissing("companies", "logoUrl TEXT");
  addColumnIfMissing("companies", "imagesJson TEXT"); // JSON string: ["url1","url2","url3"]

  // ✅ NEW: services text (What do you offer?)
  addColumnIfMissing("companies", "servicesText TEXT");

  // ✅ NEW: profile view counter
  addColumnIfMissing("companies", "viewCount INTEGER DEFAULT 0");
  addColumnIfMissing("companies", "callCount INTEGER DEFAULT 0");
} catch (e) {
  console.log("⚠️ Migration warning:", e?.message || e);
}

// Vehicles Pickerl / §57a fields (migration)
try {
  addColumnIfMissing("vehicles", "pickerl_month INTEGER");
  addColumnIfMissing("vehicles", "pickerl_year INTEGER");
} catch (e) {
  console.log("⚠️ Migration warning:", e?.message || e);
}

// Digital Garage (migration, additive only: existing rows keep every value,
// new columns start empty). A missing column is added; nothing is renamed or
// dropped, so an older server version can still run on the same database.
//   plate              registration plate, as typed (normalised to upper case)
//   current_km         last odometer reading the driver entered
//   current_km_at      when it was entered (ms)
//   timing_drive       "belt" | "chain" | "unknown" | "none" (NULL = not chosen yet)
//   odometer_reminder  1 = the driver asked to be reminded to update the odometer (default off)
//   client_ref         the app's own id for a "create" request, so a resent request
//                      returns the vehicle it already created instead of a second one
try {
  addColumnIfMissing("vehicles", "plate TEXT");
  addColumnIfMissing("vehicles", "current_km INTEGER");
  addColumnIfMissing("vehicles", "current_km_at INTEGER");
  addColumnIfMissing("vehicles", "timing_drive TEXT");
  addColumnIfMissing("vehicles", "odometer_reminder INTEGER NOT NULL DEFAULT 0");
  addColumnIfMissing("vehicles", "client_ref TEXT");
  db.exec(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_vehicles_client_ref
      ON vehicles(user_id, client_ref) WHERE client_ref IS NOT NULL;

    -- The driver's own interval per vehicle and kind (no built-in defaults:
    -- intervals depend on the car). At least one of km / months is set.
    CREATE TABLE IF NOT EXISTS service_plans (
      vehicle_id          INTEGER NOT NULL,
      user_id             TEXT NOT NULL,
      kind                TEXT NOT NULL CHECK (kind IN ('oil','major')),
      interval_km         INTEGER,
      interval_months     INTEGER,
      remind_days_before  INTEGER NOT NULL DEFAULT 30,
      created_at          INTEGER NOT NULL,
      updated_at          INTEGER NOT NULL,
      PRIMARY KEY (vehicle_id, kind)
    );
    CREATE INDEX IF NOT EXISTS idx_service_plans_user ON service_plans(user_id);

    -- Full service history: every service is its own row and is never
    -- overwritten by a later one. The next due service is always derived from
    -- the latest record + the plan, so editing or deleting a record can't
    -- leave a stale "next due" behind.
    CREATE TABLE IF NOT EXISTS service_records (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      vehicle_id    INTEGER NOT NULL,
      user_id       TEXT NOT NULL,
      kind          TEXT NOT NULL CHECK (kind IN ('oil','major')),
      service_date  TEXT NOT NULL,
      km            INTEGER,
      items_json    TEXT NOT NULL DEFAULT '[]',
      oil_spec      TEXT,
      note          TEXT,
      client_ref    TEXT,
      created_at    INTEGER NOT NULL,
      updated_at    INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_service_records_vehicle ON service_records(vehicle_id, kind, service_date);
    CREATE INDEX IF NOT EXISTS idx_service_records_user ON service_records(user_id);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_service_records_client_ref
      ON service_records(user_id, client_ref) WHERE client_ref IS NOT NULL;
  `);
} catch (e) {
  console.log("⚠️ Migration warning:", e?.message || e);
}

// Reviews, enquiries and monthly statistics (migration, additive only).
//   ratings.comment       the driver's optional text; NULL = stars only
//   ratings.commentAt     when the text was last written (ms)
//   ratings.commentHidden 1 = hidden by moderation (the stars still count)
try {
  addColumnIfMissing("ratings", "comment TEXT");
  addColumnIfMissing("ratings", "commentAt INTEGER");
  addColumnIfMissing("ratings", "commentHidden INTEGER NOT NULL DEFAULT 0");
  db.exec(`
    CREATE TABLE IF NOT EXISTS review_reports (
      ratingId     TEXT NOT NULL,
      reporterType TEXT NOT NULL CHECK (reporterType IN ('user','company')),
      reporterId   TEXT NOT NULL,
      createdAt    INTEGER NOT NULL,
      PRIMARY KEY (ratingId, reporterType, reporterId)
    );

    CREATE TABLE IF NOT EXISTS inquiries (
      id               TEXT PRIMARY KEY,
      companyId        TEXT NOT NULL,
      userId           TEXT NOT NULL,
      message          TEXT NOT NULL,
      phone            TEXT,
      lang             TEXT,
      clientRef        TEXT,
      createdAt        INTEGER NOT NULL,
      readAt           INTEGER,
      reply            TEXT,
      repliedAt        INTEGER,
      replySeenAt      INTEGER,
      hiddenByCompany  INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS idx_inquiries_company ON inquiries(companyId, createdAt);
    CREATE INDEX IF NOT EXISTS idx_inquiries_user ON inquiries(userId, createdAt);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_inquiries_client_ref
      ON inquiries(userId, clientRef) WHERE clientRef IS NOT NULL;

    -- One row per company and month (Vienna time). Counting starts with this
    -- version; the all-time totals in companies.viewCount / callCount stay.
    CREATE TABLE IF NOT EXISTS company_monthly_stats (
      companyId  TEXT NOT NULL,
      month      TEXT NOT NULL,
      views      INTEGER NOT NULL DEFAULT 0,
      calls      INTEGER NOT NULL DEFAULT 0,
      inquiries  INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (companyId, month)
    );

    CREATE TABLE IF NOT EXISTS data_fixes (
      name      TEXT PRIMARY KEY,
      appliedAt INTEGER NOT NULL
    );
  `);
} catch (e) {
  console.log("⚠️ Migration warning:", e?.message || e);
}

// One-time: positions for workshops that registered without one, looked up
// from their own published address (OpenStreetMap, building-level matches
// only). A row is changed only while it still has no position AND still has
// exactly this address, so a position set by the company is never touched.
// Runs once per database (data_fixes), so a position the company removes
// later does not come back.
const POSITION_FIX = "positions-2026-12";
const POSITION_FIX_ROWS = [
  ["c_20f4c62304e7b9037202", "Johan Plöch-Gasse 8, 2000 Stockerau, AT", 48.381892, 16.232047],
  ["c_716b8ba681291a841c7d", "Triester Straße 220, 1230 Wien, Österreich", 48.140965, 16.328104],
  ["c_94952d3d5d66ff4db4b8", "Breitenfurter Straße 31, 1120 Wien, Österreich", 48.171522, 16.325721],
  ["c_b287192a9d06728fb4c2", "Neilreichgasse 105, 1100 Wien, Österreich", 48.165727, 16.364551],
  ["c_14dd1add093b9d5886ce", "Liesinger Flur Gasse 15, 1230 Wien, Österreich", 48.132235, 16.30431],
  ["c_dc800d41c1333872c2fb", "Himbergerstraße 50, 1100 Wiem, Österreich", 48.136178, 16.383261],
  ["c_6325bd16441dfd69a14b", "Etrichstraße 40, 1110 Wien, Österreich", 48.152669, 16.464399],
  ["c_24dedcd93d977b6efdda", "Muhrengasse 55, 1100 Wien, Österreich", 48.169351, 16.37223],
  ["c_6ff4bc91bc5f6940ea4b", "Perfektestrasse 88 Halle 19, 1230 Wien, Österreich", 48.136803, 16.307045],
  ["c_c38182e612cbc2b65043", "Holzmangasse 1, 1210 Wien, Österreich", 48.263062, 16.44894],
  ["c_587f94a3952e0abcd8cd", "Ortstrasse 18a, 2331 Vösendorf, Österreich", 48.124727, 16.322161],
  ["c_a2f3187f87bf95ffe31a", "Industriestraße a6/tor2b, 2345 Brunn am gebirge, Österreich", 48.110732, 16.302371],
];
try {
  db.transaction(() => {
    if (db.prepare("SELECT 1 FROM data_fixes WHERE name = ?").get(POSITION_FIX)) return;
    const set = db.prepare("UPDATE companies SET lat = ?, lng = ? WHERE id = ? AND address = ? AND lat IS NULL AND lng IS NULL");
    let changed = 0;
    for (const [id, address, lat, lng] of POSITION_FIX_ROWS) changed += set.run(lat, lng, id, address).changes;
    db.prepare("INSERT INTO data_fixes (name, appliedAt) VALUES (?, ?)").run(POSITION_FIX, Date.now());
    if (changed) console.log(`✅ ${POSITION_FIX}: ${changed} positions added`);
  })();
} catch (e) {
  console.log("⚠️ Position fix warning:", e?.message || e);
}

// Enquiries are personal messages: kept for 12 months at most.
const INQUIRY_KEEP_MS = 365 * 24 * 60 * 60 * 1000;
function deleteOldInquiries() {
  try {
    db.prepare("DELETE FROM inquiries WHERE createdAt <= ?").run(Date.now() - INQUIRY_KEEP_MS);
  } catch {}
}
deleteOldInquiries();
setInterval(deleteOldInquiries, 12 * 60 * 60 * 1000).unref?.();

// Cleanup expired resets periodically
setInterval(() => {
  try {
    db.prepare("DELETE FROM password_resets WHERE expiresAt <= ?").run(Date.now());
  } catch {}
}, 5 * 60 * 1000).unref?.();

// ======================
// HELPERS
// ======================
function nowMs() {
  return Date.now();
}
function createId(prefix) {
  return `${prefix}_${crypto.randomBytes(10).toString("hex")}`;
}
function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

// Plain mailbox addresses only, as people type them into a form: one "@", no
// spaces, quotes, commas, angle brackets or comments — nothing the mail
// library could read as a display name or a list of recipients (see the open
// nodemailer advisories). At most 254 characters; the local part at most 64.
// Domain labels may use letters of any script (e.g. müller.at).
const EMAIL_LOCAL_RE = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/i;
const EMAIL_LABEL_RE = /^[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,61}[\p{L}\p{N}])?$/u;
const EMAIL_TLD_RE = /^(?:\p{L}{2,63}|xn--[a-z0-9-]{1,59})$/u;

function isValidEmail(email) {
  const s = String(email || "");
  if (s.length > 254) return false;
  const at = s.indexOf("@");
  if (at < 1 || at !== s.lastIndexOf("@")) return false;
  const local = s.slice(0, at);
  const labels = s.slice(at + 1).split(".");
  if (local.length > 64 || !EMAIL_LOCAL_RE.test(local)) return false;
  if (labels.length < 2 || !labels.every((l) => EMAIL_LABEL_RE.test(l))) return false;
  return EMAIL_TLD_RE.test(labels[labels.length - 1]);
}
function hasSmtp() {
  return !!(SMTP_HOST && SMTP_USER && SMTP_PASS && SMTP_FROM);
}
function getTransporter() {
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_PORT === 465,
    auth: { user: SMTP_USER, pass: SMTP_PASS },
  });
}
function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}
function sha256Hex(input) {
  return crypto.createHash("sha256").update(String(input)).digest("hex");
}

// Company phones must be international (E.164: "+", country code, number) so
// they can be dialled from any country. Separators people commonly type
// ("+43 660 123-45", "(+49) 30/1234") are stripped and a leading "00" becomes
// "+"; anything that still isn't E.164 is rejected — a country is never guessed.
function normalizePhoneInput(phone) {
  let p = String(phone || "").trim().replace(/[\s\-./()]/g, "");
  if (p.startsWith("00")) p = `+${p.slice(2)}`;
  return p;
}
function isE164Phone(phone) {
  return /^\+[1-9]\d{6,14}$/.test(String(phone || ""));
}

function requireUserAuth(req, res, next) {
  const auth = String(req.headers.authorization || "");
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) return res.status(401).json({ ok: false, error: "NO_TOKEN" });

  try {
    const decoded = jwt.verify(m[1], JWT_SECRET);
    if (!decoded || decoded.type !== "user" || !decoded.userId) {
      return res.status(401).json({ ok: false, error: "INVALID_TOKEN" });
    }
    // A token outlives a deleted account (JWTs can't be recalled): the account
    // must still exist. Same error as any other invalid token.
    if (!db.prepare("SELECT 1 FROM users WHERE id = ?").get(String(decoded.userId))) {
      return res.status(401).json({ ok: false, error: "INVALID_TOKEN" });
    }
    req.user = { userId: decoded.userId };
    countActive("user", decoded.userId);
    return next();
  } catch {
    return res.status(401).json({ ok: false, error: "INVALID_TOKEN" });
  }
}

function requireCompanyAuth(req, res, next) {
  const auth = String(req.headers.authorization || "");
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) return res.status(401).json({ ok: false, error: "NO_TOKEN" });

  try {
    const decoded = jwt.verify(m[1], JWT_SECRET);
    if (!decoded || decoded.type !== "company" || !decoded.companyId) {
      return res.status(401).json({ ok: false, error: "INVALID_TOKEN" });
    }
    if (!db.prepare("SELECT 1 FROM companies WHERE id = ?").get(String(decoded.companyId))) {
      return res.status(401).json({ ok: false, error: "INVALID_TOKEN" });
    }
    req.company = { companyId: decoded.companyId };
    countActive("company", decoded.companyId);
    return next();
  } catch {
    return res.status(401).json({ ok: false, error: "INVALID_TOKEN" });
  }
}

// Base URL for links and image URLs. Production: always the configured value
// (see FIXED_PUBLIC_BASE_URL) — never Host / X-Forwarded-Host. Local
// development without any configured URL falls back to the Host header so a
// phone on the LAN still gets working image URLs; X-Forwarded-* is ignored.
function getPublicBaseUrl(req) {
  if (FIXED_PUBLIC_BASE_URL) return FIXED_PUBLIC_BASE_URL;
  const host = String(req.get("host") || `localhost:${PORT}`).trim();
  return `http://${host}`.replace(/\/+$/, "");
}

// Returns a bare "scheme:" (no trailing slashes) when the input carries no
// host/authority, so the caller's own "///" separator (see appLink below) is
// always the ONLY source of the 3 slashes in the final canonical
// "scheme:///path" link -- previously, an input that already included "//"
// (e.g. "autohelp://", the most intuitive value to configure) combined with
// the caller's own "///" to produce a malformed 5-slash URL. A host-bearing
// input (e.g. "autohelp://somehost") still returns "scheme://somehost"
// unchanged, preserving that case exactly as before.
function normalizeDeepLinkBase(base) {
  let b = String(base || "").trim();
  if (!b) return "autohelp:";

  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(b)) {
    const idx = b.indexOf("://");
    const scheme = b.slice(0, idx);
    const rest = b.slice(idx + 3).replace(/\/+$/, "");
    return rest ? `${scheme}://${rest}` : `${scheme}:`;
  }

  const stripped = b.replace(/\/+$/, "");
  return stripped.endsWith(":") ? stripped : `${stripped}:`;
}

// A usable coordinate pair, or null. Both values must be present and in range
// (a decimal comma is accepted); (0, 0) means "no position" — no workshop is there.
function parseCoordPair(lat, lng) {
  const toNum = (v) =>
    v === null || v === undefined || v === "" ? NaN : Number(typeof v === "string" ? v.trim().replace(",", ".") : v);
  const la = toNum(lat);
  const ln = toNum(lng);
  if (!Number.isFinite(la) || !Number.isFinite(ln)) return null;
  if (la < -90 || la > 90 || ln < -180 || ln > 180) return null;
  if (la === 0 && ln === 0) return null;
  return { lat: la, lng: ln };
}

// Distance (Haversine)
function haversineKm(lat1, lon1, lat2, lon2) {
  const toRad = (x) => (x * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

// ======================
// WORKING HOURS (Europe/Vienna)
// ======================
// Stored as {"mon":[["09:00","18:00"]], ..., "sun":[]} (the dashboard format);
// an older [{day, from, to}] list is still read. Times are local Vienna
// time, whatever the server's own time zone (Render runs on UTC), with
// summer/winter time handled by Intl. A slot is open from its start up to,
// not including, its end. Special cases:
//   "22:00"-"06:00"  overnight: open until 06:00 the next morning
//   "00:00"-"24:00"  the whole day (7 such days = 24/7); "x"-"x" too
// isOpenNow() returns true / false, or null when the hours are unknown.
const BUSINESS_TIME_ZONE = "Europe/Vienna";
const DAY_KEYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
const viennaClockFormat = new Intl.DateTimeFormat("en-US", {
  timeZone: BUSINESS_TIME_ZONE,
  weekday: "short",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
const WEEKDAY_INDEX = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

function viennaClock(date) {
  const parts = Object.fromEntries(viennaClockFormat.formatToParts(date).map((p) => [p.type, p.value]));
  return { dayIdx: WEEKDAY_INDEX[parts.weekday], minutes: Number(parts.hour) * 60 + Number(parts.minute) };
}

// "HH:MM" (optionally ":SS") -> minutes since midnight; "24:00" -> 1440; else null.
function parseClockTime(value) {
  const m = String(value ?? "").trim().match(/^(\d{1,2}):(\d{2})(?::\d{2})?$/);
  if (!m) return null;
  const h = Number(m[1]);
  const min = Number(m[2]);
  if (min > 59 || h > 24 || (h === 24 && min !== 0)) return null;
  return h * 60 + min;
}

// -> { mon: [[from, to], ...], ... } in minutes (a missing day stays undefined), or null.
function parseWorkingHours(workingHoursJson) {
  if (!workingHoursJson) return null;
  let data;
  try {
    data = typeof workingHoursJson === "string" ? JSON.parse(workingHoursJson) : workingHoursJson;
  } catch {
    return null;
  }
  const days = {};
  const add = (day, from, to) => {
    const f = parseClockTime(from);
    const t = parseClockTime(to);
    if (f === null || t === null) return;
    days[day].push([f, t]);
  };
  if (data && typeof data === "object" && !Array.isArray(data)) {
    for (const day of DAY_KEYS) {
      if (!Array.isArray(data[day])) continue;
      days[day] = [];
      for (const s of data[day]) if (Array.isArray(s) && s.length >= 2) add(day, s[0], s[1]);
    }
    return days;
  }
  if (Array.isArray(data)) {
    for (const s of data) {
      const day = String(s?.day || "").toLowerCase();
      if (!DAY_KEYS.includes(day)) continue;
      days[day] = days[day] || [];
      add(day, s.from, s.to);
    }
    return days;
  }
  return null;
}

function isOpenNow(workingHoursJson, now = new Date()) {
  const days = parseWorkingHours(workingHoursJson);
  if (!days) return null;
  const { dayIdx, minutes } = viennaClock(now);

  // An overnight slot that started yesterday may still be running.
  for (const [from, to] of days[DAY_KEYS[(dayIdx + 6) % 7]] || []) {
    if (from > to && minutes < to) return true;
  }

  const today = days[DAY_KEYS[dayIdx]];
  if (!today) return null;
  for (const [from, to] of today) {
    if (from === to) return true; // whole day
    if (from < to ? minutes >= from && minutes < to : minutes >= from) return true;
  }
  return false;
}

// Checks hours sent by a client. Returns the string to store, null to clear,
// or undefined when the value isn't valid working hours.
function normalizeWorkingHoursInput(raw) {
  if (raw === null || raw === "") return null;
  let data = raw;
  if (typeof raw === "string") {
    try {
      data = JSON.parse(raw);
    } catch {
      return undefined;
    }
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return undefined;
  for (const [day, slots] of Object.entries(data)) {
    if (!DAY_KEYS.includes(day) || !Array.isArray(slots) || slots.length > 6) return undefined;
    for (const s of slots) {
      if (!Array.isArray(s) || s.length !== 2) return undefined;
      const from = parseClockTime(s[0]);
      const to = parseClockTime(s[1]);
      if (from === null || to === null || from === 24 * 60) return undefined;
    }
  }
  return typeof raw === "string" ? raw : JSON.stringify(data);
}

// ======================
// CATEGORY NORMALIZATION
// ======================
const CANON_CATEGORIES = new Set(["roadside", "tires", "repair", "wash", "inspection", "towing"]);
const CATEGORY_ALIASES = new Map([
  ["roadside assistance", "roadside"],
  ["roadside-assistance", "roadside"],
  ["пътна помощ", "roadside"],
  ["пътна-помощ", "roadside"],

  ["tire service", "tires"],
  ["tire-service", "tires"],
  ["tyres", "tires"],
  ["гумаджия", "tires"],
  ["гумаджии", "tires"],
  ["гуми", "tires"],

  ["auto repair shop", "repair"],
  ["auto-repair-shop", "repair"],
  ["service", "repair"],
  ["автосервиз", "repair"],
  ["сервиз", "repair"],

  ["car wash", "wash"],
  ["car-wash", "wash"],
  ["carwash", "wash"],
  ["автомивка", "wash"],
  ["мивка", "wash"],

  ["gtp", "inspection"],
  ["гтп", "inspection"],
  ["годишен технически преглед", "inspection"],
  ["годишен-технически-преглед", "inspection"],

  ["tow", "towing"],
  ["repatrak", "towing"],
  ["репатрак", "towing"],
]);

function normalizeCategoryId(input) {
  const raw = String(input || "").trim().toLowerCase();
  if (!raw) return "";
  const cleaned = raw.replace(/[_/]+/g, "-").replace(/\s+/g, " ").trim();

  if (CANON_CATEGORIES.has(cleaned)) return cleaned;
  if (CATEGORY_ALIASES.has(cleaned)) return CATEGORY_ALIASES.get(cleaned);

  const slug = cleaned.replace(/\s+/g, "-");
  if (CANON_CATEGORIES.has(slug)) return slug;
  if (CATEGORY_ALIASES.has(slug)) return CATEGORY_ALIASES.get(slug);

  return slug;
}

function normalizeCategoriesArray(categories) {
  if (!Array.isArray(categories)) return [];
  const out = [];
  for (const c of categories) {
    const n = normalizeCategoryId(c);
    if (!n) continue;
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

function parseCategories(categoriesJson) {
  try {
    const arr = JSON.parse(categoriesJson || "[]");
    const raw = Array.isArray(arr) ? arr.map((x) => String(x)) : [];
    return normalizeCategoriesArray(raw);
  } catch {
    return [];
  }
}

function parseImages(imagesJson) {
  try {
    const arr = JSON.parse(imagesJson || "[]");
    return Array.isArray(arr) ? arr.filter(Boolean).slice(0, 3) : [];
  } catch {
    return [];
  }
}

function getRatingStatsByCompanyId(companyId) {
  const stats = db
    .prepare("SELECT AVG(value) as avg, COUNT(*) as votes FROM ratings WHERE serviceId = ?")
    .get(companyId);
  return {
    average: Number(Number(stats?.avg || 0).toFixed(2)),
    votes: Number(stats?.votes || 0),
  };
}

// ======================
// TEXTS (Forgot/Reset)
// ======================
function msg(lang, key) {
  const L = String(lang || "en").toLowerCase();
  const dict = {
    genericSent: {
      de: "Wenn die E-Mail existiert, senden wir dir einen Link zum Zurücksetzen.",
      en: "If this email exists, you'll receive a reset link.",
      bg: "Ако този имейл съществува, ще получиш линк за смяна на паролата.",
      ro: "Dacă acest e-mail există, vei primi un link de resetare.",
      ru: "Если этот адрес существует, вы получите ссылку для смены пароля.",
      sr: "Ako ovaj e-mail postoji, dobićeš link za promenu lozinke.",
      tr: "Bu e-posta kayıtlıysa bir sıfırlama bağlantısı alacaksın.",
      pl: "Jeśli ten e-mail istnieje, otrzymasz link do zmiany hasła.",
    },
    subject: {
      de: "AutoHelp – Passwort zurücksetzen",
      en: "AutoHelp – Reset your password",
      bg: "AutoHelp – Смяна на парола",
      ro: "AutoHelp – Resetarea parolei",
      ru: "AutoHelp – Смена пароля",
      sr: "AutoHelp – Promena lozinke",
      tr: "AutoHelp – Şifre sıfırlama",
      pl: "AutoHelp – Zmiana hasła",
    },
    emailText: {
      de: (link) =>
        `Hallo,\n\nklicke auf diesen Link, um dein Passwort zurückzusetzen:\n${link}\n\nDer Link ist 30 Minuten gültig.\n\nWenn du das nicht warst, ignoriere diese E-Mail.`,
      en: (link) =>
        `Hi,\n\nclick this link to reset your password:\n${link}\n\nThis link is valid for 30 minutes.\n\nIf this wasn't you, ignore this email.`,
      bg: (link) =>
        `Здравей,\n\nнатисни този линк, за да смениш паролата си:\n${link}\n\nЛинкът е валиден 30 минути.\n\nАко не си ти, просто игнорирай този имейл.`,
      ro: (link) =>
        `Salut,\n\napasă pe acest link pentru a-ți reseta parola:\n${link}\n\nLinkul este valabil 30 de minute.\n\nDacă nu ai fost tu, ignoră acest e-mail.`,
      ru: (link) =>
        `Здравствуйте,\n\nнажмите на эту ссылку, чтобы сменить пароль:\n${link}\n\nСсылка действительна 30 минут.\n\nЕсли это были не вы, просто проигнорируйте это письмо.`,
      sr: (link) =>
        `Zdravo,\n\nklikni na ovaj link da promeniš lozinku:\n${link}\n\nLink važi 30 minuta.\n\nAko to nisi bio/la ti, ignoriši ovaj e-mail.`,
      tr: (link) =>
        `Merhaba,\n\nşifreni sıfırlamak için bu bağlantıya tıkla:\n${link}\n\nBağlantı 30 dakika geçerlidir.\n\nBu isteği sen yapmadıysan bu e-postayı dikkate alma.`,
      pl: (link) =>
        `Cześć,\n\nkliknij ten link, aby zmienić hasło:\n${link}\n\nLink jest ważny 30 minut.\n\nJeśli to nie Ty, zignoruj tę wiadomość.`,
    },
  };
  const v = Object.hasOwn(dict, key) ? dict[key] : null;
  if (!v) return "";
  if (typeof v === "function") return v;
  // own keys only: a "lang" like "constructor" must not pick Object built-ins
  return Object.hasOwn(v, L) ? v[L] : v.en;
}

// ======================
// HEALTH
// ======================
app.get("/", (req, res) => res.send("AutoHelp server is running ✅"));
app.get("/health", (req, res) => {
  const exists = fs.existsSync(DB_FILE);
  let size = null;
  try {
    size = exists ? fs.statSync(DB_FILE).size : null;
  } catch {}
  res.json({
    ok: true,
    env: NODE_ENV,
    hasSmtp: hasSmtp(),
    hasUploads: hasUploads(),
    // server paths only for local troubleshooting, not on the public server
    ...(IS_PROD ? {} : { uploadDir: UPLOAD_DIR, dbFile: DB_FILE }),
    dbFileExists: exists,
    dbFileSize: size,
    updateBackup: fs.existsSync(PRE_UPDATE_BACKUP),
    time: new Date().toISOString(),
  });
});
app.get("/api/health", (req, res) => {
  res.status(200).json({
    ok: true,
    status: "up",
    env: NODE_ENV,
    time: new Date().toISOString(),
  });
});
app.head("/api/health", (req, res) => res.sendStatus(200));

// ======================
// ✅ UPLOAD MEDIA (logo + up to 3 images) - LOCAL
// POST /api/company/upload-media
// Fields: logo (1), images (up to 3)
// Auth: company
// Returns public URLs
// ======================
const uploadFields = upload.fields([
  { name: "logo", maxCount: 1 },
  { name: "images", maxCount: 3 },
]);

// A broken multipart body (busboy error) is the client's fault: 400, not 500.
function parseUpload(req, res, next) {
  uploadFields(req, res, (err) => {
    if (!err) return next();
    if (err instanceof multer.MulterError) return next(err);
    return next(httpError(400, "INVALID_UPLOAD"));
  });
}

app.post(
  "/api/company/upload-media",
  requireCompanyAuth,
  parseUpload,
  (req, res) => {
    try {
      if (!hasUploads()) {
        return res.status(500).json({ ok: false, error: "UPLOADS_NOT_AVAILABLE" });
      }

      const companyId = req.company.companyId;
      const base = getPublicBaseUrl(req);

      const logoFile = req.files?.logo?.[0] || null;
      const imageFiles = Array.isArray(req.files?.images) ? req.files.images.slice(0, 3) : [];

      // Check every file first; one bad file rejects the whole request.
      const planned = [];
      for (const [kind, f] of [
        ...(logoFile ? [["logo", logoFile]] : []),
        ...imageFiles.map((f) => ["img", f]),
      ]) {
        const ext = detectImageExt(f.buffer);
        if (!ext) return res.status(400).json({ ok: false, error: "ONLY_IMAGES_ALLOWED" });
        const problem = checkImageDimensions(f.buffer, ext);
        if (problem) return res.status(400).json({ ok: false, error: problem });
        planned.push({ kind, buffer: f.buffer, filename: safeFileName(companyId, kind, ext) });
      }

      const written = [];
      try {
        for (const p of planned) {
          fs.writeFileSync(path.join(UPLOAD_DIR, p.filename), p.buffer, { flag: "wx" });
          written.push(p.filename);
        }
      } catch (e) {
        for (const name of written) {
          try {
            fs.unlinkSync(path.join(UPLOAD_DIR, name));
          } catch {}
        }
        throw e;
      }

      let logoUrl = null;
      const images = [];
      for (const p of planned) {
        const url = `${base}/uploads/${encodeURIComponent(p.filename)}`;
        if (p.kind === "logo") logoUrl = url;
        else images.push(url);
      }

      // merge нови снимки със съществуващите (max 3, без дублиране)
      const existingRow = db.prepare("SELECT imagesJson FROM companies WHERE id = ?").get(companyId);
      let existingImages = [];
      try {
        const parsed = JSON.parse(existingRow?.imagesJson || "[]");
        if (Array.isArray(parsed)) existingImages = parsed.map(String).filter(Boolean);
      } catch {}

      const seen = new Set();
      const mergedImages = [];
      for (const url of [...existingImages, ...images]) {
        if (url && !seen.has(url) && mergedImages.length < 3) {
          seen.add(url);
          mergedImages.push(url);
        }
      }

      db.prepare(
        "UPDATE companies SET logoUrl = COALESCE(?, logoUrl), imagesJson = ? WHERE id = ?"
      ).run(
        logoUrl,
        JSON.stringify(mergedImages),
        companyId
      );

      return res.json({ ok: true, logoUrl, images: mergedImages });
    } catch (e) {
      console.error("upload-media error:", e?.message || e);
      return res.status(500).json({ ok: false, error: "UPLOAD_FAILED" });
    }
  }
);

// ======================
// RESET PASSWORD LANDING PAGE
// ======================
// [title, text, button, hint on a computer]; "lang" comes from the link in the
// e-mail, links without it follow the browser's language.
const RESET_PAGE = {
  de: ["Passwort zurücksetzen", "Tippe auf den Button, um AutoHelp zu öffnen und dein Passwort zu ändern.", "AutoHelp öffnen", "Am Computer? Öffne die E-Mail auf deinem Handy."],
  en: ["Reset password", "Tap the button to open AutoHelp and change your password.", "Open AutoHelp", "On a computer? Open the e-mail on your phone."],
  bg: ["Смяна на парола", "Натисни бутона, за да отвориш AutoHelp и да смениш паролата.", "Отвори AutoHelp", "Ако си на компютър — отвори имейла на телефона."],
  ro: ["Resetarea parolei", "Apasă butonul pentru a deschide AutoHelp și a-ți schimba parola.", "Deschide AutoHelp", "Ești la calculator? Deschide e-mailul pe telefon."],
  ru: ["Смена пароля", "Нажмите кнопку, чтобы открыть AutoHelp и сменить пароль.", "Открыть AutoHelp", "Вы за компьютером? Откройте письмо на телефоне."],
  sr: ["Promena lozinke", "Pritisni dugme da otvoriš AutoHelp i promeniš lozinku.", "Otvori AutoHelp", "Na računaru si? Otvori e-mail na telefonu."],
  tr: ["Şifre sıfırlama", "AutoHelp'i açıp şifreni değiştirmek için düğmeye dokun.", "AutoHelp'i aç", "Bilgisayarda mısın? E-postayı telefonunda aç."],
  pl: ["Zmiana hasła", "Naciśnij przycisk, aby otworzyć AutoHelp i zmienić hasło.", "Otwórz AutoHelp", "Przy komputerze? Otwórz e-mail na telefonie."],
};
function resetPageLang(req) {
  for (const raw of [req.query.lang, req.headers["accept-language"]]) {
    const l = String(raw || "").slice(0, 2).toLowerCase();
    if (Object.hasOwn(RESET_PAGE, l)) return l;
  }
  return "en";
}

app.get("/reset-password", (req, res) => {
  const pageLang = resetPageLang(req);
  const [pageTitle, pageText, pageButton, pageHint] = RESET_PAGE[pageLang];
  const token = String(req.query.token || "");
  const deepBase = normalizeDeepLinkBase(APP_DEEP_LINK_BASE);

  const appLink = `${deepBase}///reset-password?token=${encodeURIComponent(token)}`;
  const expoGoLink = EXP_DEEP_LINK_BASE
    ? `${EXP_DEEP_LINK_BASE}/--/reset-password?token=${encodeURIComponent(token)}`
    : "";

  // Own strict CSP: only this page's inline script (by nonce) may run, inline
  // styles are allowed, nothing is loaded from anywhere. Never cached, since
  // the URL carries the reset token.
  const nonce = crypto.randomBytes(16).toString("base64");
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
  );
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.send(`<!doctype html>
<html lang="${pageLang}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AutoHelp – ${pageTitle}</title>
<style>
body{font-family:system-ui,-apple-system,Segoe UI,Roboto;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#0b0f14;color:#fff}
.card{max-width:680px;padding:24px;border:1px solid #2a2f3a;border-radius:16px;background:#111827}
a.btn{display:inline-block;margin-top:14px;padding:12px 16px;border-radius:12px;background:#f59e0b;color:#000;text-decoration:none;font-weight:800}
.muted{opacity:.75;margin-top:10px;line-height:1.35}
code{background:#0b1220;padding:2px 6px;border-radius:8px}
.row{margin-top:10px; word-break:break-all;}
</style>
</head>
<body>
<div class="card">
  <h2 style="margin:0 0 8px 0;">${pageTitle}</h2>
  <div class="muted">${pageText}</div>

  <a class="btn" href="${appLink}">${pageButton}</a>
  ${expoGoLink ? `<a class="btn" style="margin-left:10px" href="${expoGoLink}">Open in Expo Go</a>` : ""}

  <div class="row muted">${pageHint}</div>
  <div class="row muted">App deep link: <code>${appLink}</code></div>
  ${expoGoLink ? `<div class="row muted">Expo Go link: <code>${expoGoLink}</code></div>` : ""}
</div>

<script nonce="${nonce}">
setTimeout(() => { window.location.href = "${appLink}"; }, 200);
${expoGoLink ? `setTimeout(() => { window.location.href = "${expoGoLink}"; }, 900);` : ""}
</script>
</body>
</html>`);
});

// ======================
// AUTH
// ======================
// Strict validation for the optional car_reg_month/car_reg_year fields on
// registration ONLY. Deliberately NOT reused by/shared with the vehicle
// POST/PUT endpoints (their existing inline checks have known quirks --
// truthy-check treats 0 as empty, no Number.isInteger check lets decimals
// and NaN through -- left untouched as a separate, already-tracked matter).
// Both fields stay independently optional here (no "both or neither" rule,
// preserving current product semantics): empty/null/undefined -> null;
// if provided, must be a finite integer within range, otherwise the whole
// request is rejected with 400 before any DB write is attempted.
function parseStrictRegDate(monthRaw, yearRaw) {
  const isEmpty = (v) => v === null || v === undefined || v === "";
  const isNumericInput = (v) => typeof v === "number" || typeof v === "string";

  let month = null;
  if (!isEmpty(monthRaw)) {
    if (!isNumericInput(monthRaw)) return { error: "INVALID_MONTH" };
    const n = Number(monthRaw);
    if (!Number.isInteger(n) || n < 1 || n > 12) return { error: "INVALID_MONTH" };
    month = n;
  }

  let year = null;
  if (!isEmpty(yearRaw)) {
    if (!isNumericInput(yearRaw)) return { error: "INVALID_YEAR" };
    const n = Number(yearRaw);
    if (!Number.isInteger(n) || n < 1900 || n > new Date().getFullYear()) return { error: "INVALID_YEAR" };
    year = n;
  }

  return { month, year };
}

app.post("/api/auth/register-user", rlRegister, (req, res) => {
  const { firstName = "", lastName = "", username = "", email = "", password = "",
          car_make, car_model, car_reg_month, car_reg_year,
          car_pickerl_month, car_pickerl_year } = req.body || {};
  const e = normalizeEmail(email);
  const u = String(username).trim();
  const fn = String(firstName).trim();
  const ln = String(lastName).trim();

  if (!fn || !ln || !u || !e || String(password).length < 6) {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }
  if (!isValidEmail(e)) return res.status(400).json({ ok: false, error: "INVALID_EMAIL" });

  const carPickerl = parsePickerlFields(car_pickerl_month, car_pickerl_year);
  if (carPickerl.error) return res.status(400).json({ ok: false, error: carPickerl.error });

  const carReg = parseStrictRegDate(car_reg_month, car_reg_year);
  if (carReg.error) return res.status(400).json({ ok: false, error: carReg.error });

  const exists =
    db.prepare("SELECT 1 FROM users WHERE email = ?").get(e) ||
    db.prepare("SELECT 1 FROM companies WHERE email = ?").get(e);

  if (exists) return res.status(409).json({ ok: false, error: "EMAIL_EXISTS" });

  const id = createId("u");
  const passwordHash = bcrypt.hashSync(String(password), 10);
  const createdAt = nowMs();

  db.prepare(
    "INSERT INTO users (id, email, username, firstName, lastName, passwordHash, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?)"
  ).run(id, e, u, fn, ln, passwordHash, createdAt);

  // Optional vehicle — create only if at least one field is provided
  const carMake = String(car_make || "").trim();
  const carModel = String(car_model || "").trim();
  if (carMake || carModel || carReg.month || carReg.year || carPickerl.month || carPickerl.year) {
    db.prepare(
      "INSERT INTO vehicles (user_id, make, model, reg_month, reg_year, pickerl_month, pickerl_year) VALUES (?, ?, ?, ?, ?, ?, ?)"
    ).run(id, carMake || null, carModel || null, carReg.month, carReg.year, carPickerl.month, carPickerl.year);
  }

  const token = signToken({ type: "user", userId: id });
  countActive("user", id);

  return res.json({ ok: true, token, user: { id, email: e, username: u, firstName: fn, lastName: ln, createdAt } });
});

app.post("/api/auth/login-user", rlLogin, (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");

  if (!password || (!email && !username)) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });

  const row = email
    ? db.prepare("SELECT * FROM users WHERE email = ?").get(email)
    : db.prepare("SELECT * FROM users WHERE username = ?").get(username);

  // One counter per real account (e-mail and username share it).
  const accountKey = row ? `user:id:${row.id}` : email ? `user:email:${email}` : `user:name:${username.toLowerCase()}`;
  if (!checkLoginPassword(res, accountKey, row, password)) return;

  const token = signToken({ type: "user", userId: row.id });
  countActive("user", row.id);

  return res.json({
    ok: true,
    token,
    user: {
      id: row.id,
      email: row.email,
      username: row.username,
      firstName: row.firstName,
      lastName: row.lastName,
      createdAt: row.createdAt,
    },
  });
});

// Register company
app.post("/api/auth/register-company", rlRegister, (req, res) => {
  const {
    companyName = "",
    phone = "",
    address = "",
    email = "",
    password = "",
    categories = [],
    lat = null,
    lng = null,
    workingHoursJson = null,
  } = req.body || {};

  const e = normalizeEmail(email);
  const normalizedCategories = normalizeCategoriesArray(categories);

  if (
    !String(companyName).trim() ||
    !String(phone).trim() ||
    !String(address).trim() ||
    !e ||
    String(password).length < 6 ||
    normalizedCategories.length === 0
  ) {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }
  if (!isValidEmail(e)) return res.status(400).json({ ok: false, error: "INVALID_EMAIL" });

  // New companies must register with a full international (E.164) phone number.
  const phoneE164 = normalizePhoneInput(phone);
  if (!isE164Phone(phoneE164)) {
    return res.status(400).json({ ok: false, error: "PHONE_INVALID" });
  }

  const exists =
    db.prepare("SELECT 1 FROM users WHERE email = ?").get(e) ||
    db.prepare("SELECT 1 FROM companies WHERE email = ?").get(e);

  if (exists) return res.status(409).json({ ok: false, error: "EMAIL_EXISTS" });

  // Only hours the company really entered. The registration form of the
  // installed apps sends no hours of its own, just the form's 09:00–18:00
  // defaults as `openingHours`; those are deliberately ignored, so a new
  // company's hours stay unknown until it sets them in the dashboard.
  const hoursToStore = normalizeWorkingHoursInput(workingHoursJson);
  if (hoursToStore === undefined) return res.status(400).json({ ok: false, error: "INVALID_WORKING_HOURS" });

  const servicesTextRaw = req.body?.servicesText;
  const servicesText = typeof servicesTextRaw === "string" ? servicesTextRaw.trim() : "";

  const id = createId("c");
  const passwordHash = bcrypt.hashSync(String(password), 10);
  const createdAt = nowMs();

  const coords = parseCoordPair(lat, lng);
  const latNum = coords ? coords.lat : null;
  const lngNum = coords ? coords.lng : null;

  const cols = ["id", "email", "companyName", "phone", "address", "passwordHash", "categoriesJson", "createdAt"];
  const vals = [
    id,
    e,
    String(companyName).trim(),
    phoneE164,
    String(address).trim(),
    passwordHash,
    JSON.stringify(normalizedCategories),
    createdAt,
  ];

  if (hasColumn("companies", "lat")) {
    cols.push("lat");
    vals.push(Number.isFinite(latNum) ? latNum : null);
  }
  if (hasColumn("companies", "lng")) {
    cols.push("lng");
    vals.push(Number.isFinite(lngNum) ? lngNum : null);
  }
  if (hasColumn("companies", "workingHoursJson")) {
    cols.push("workingHoursJson");
    vals.push(hoursToStore);
  }

  if (hasColumn("companies", "servicesText")) {
    cols.push("servicesText");
    vals.push(servicesText);
  }

  const placeholders = cols.map(() => "?").join(", ");
  db.prepare(`INSERT INTO companies (${cols.join(", ")}) VALUES (${placeholders})`).run(...vals);

  const token = signToken({ type: "company", companyId: id });
  countActive("company", id);

  return res.json({
    ok: true,
    token,
    company: {
      id,
      email: e,
      companyName: String(companyName).trim(),
      phone: phoneE164,
      address: String(address).trim(),
      categories: normalizedCategories,
      lat: Number.isFinite(latNum) ? latNum : null,
      lng: Number.isFinite(lngNum) ? lngNum : null,
      createdAt,
      servicesText,
    },
  });
});

app.post("/api/auth/login-company", rlLogin, (req, res) => {
  const identifier = String(req.body?.email || "").trim();
  const password = String(req.body?.password || "");
  if (!identifier || !password) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });

  let row;
  if (identifier.includes("@")) {
    row = db.prepare("SELECT * FROM companies WHERE email = ?").get(identifier.toLowerCase());
  } else {
    const rows = db.prepare("SELECT * FROM companies WHERE companyName = ?").all(identifier);
    row = rows.length === 1 ? rows[0] : null;
  }

  // One counter per real account (e-mail and company name share it).
  const accountKey = row ? `company:id:${row.id}` : `company:${identifier.toLowerCase()}`;
  if (!checkLoginPassword(res, accountKey, row, password)) return;

  const token = signToken({ type: "company", companyId: row.id });
  countActive("company", row.id);

  return res.json({
    ok: true,
    token,
    company: {
      id: row.id,
      email: row.email,
      companyName: row.companyName,
      phone: row.phone,
      address: row.address,
      categories: parseCategories(row.categoriesJson),
      lat: row.lat ?? null,
      lng: row.lng ?? null,
      workingHoursJson: row.workingHoursJson ?? null,
      logoUrl: row.logoUrl ?? null,
      images: parseImages(row.imagesJson),
      // ✅ NEW
      servicesText: typeof row.servicesText === "string" ? row.servicesText : "",
      createdAt: row.createdAt,
    },
  });
});

// Update profile
app.post("/api/company/update-profile", requireCompanyAuth, (req, res) => {
  const companyId = req.company.companyId;

  const lat = req.body?.lat;
  const lng = req.body?.lng;
  const workingHoursJson = req.body?.workingHoursJson;

  const servicesTextRaw = req.body?.servicesText;
  const servicesText = typeof servicesTextRaw === "string" ? servicesTextRaw : undefined;

  const logoUrlRaw = req.body?.logoUrl;
  const logoUrl = typeof logoUrlRaw === "string" ? logoUrlRaw : undefined;

  const imagesJsonRaw = req.body?.imagesJson;
  const imagesJson = typeof imagesJsonRaw === "string" ? imagesJsonRaw : undefined;

  const companyNameRaw = req.body?.companyName;
  const companyName = typeof companyNameRaw === "string" && companyNameRaw.trim() ? companyNameRaw.trim() : undefined;

  const phoneRaw = req.body?.phone;
  const phone = typeof phoneRaw === "string" && phoneRaw.trim() ? phoneRaw.trim() : undefined;

  const addressRaw = req.body?.address;
  const address = typeof addressRaw === "string" && addressRaw.trim() ? addressRaw.trim() : undefined;

  const emailRaw = req.body?.email;
  const emailNew = typeof emailRaw === "string" && emailRaw.trim() ? normalizeEmail(emailRaw) : undefined;

  // Check email uniqueness only if email is being changed
  if (emailNew !== undefined) {
    const current = db.prepare("SELECT email FROM companies WHERE id = ?").get(companyId);
    // Only a changed address must be valid: the dashboard always sends the
    // stored one along, and an older (non-conforming) one must not block saves.
    if (current && normalizeEmail(current.email) !== emailNew) {
      if (!isValidEmail(emailNew)) return res.status(400).json({ ok: false, error: "INVALID_EMAIL" });
      const taken =
        db.prepare("SELECT 1 FROM companies WHERE email = ? AND id != ?").get(emailNew, companyId) ||
        db.prepare("SELECT 1 FROM users WHERE email = ?").get(emailNew);
      if (taken) return res.status(409).json({ ok: false, error: "EMAIL_EXISTS" });
    }
  }

  // Phone is validated only when it actually changes: an existing company whose
  // stored number is legacy (non-international) can keep saving other fields,
  // and its number is never rewritten until it edits the phone itself.
  let phoneToStore;
  if (phone !== undefined) {
    const current = db.prepare("SELECT phone FROM companies WHERE id = ?").get(companyId);
    if (!current || phone !== String(current.phone || "").trim()) {
      const phoneE164 = normalizePhoneInput(phone);
      if (!isE164Phone(phoneE164)) {
        return res.status(400).json({ ok: false, error: "PHONE_INVALID" });
      }
      phoneToStore = phoneE164;
    }
  }

  // Coordinates are only ever replaced by a complete, valid pair. Empty,
  // partial or invalid values (e.g. the dashboard's empty fields after its
  // data failed to load) keep the stored position, so a company can't vanish
  // from the radius search by saving its profile.
  const coords = parseCoordPair(lat, lng);

  let hoursToStore;
  if (workingHoursJson !== undefined) {
    hoursToStore = normalizeWorkingHoursInput(workingHoursJson);
    if (hoursToStore === undefined) return res.status(400).json({ ok: false, error: "INVALID_WORKING_HOURS" });
  }

  const sets = [];
  const vals = [];

  if (coords && hasColumn("companies", "lat") && hasColumn("companies", "lng")) {
    sets.push("lat = ?", "lng = ?");
    vals.push(coords.lat, coords.lng);
  }
  if (hasColumn("companies", "workingHoursJson") && workingHoursJson !== undefined) {
    sets.push("workingHoursJson = ?");
    vals.push(hoursToStore);
  }

  // ✅ NEW: save servicesText
  if (hasColumn("companies", "servicesText") && servicesText !== undefined) {
    sets.push("servicesText = ?");
    vals.push(String(servicesText));
  }

  if (hasColumn("companies", "logoUrl") && logoUrl !== undefined) {
    sets.push("logoUrl = ?");
    vals.push(String(logoUrl));
  }
  if (hasColumn("companies", "imagesJson") && imagesJson !== undefined) {
    sets.push("imagesJson = ?");
    vals.push(String(imagesJson));
  }

  if (companyName !== undefined) {
    sets.push("companyName = ?");
    vals.push(companyName);
  }
  if (phoneToStore !== undefined) {
    sets.push("phone = ?");
    vals.push(phoneToStore);
  }
  if (address !== undefined) {
    sets.push("address = ?");
    vals.push(address);
  }
  if (emailNew !== undefined) {
    sets.push("email = ?");
    vals.push(emailNew);
  }

  // Nothing to change (e.g. only empty coordinates): a no-op success, as the
  // endpoint always answered before coordinates became optional here.
  if (!sets.length) return res.json({ ok: true });

  vals.push(companyId);
  db.prepare(`UPDATE companies SET ${sets.join(", ")} WHERE id = ?`).run(...vals);

  return res.json({ ok: true });
});

// Forgot/reset helpers
function findAccountByEmail(email) {
  const e = normalizeEmail(email);
  const u = db.prepare("SELECT id, email FROM users WHERE email = ?").get(e);
  if (u) return { type: "user", id: u.id, email: u.email };
  const c = db.prepare("SELECT id, email FROM companies WHERE email = ?").get(e);
  if (c) return { type: "company", id: c.id, email: c.email };
  return null;
}
function updatePasswordByAccount(type, id, newPassword) {
  const passwordHash = bcrypt.hashSync(String(newPassword), 10);
  if (type === "user") {
    db.prepare("UPDATE users SET passwordHash = ? WHERE id = ?").run(passwordHash, id);
    return true;
  }
  if (type === "company") {
    db.prepare("UPDATE companies SET passwordHash = ? WHERE id = ?").run(passwordHash, id);
    return true;
  }
  return false;
}

app.post("/api/auth/forgot-password", rlForgot, async (req, res) => {
  const email = normalizeEmail(req.body?.email);
  const lang = String(req.body?.lang || "en");
  const genericOk = { ok: true, message: msg(lang, "genericSent") };

  // A malformed address never reaches the mail library; the answer is the
  // same generic one, so it reveals nothing.
  if (!email || !isValidEmail(email)) return res.json(genericOk);

  // At most 3 reset e-mails per address per hour, whatever IP asks. The
  // answer stays the same generic one, so it reveals nothing about the account.
  if (resetMailsPerEmail.isBlocked(email)) return res.json(genericOk);

  const acc = findAccountByEmail(email);
  if (!acc) return res.json(genericOk);

  if (!hasSmtp()) return res.json(genericOk);
  resetMailsPerEmail.hit(email);

  const rawToken = crypto.randomBytes(32).toString("hex");
  const tokenHash = sha256Hex(rawToken);
  const createdAt = nowMs();
  const expiresAt = createdAt + RESET_TOKEN_TTL_MS;

  db.prepare("DELETE FROM password_resets WHERE accountType = ? AND accountId = ?").run(acc.type, acc.id);
  db.prepare(
    "INSERT INTO password_resets (tokenHash, accountType, accountId, expiresAt, createdAt) VALUES (?, ?, ?, ?, ?)"
  ).run(tokenHash, acc.type, acc.id, expiresAt, createdAt);

  const publicBase = getPublicBaseUrl(req);
  const linkLang = lang.toLowerCase();
  const resetLink = `${publicBase}/reset-password?token=${encodeURIComponent(rawToken)}${Object.hasOwn(RESET_PAGE, linkLang) ? `&lang=${linkLang}` : ""}`;

  // Answer first, send afterwards: waiting for SMTP only for existing
  // accounts would reveal through the response time that the account exists.
  res.json(genericOk);

  try {
    const transporter = getTransporter();
    await transporter.verify();
    await transporter.sendMail({
      from: SMTP_FROM,
      to: email,
      subject: msg(lang, "subject"),
      text: msg(lang, "emailText")(resetLink),
    });
  } catch (e) {
    console.log("❌ sendMail ERROR:", e?.message || e);
  }
});

app.post("/api/auth/reset-password", rlReset, (req, res) => {
  const token = String(req.body?.token || "").trim();
  const newPassword = String(req.body?.newPassword || "");

  if (!token || newPassword.length < 6) {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }

  const tokenHash = sha256Hex(token);
  const row = db.prepare("SELECT * FROM password_resets WHERE tokenHash = ?").get(tokenHash);

  if (!row) return res.status(400).json({ ok: false, error: "TOKEN_INVALID" });

  if (nowMs() > Number(row.expiresAt || 0)) {
    db.prepare("DELETE FROM password_resets WHERE tokenHash = ?").run(tokenHash);
    return res.status(400).json({ ok: false, error: "TOKEN_EXPIRED" });
  }

  const changed = updatePasswordByAccount(row.accountType, row.accountId, newPassword);
  db.prepare("DELETE FROM password_resets WHERE tokenHash = ?").run(tokenHash);

  if (!changed) return res.status(400).json({ ok: false, error: "ACCOUNT_NOT_FOUND" });

  return res.json({ ok: true });
});

// ======================
// DELETE ACCOUNT
// ======================
app.delete("/api/auth/delete-user", requireUserAuth, (req, res) => {
  const userId = req.user.userId;

  const deleteAccount = db.transaction(() => {
    db.prepare("DELETE FROM password_resets WHERE accountType = 'user' AND accountId = ?").run(userId);
    db.prepare("DELETE FROM review_reports WHERE ratingId IN (SELECT id FROM ratings WHERE userId = ?)").run(userId);
    db.prepare("DELETE FROM review_reports WHERE reporterType = 'user' AND reporterId = ?").run(userId);
    db.prepare("DELETE FROM ratings WHERE userId = ?").run(userId);
    db.prepare("DELETE FROM inquiries WHERE userId = ?").run(userId);
    db.prepare("DELETE FROM service_records WHERE user_id = ?").run(userId);
    db.prepare("DELETE FROM service_plans WHERE user_id = ?").run(userId);
    db.prepare("DELETE FROM vehicles WHERE user_id = ?").run(userId);
    countDeletedAccount("user", db.prepare("SELECT createdAt FROM users WHERE id = ?").get(userId)?.createdAt);
    db.prepare("DELETE FROM users WHERE id = ?").run(userId);
  });

  try {
    deleteAccount();
    return res.json({ ok: true });
  } catch (e) {
    console.error("delete-user error:", e?.message || e);
    return res.status(500).json({ ok: false, error: "SERVER_ERROR" });
  }
});

app.delete("/api/auth/delete-company", requireCompanyAuth, (req, res) => {
  const companyId = req.company.companyId;

  const deleteAccount = db.transaction(() => {
    db.prepare("DELETE FROM password_resets WHERE accountType = 'company' AND accountId = ?").run(companyId);
    db.prepare("DELETE FROM review_reports WHERE ratingId IN (SELECT id FROM ratings WHERE serviceId = ?)").run(companyId);
    db.prepare("DELETE FROM review_reports WHERE reporterType = 'company' AND reporterId = ?").run(companyId);
    db.prepare("DELETE FROM ratings WHERE serviceId = ?").run(companyId);
    db.prepare("DELETE FROM inquiries WHERE companyId = ?").run(companyId);
    db.prepare("DELETE FROM company_monthly_stats WHERE companyId = ?").run(companyId);
    countDeletedAccount("company", db.prepare("SELECT createdAt FROM companies WHERE id = ?").get(companyId)?.createdAt);
    db.prepare("DELETE FROM companies WHERE id = ?").run(companyId);
  });

  try {
    deleteAccount();
    return res.json({ ok: true });
  } catch (e) {
    console.error("delete-company error:", e?.message || e);
    return res.status(500).json({ ok: false, error: "SERVER_ERROR" });
  }
});

// ======================
// SEARCH BY NAME / TOWN
// ======================
// Lower case, without accents ("Vösendorf" = "vosendorf", "Straße" =
// "strasse"), punctuation as spaces. Every word typed must occur in the
// company's name or address. Common names of Austrian cities in the app's
// other languages find the German one ("Виена", "Beč", "Viyana" -> "wien").
const CITY_ALIASES = new Map(
  Object.entries({
    wien: ["виена", "вена", "беч", "vienna", "viena", "bec", "viyana", "wieden"],
    graz: ["грац", "grac"],
    linz: ["линц", "linc"],
    salzburg: ["залцбург", "зальцбург", "salcburg"],
    innsbruck: ["инсбрук", "insbruk"],
  }).flatMap(([city, names]) => names.map((n) => [n, city]))
);
function searchText(value) {
  return String(value ?? "")
    .toLowerCase()
    .replace(/ß/g, "ss")
    .normalize("NFC")
    .replace(/й/g, "\u0001") // a letter of its own, not "и" with an accent
    .normalize("NFD")
    .replace(/\p{M}+/gu, "")
    .replace(/\u0001/g, "й")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim();
}
function searchWords(q) {
  return searchText(String(q ?? "").slice(0, 100)).split(" ").filter(Boolean).slice(0, 8);
}
function matchesSearch(company, words) {
  if (words.length === 0) return true;
  const hay = `${searchText(company.companyName)} ${searchText(company.address)}`;
  return words.every((w) => hay.includes(w) || (CITY_ALIASES.has(w) && hay.includes(CITY_ALIASES.get(w))));
}

// GET /api/companies/map?category=tires&q=wien — every company with a
// position, only what a map pin needs. Registered before /api/companies/:id.
app.get("/api/companies/map", (req, res) => {
  const category = req.query.category ? normalizeCategoryId(String(req.query.category)) : "";
  const words = searchWords(req.query.q);
  const items = [];
  for (const c of db.prepare("SELECT * FROM companies WHERE lat IS NOT NULL AND lng IS NOT NULL").all()) {
    const categories = parseCategories(c.categoriesJson);
    if (category && !categories.includes(category)) continue;
    if (!matchesSearch(c, words)) continue;
    items.push({
      id: c.id,
      companyName: c.companyName,
      address: c.address,
      categories,
      lat: Number(c.lat),
      lng: Number(c.lng),
      openNow: isOpenNow(c.workingHoursJson),
      rating: getRatingStatsByCompanyId(c.id),
      logoUrl: c.logoUrl ?? null,
    });
  }
  return res.json({ ok: true, items });
});

// ======================
// ✅ COMPANIES LIST
// GET /api/companies?category=inspection&page=1&limit=20&lat=48.2&lng=16.3&radiusKm=30
// ======================
app.get("/api/companies", (req, res) => {
  const categoryRaw = req.query.category ? String(req.query.category) : "";
  const category = categoryRaw ? normalizeCategoryId(categoryRaw) : "";

  const page  = Math.max(1, parseInt(req.query.page)  || 1);
  const limit = Math.min(50, Math.max(1, parseInt(req.query.limit) || 20));

  // Radius params — optional. If not provided, behaviour is identical to before.
  const userLat   = req.query.lat      ? Number(req.query.lat)      : null;
  const userLng   = req.query.lng      ? Number(req.query.lng)      : null;
  const radiusKm  = req.query.radiusKm ? Number(req.query.radiusKm) : null;
  const hasUserPos = Number.isFinite(userLat) && Number.isFinite(userLng);
  const useRadius  = hasUserPos && Number.isFinite(radiusKm) && radiusKm > 0;
  const words = searchWords(req.query.q); // optional; none = every company, as before

  const rows = db.prepare(`SELECT * FROM companies`).all();

  const items = [];
  for (const c of rows) {
    const cats = parseCategories(c.categoriesJson);
    if (category && !cats.includes(category)) continue;
    if (!matchesSearch(c, words)) continue;

    const companyLat = typeof c.lat === "number" ? c.lat : null;
    const companyLng = typeof c.lng === "number" ? c.lng : null;
    const hasCoords  = companyLat !== null && companyLng !== null;

    // Radius mode: companies without coordinates are excluded
    if (useRadius && !hasCoords) continue;

    // Calculate distance if user position is known
    let distanceKm = null;
    if (hasUserPos && hasCoords) {
      distanceKm = haversineKm(userLat, userLng, companyLat, companyLng);
    }

    // Radius filter: exclude companies beyond the selected radius
    if (useRadius && distanceKm > radiusKm) continue;

    const openNow = isOpenNow(c.workingHoursJson);
    const rating  = getRatingStatsByCompanyId(c.id);

    items.push({
      id: c.id,
      email: c.email,
      companyName: c.companyName,
      phone: c.phone,
      address: c.address,
      categories: cats,
      lat: companyLat,
      lng: companyLng,
      openNow,
      distanceKm,
      rating,
      logoUrl: c.logoUrl ?? null,
      images: parseImages(c.imagesJson),
      servicesText: typeof c.servicesText === "string" ? c.servicesText : "",
      createdAt: c.createdAt,
    });
  }

  items.sort((a, b) => {
    // 1. Open first
    const aOpen = a.openNow === true ? 1 : 0;
    const bOpen = b.openNow === true ? 1 : 0;
    if (aOpen !== bOpen) return bOpen - aOpen;

    // 2. Distance (only when user position is known)
    if (hasUserPos) {
      const ad = typeof a.distanceKm === "number" ? a.distanceKm : Infinity;
      const bd = typeof b.distanceKm === "number" ? b.distanceKm : Infinity;
      if (ad !== bd) return ad - bd;
    }

    // 3. Rating
    if (a.rating.average !== b.rating.average) return b.rating.average - a.rating.average;
    if (a.rating.votes   !== b.rating.votes)   return b.rating.votes   - a.rating.votes;

    return Number(b.createdAt || 0) - Number(a.createdAt || 0);
  });

  const total      = items.length;
  const totalPages = Math.ceil(total / limit);
  const paginated  = items.slice((page - 1) * limit, page * limit);

  return res.json({
    ok: true,
    items: paginated,
    category,
    page,
    limit,
    total,
    totalPages,
    hasMore: page < totalPages,
    radiusKm: useRadius ? radiusKm : null,
  });
});

// ======================
// ✅ NEARBY
// ======================
app.get("/api/companies/nearby", (req, res) => {
  const lat = Number(req.query.lat);
  const lng = Number(req.query.lng);
  const radiusKm = req.query.radiusKm ? Number(req.query.radiusKm) : DEFAULT_RADIUS_KM;
  const categoryRaw = req.query.category ? String(req.query.category) : "";
  const category = categoryRaw ? normalizeCategoryId(categoryRaw) : "";

  if (!Number.isFinite(lat) || !Number.isFinite(lng)) {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }

  const rows = db.prepare(`
    SELECT
      c.*,
      COALESCE(r.avgRating, 0) as avgRating,
      COALESCE(r.votes, 0) as votes
    FROM companies c
    LEFT JOIN (
      SELECT serviceId, AVG(value) as avgRating, COUNT(*) as votes
      FROM ratings
      GROUP BY serviceId
    ) r ON r.serviceId = c.id
    WHERE c.lat IS NOT NULL AND c.lng IS NOT NULL
  `).all();

  const out = [];
  for (const c of rows) {
    const d = haversineKm(lat, lng, Number(c.lat), Number(c.lng));
    if (Number.isFinite(radiusKm) && d > radiusKm) continue;

    const cats = parseCategories(c.categoriesJson);
    if (category && !cats.includes(category)) continue;

    const openNow = isOpenNow(c.workingHoursJson);

    out.push({
      id: c.id,
      email: c.email,
      companyName: c.companyName,
      phone: c.phone,
      address: c.address,
      categories: cats,
      lat: Number(c.lat),
      lng: Number(c.lng),
      distanceKm: Number(d.toFixed(2)),
      openNow,
      rating: {
        average: Number(Number(c.avgRating || 0).toFixed(2)),
        votes: Number(c.votes || 0),
      },
      logoUrl: c.logoUrl ?? null,
      images: parseImages(c.imagesJson),
      // ✅ NEW
      servicesText: typeof c.servicesText === "string" ? c.servicesText : "",
    });
  }

  out.sort((a, b) => {
    const aOpen = a.openNow === true ? 1 : 0;
    const bOpen = b.openNow === true ? 1 : 0;
    if (aOpen !== bOpen) return bOpen - aOpen;
    if (a.distanceKm !== b.distanceKm) return a.distanceKm - b.distanceKm;
    if (a.rating.average !== b.rating.average) return b.rating.average - a.rating.average;
    return b.rating.votes - a.rating.votes;
  });

  return res.json({ ok: true, items: out, category });
});

// ======================
// ✅ NEAREST (single true-closest company, no radius cutoff, no open/rating bias)
// Used exclusively by Home's "Find nearest" button. Registered before
// /api/companies/:id so Express doesn't match "nearest" as an :id value.
// ======================
app.get("/api/companies/nearest", (req, res) => {
  const lat = Number(req.query.lat);
  const lng = Number(req.query.lng);

  if (!Number.isFinite(lat) || !Number.isFinite(lng)) {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }

  // Optional: ?exclude=wash skips companies that offer nothing else (a driver
  // looking for a workshop doesn't want a car wash). Not sent = as before.
  const exclude = String(req.query.exclude || "").split(",").map(normalizeCategoryId).filter(Boolean);

  const rows = db
    .prepare(`SELECT * FROM companies WHERE lat IS NOT NULL AND lng IS NOT NULL`)
    .all()
    .filter((c) => exclude.length === 0 || parseCategories(c.categoriesJson).some((cat) => !exclude.includes(cat)));

  let nearest = null;
  let nearestDist = Infinity;

  for (const c of rows) {
    const d = haversineKm(lat, lng, Number(c.lat), Number(c.lng));
    if (d < nearestDist) {
      nearestDist = d;
      nearest = c;
    }
  }

  if (!nearest) {
    return res.json({ ok: true, item: null });
  }

  const rating = getRatingStatsByCompanyId(nearest.id);

  return res.json({
    ok: true,
    item: {
      id: nearest.id,
      email: nearest.email,
      companyName: nearest.companyName,
      phone: nearest.phone,
      address: nearest.address,
      categories: parseCategories(nearest.categoriesJson),
      lat: Number(nearest.lat),
      lng: Number(nearest.lng),
      distanceKm: Number(nearestDist.toFixed(2)),
      openNow: isOpenNow(nearest.workingHoursJson),
      rating,
      logoUrl: nearest.logoUrl ?? null,
      images: parseImages(nearest.imagesJson),
      servicesText: typeof nearest.servicesText === "string" ? nearest.servicesText : "",
    },
  });
});

// ======================
// GEOCODING (address -> suggested position)
// ======================
// GET /api/geocode?q=<address>&lang=de
// Only ever a SUGGESTION: the app shows it on a map and the company must
// confirm (and may move) the pin; nothing is stored here.
//
// Provider: GEOCODER_PROVIDER = "nominatim" | "none" (default "none": the
// public OpenStreetMap service is only used once it has been switched on
// deliberately — see its usage policy). Its rules are kept server-side for
// all users together: one request per explicit click (no autocomplete), at
// most 1 request per second in total, an identifying User-Agent, results
// cached, and a per-IP limit against misuse of this public endpoint.
const GEOCODER_PROVIDER = String(process.env.GEOCODER_PROVIDER || "none").trim().toLowerCase();
const NOMINATIM_URL = String(process.env.NOMINATIM_URL || "https://nominatim.openstreetmap.org").replace(/\/+$/, "");
const GEOCODER_TIMEOUT_MS = Number(process.env.GEOCODER_TIMEOUT_MS || 6000);
const GEOCODER_USER_AGENT = `AutoHelp-Server/1.0 (+${FIXED_PUBLIC_BASE_URL || "https://autohelp-server.onrender.com"})`;
const GEOCODE_MIN_INTERVAL_MS = 1100;
const GEOCODE_MAX_WAITING = 5;
const GEOCODE_CACHE_MAX = 2000;
const GEOCODE_CACHE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const GEOCODE_EMPTY_TTL_MS = 24 * 60 * 60 * 1000;

const rlGeocode = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 20, keyPrefix: "geocode" });
const geocodeCache = new Map(); // key -> { at, ttl, results }
let geocodeQueue = Promise.resolve();
let geocodeWaiting = 0;
let geocodeLastCallAt = 0;

// Nominatim place_rank: 30 = building / house number, 26–29 = street, lower = area or city.
function geocodePrecision(placeRank) {
  const r = Number(placeRank);
  if (r >= 30) return "exact";
  if (r >= 26) return "street";
  return "area";
}

async function callNominatim(q, lang) {
  const url =
    `${NOMINATIM_URL}/search?format=jsonv2&addressdetails=0&limit=3&q=${encodeURIComponent(q)}` +
    (process.env.GEOCODER_EMAIL ? `&email=${encodeURIComponent(process.env.GEOCODER_EMAIL)}` : "");
  const resp = await fetch(url, {
    headers: { "User-Agent": GEOCODER_USER_AGENT, "Accept-Language": lang || "en" },
    signal: AbortSignal.timeout(GEOCODER_TIMEOUT_MS),
  });
  if (!resp.ok) throw new Error(`GEOCODER_HTTP_${resp.status}`);
  const list = await resp.json();
  if (!Array.isArray(list)) throw new Error("GEOCODER_BAD_RESPONSE");
  return list
    .map((r) => ({ coords: parseCoordPair(r.lat, r.lon), label: String(r.display_name || ""), precision: geocodePrecision(r.place_rank) }))
    .filter((r) => r.coords)
    .map((r) => ({ lat: r.coords.lat, lng: r.coords.lng, label: r.label.slice(0, 300), precision: r.precision }));
}

// One provider call at a time, at least GEOCODE_MIN_INTERVAL_MS apart.
function queuedGeocode(q, lang) {
  if (geocodeWaiting >= GEOCODE_MAX_WAITING) return Promise.reject(httpError(503, "GEOCODER_BUSY"));
  geocodeWaiting++;
  const run = geocodeQueue.then(async () => {
    const wait = geocodeLastCallAt + GEOCODE_MIN_INTERVAL_MS - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    try {
      return await callNominatim(q, lang);
    } finally {
      geocodeLastCallAt = Date.now();
      geocodeWaiting--;
    }
  });
  geocodeQueue = run.catch(() => {});
  return run;
}

app.get("/api/geocode", rlGeocode, async (req, res) => {
  const q = String(req.query.q || "").replace(/\s+/g, " ").trim();
  const lang = /^[a-z]{2}$/i.test(String(req.query.lang || "")) ? String(req.query.lang).toLowerCase() : "en";
  if (q.length < 5 || q.length > 300 || /[\u0000-\u001f]/.test(q)) {
    return res.status(400).json({ ok: false, error: "INVALID_ADDRESS" });
  }
  if (GEOCODER_PROVIDER !== "nominatim") return res.status(503).json({ ok: false, error: "GEOCODER_UNAVAILABLE" });

  const key = `${lang}|${q.toLowerCase()}`;
  const cached = geocodeCache.get(key);
  if (cached && Date.now() - cached.at < cached.ttl) return res.json({ ok: true, results: cached.results, cached: true });

  try {
    const results = await queuedGeocode(q, lang);
    if (geocodeCache.size >= GEOCODE_CACHE_MAX) geocodeCache.delete(geocodeCache.keys().next().value);
    geocodeCache.set(key, { at: Date.now(), ttl: results.length ? GEOCODE_CACHE_TTL_MS : GEOCODE_EMPTY_TTL_MS, results });
    return res.json({ ok: true, results });
  } catch (e) {
    if (e?.code === "GEOCODER_BUSY") return res.status(503).json({ ok: false, error: "GEOCODER_BUSY" });
    console.error("geocode error:", e?.message || e);
    return res.status(502).json({ ok: false, error: "GEOCODER_ERROR" });
  }
});

// Company details
app.get("/api/companies/:id", (req, res) => {
  const id = String(req.params.id || "").trim();
  if (!id) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });

  const c = db.prepare("SELECT * FROM companies WHERE id = ?").get(id);
  if (!c) return res.status(404).json({ ok: false, error: "NOT_FOUND" });

  const cats = parseCategories(c.categoriesJson);
  const openNow = isOpenNow(c.workingHoursJson);
  const rating = getRatingStatsByCompanyId(c.id);

  return res.json({
    ok: true,
    item: {
      id: c.id,
      email: c.email,
      companyName: c.companyName,
      phone: c.phone,
      address: c.address,
      categories: cats,
      lat: c.lat ?? null,
      lng: c.lng ?? null,
      workingHoursJson: c.workingHoursJson ?? null,
      openNow,
      rating,
      logoUrl: c.logoUrl ?? null,
      images: parseImages(c.imagesJson),
      // ✅ NEW
      servicesText: typeof c.servicesText === "string" ? c.servicesText : "",
      createdAt: c.createdAt,
    },
  });
});

// Ratings
app.post("/api/ratings", requireUserAuth, (req, res) => {
  const userId = req.user.userId;
  const serviceId = String(req.body?.serviceId || "").trim();
  const value = Number(req.body?.value);

  if (!serviceId || !Number.isInteger(value) || value < 1 || value > 5) {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }
  if (!db.prepare("SELECT 1 FROM companies WHERE id = ?").get(serviceId)) {
    return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  }

  // Kept as before for the installed apps: a second vote is refused (409).
  // Changing a rating is PUT /api/ratings/:serviceId.
  const existing = db.prepare("SELECT id FROM ratings WHERE userId = ? AND serviceId = ?").get(userId, serviceId);
  if (existing) return res.status(409).json({ ok: false, error: "ALREADY_VOTED" });

  const id = createId("r");
  const createdAt = nowMs();

  try {
    db.prepare("INSERT INTO ratings (id, userId, serviceId, value, createdAt) VALUES (?, ?, ?, ?, ?)").run(
      id,
      userId,
      serviceId,
      value,
      createdAt
    );
  } catch (e) {
    if (String(e?.message || "").toLowerCase().includes("unique")) {
      return res.status(409).json({ ok: false, error: "ALREADY_VOTED" });
    }
    console.error("ratings insert error:", e);
    return res.status(500).json({ ok: false, error: "SERVER_ERROR" });
  }

  const stats = db.prepare("SELECT AVG(value) as avg, COUNT(*) as votes FROM ratings WHERE serviceId = ?").get(serviceId);

  return res.status(201).json({
    ok: true,
    rating: { id, serviceId, value, createdAt },
    stats: { average: Number(stats?.avg || 0), votes: Number(stats?.votes || 0) },
  });
});

function ratingStats(serviceId) {
  const stats = db.prepare("SELECT AVG(value) as avg, COUNT(*) as votes FROM ratings WHERE serviceId = ?").get(serviceId);
  return { average: Number(stats?.avg || 0), votes: Number(stats?.votes || 0) };
}

// GET /api/ratings/mine/:serviceId — the logged-in user's own rating of a company (or null)
app.get("/api/ratings/mine/:serviceId", requireUserAuth, (req, res) => {
  const serviceId = String(req.params.serviceId || "").trim();
  const row = db
    .prepare("SELECT id, serviceId, value, createdAt, comment, commentHidden FROM ratings WHERE userId = ? AND serviceId = ?")
    .get(req.user.userId, serviceId);
  return res.json({ ok: true, serviceId, rating: row || null });
});

// PUT /api/ratings/:serviceId — set or change the user's own rating (1–5),
// optionally with a text: { value, comment }. comment not sent = the text
// stays as it is; "" removes it.
app.put("/api/ratings/:serviceId", requireUserAuth, (req, res) => {
  const userId = req.user.userId;
  const serviceId = String(req.params.serviceId || "").trim();
  const value = Number(req.body?.value);

  if (!Number.isInteger(value) || value < 1 || value > 5) {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }
  const hasComment = req.body?.comment !== undefined;
  const comment = hasComment ? cleanText(req.body.comment, REVIEW_MAX) : null;
  if (hasComment && comment === null) return res.status(400).json({ ok: false, error: "INVALID_COMMENT" });
  if (comment && containsLink(comment)) return res.status(400).json({ ok: false, error: "LINKS_NOT_ALLOWED" });
  if (!db.prepare("SELECT 1 FROM companies WHERE id = ?").get(serviceId)) {
    return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  }

  // One row per user and company: change the existing rating or add it. Done
  // in one synchronous transaction, so parallel requests can't duplicate it
  // (and it doesn't depend on the table's UNIQUE constraint being present).
  db.transaction(() => {
    const changed = db.prepare("UPDATE ratings SET value = ? WHERE userId = ? AND serviceId = ?").run(value, userId, serviceId);
    if (changed.changes === 0) {
      db.prepare("INSERT INTO ratings (id, userId, serviceId, value, createdAt) VALUES (?, ?, ?, ?, ?)").run(
        createId("r"),
        userId,
        serviceId,
        value,
        nowMs()
      );
    }
    if (hasComment) {
      // Once hidden by moderation, the text stays hidden after an edit too.
      db.prepare("UPDATE ratings SET comment = ?, commentAt = ? WHERE userId = ? AND serviceId = ? AND comment IS NOT ?").run(
        comment || null,
        comment ? nowMs() : null,
        userId,
        serviceId,
        comment || null
      );
    }
  })();

  const rating = db
    .prepare("SELECT id, serviceId, value, createdAt, comment, commentHidden FROM ratings WHERE userId = ? AND serviceId = ?")
    .get(userId, serviceId);
  return res.json({ ok: true, rating, stats: ratingStats(serviceId) });
});

app.get("/api/ratings/stats/:serviceId", (req, res) => {
  const serviceId = String(req.params.serviceId || "").trim();
  if (!serviceId) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });

  const stats = db.prepare("SELECT AVG(value) as avg, COUNT(*) as votes FROM ratings WHERE serviceId = ?").get(serviceId);
  const company = db.prepare("SELECT viewCount, callCount FROM companies WHERE id = ?").get(serviceId);

  return res.json({
    ok: true,
    serviceId,
    average: Number(stats?.avg || 0),
    votes: Number(stats?.votes || 0),
    views: Number(company?.viewCount || 0),
    calls: Number(company?.callCount || 0),
  });
});

// ✅ Track profile view (called from ServiceDetail on open)
app.post("/api/companies/:id/view", (req, res) => {
  const id = String(req.params.id || "").trim();
  if (!id) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });

  const company = db.prepare("SELECT id FROM companies WHERE id = ?").get(id);
  if (!company) return res.status(404).json({ ok: false, error: "NOT_FOUND" });

  db.prepare("UPDATE companies SET viewCount = COALESCE(viewCount, 0) + 1 WHERE id = ?").run(id);
  countMonthly(id, "views");
  const updated = db.prepare("SELECT viewCount FROM companies WHERE id = ?").get(id);

  return res.json({ ok: true, views: Number(updated?.viewCount || 0) });
});

app.post("/api/companies/:id/call", (req, res) => {
  const id = String(req.params.id || "").trim();
  if (!id) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  const company = db.prepare("SELECT id FROM companies WHERE id = ?").get(id);
  if (!company) return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  db.prepare("UPDATE companies SET callCount = COALESCE(callCount, 0) + 1 WHERE id = ?").run(id);
  countMonthly(id, "calls");
  const updated = db.prepare("SELECT callCount FROM companies WHERE id = ?").get(id);
  return res.json({ ok: true, calls: Number(updated?.callCount || 0) });
});

// ======================
// SHARED TEXT RULES (reviews, enquiries)
// ======================
const REVIEW_MAX = 1000;
const INQUIRY_MIN = 10;
const INQUIRY_MAX = 1500;

// Trimmed plain text without control characters (line breaks stay), or null
// when it isn't a string or is too long.
function cleanText(value, max) {
  if (typeof value !== "string" || value.length > max * 2) return null;
  const s = value
    .replace(/\r\n?/g, "\n")
    .replace(/[\u0000-\u0009\u000b-\u001f\u007f‪-‮⁦-⁩]/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
  return s.length > max ? null : s;
}
// Public reviews carry no links (spam).
function containsLink(text) {
  return /https?:\/\/|www\./i.test(text) || /\b[a-z0-9-]+\.(?:com|net|org|info|biz|shop|at|de|bg|ro|ru|rs|eu)\b/i.test(text);
}

// One e-mail, never blocking or failing the request that caused it.
function sendMailLater(to, subject, text) {
  if (!hasSmtp() || !isValidEmail(to)) return;
  setImmediate(async () => {
    try {
      await getTransporter().sendMail({ from: SMTP_FROM, to, subject, text });
    } catch (e) {
      console.log("❌ sendMail ERROR:", e?.message || e);
    }
  });
}

// The signed-in account of either kind: { type, id } or null.
function readAccount(req) {
  const m = String(req.headers.authorization || "").match(/^Bearer\s+(.+)$/i);
  if (!m) return null;
  try {
    const d = jwt.verify(m[1], JWT_SECRET);
    if (d?.type === "user" && d.userId && db.prepare("SELECT 1 FROM users WHERE id = ?").get(String(d.userId))) return { type: "user", id: d.userId };
    if (d?.type === "company" && d.companyId && db.prepare("SELECT 1 FROM companies WHERE id = ?").get(String(d.companyId))) return { type: "company", id: d.companyId };
  } catch {}
  return null;
}

// ======================
// MONTHLY STATISTICS
// ======================
const viennaMonthFormat = new Intl.DateTimeFormat("en-CA", { timeZone: BUSINESS_TIME_ZONE, year: "numeric", month: "2-digit" });
function viennaMonth(ms = nowMs()) {
  const p = Object.fromEntries(viennaMonthFormat.formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  return `${p.year}-${p.month}`;
}
function countMonthly(companyId, column) {
  if (!["views", "calls", "inquiries"].includes(column)) return;
  db.prepare(
    `INSERT INTO company_monthly_stats (companyId, month, ${column}) VALUES (?, ?, 1)
     ON CONFLICT (companyId, month) DO UPDATE SET ${column} = ${column} + 1`
  ).run(companyId, viennaMonth());
  bumpUsage(viennaMonth(), "all", column);
}

// ======================
// OWNER STATISTICS (/admin)
// ======================
// Only numbers: how many, never who.
//   app_usage    finished counters per period ("2026-12" or "2026-12-08") and kind
//                metric "active"   different accounts that used the app
//                       "views" / "calls" / "inquiries"   all companies together
//                       "deleted"  accounts deleted in this month
//                       "gone"     deleted accounts that had registered in this month
//   usage_seen   while a day / month runs: one mark per account, so that it is
//                counted once. The mark is an HMAC with a random key of that
//                period; marks and key are deleted when the period is over.
db.exec(`
  CREATE TABLE IF NOT EXISTS app_usage (
    period  TEXT NOT NULL,
    kind    TEXT NOT NULL,
    metric  TEXT NOT NULL,
    n       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (period, kind, metric)
  );
  CREATE TABLE IF NOT EXISTS usage_seen (
    period  TEXT NOT NULL,
    mark    TEXT NOT NULL,
    PRIMARY KEY (period, mark)
  );
  CREATE TABLE IF NOT EXISTS usage_keys (
    period  TEXT PRIMARY KEY,
    secret  TEXT NOT NULL
  );
`);

function bumpUsage(period, kind, metric, by = 1) {
  db.prepare(
    `INSERT INTO app_usage (period, kind, metric, n) VALUES (?, ?, ?, ?)
     ON CONFLICT (period, kind, metric) DO UPDATE SET n = n + excluded.n`
  ).run(period, kind, metric, by);
}

// Once: take over what the companies' monthly statistics have counted so far.
const USAGE_START = "usage-2026-12";
db.transaction(() => {
  if (db.prepare("SELECT 1 FROM data_fixes WHERE name = ?").get(USAGE_START)) return;
  for (const r of db.prepare("SELECT month, SUM(views) AS views, SUM(calls) AS calls, SUM(inquiries) AS inquiries FROM company_monthly_stats GROUP BY month").all()) {
    for (const metric of ["views", "calls", "inquiries"]) if (r[metric]) bumpUsage(r.month, "all", metric, r[metric]);
  }
  db.prepare("INSERT INTO data_fixes (name, appliedAt) VALUES (?, ?)").run(USAGE_START, nowMs());
})();

const viennaDayFormat = new Intl.DateTimeFormat("en-CA", { timeZone: BUSINESS_TIME_ZONE, year: "numeric", month: "2-digit", day: "2-digit" });
function viennaDay(ms = nowMs()) {
  const p = Object.fromEntries(viennaDayFormat.formatToParts(new Date(ms)).map((x) => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day}`;
}

function forgetOldMarks(day = viennaDay()) {
  const month = day.slice(0, 7);
  db.prepare("DELETE FROM usage_seen WHERE period NOT IN (?, ?)").run(day, month);
  db.prepare("DELETE FROM usage_keys WHERE period NOT IN (?, ?)").run(day, month);
}

const seenToday = { day: "", ids: new Set() }; // spares the database on every further request
// Never disturbs the request it is called from.
function countActive(kind, id) {
  try {
    const day = viennaDay();
    const account = `${kind}:${id}`;
    if (seenToday.day === day && seenToday.ids.has(account)) return;
    db.transaction(() => {
      if (seenToday.day !== day) forgetOldMarks(day);
      for (const period of [day, day.slice(0, 7)]) {
        db.prepare("INSERT OR IGNORE INTO usage_keys (period, secret) VALUES (?, ?)").run(period, crypto.randomBytes(32).toString("hex"));
        const { secret } = db.prepare("SELECT secret FROM usage_keys WHERE period = ?").get(period);
        const mark = crypto.createHmac("sha256", secret).update(account).digest("hex");
        if (db.prepare("INSERT OR IGNORE INTO usage_seen (period, mark) VALUES (?, ?)").run(period, mark).changes) bumpUsage(period, kind, "active");
      }
    })();
    if (seenToday.day !== day) {
      seenToday.day = day;
      seenToday.ids.clear();
    }
    seenToday.ids.add(account);
  } catch (e) {
    console.log("⚠️ Usage count warning:", e?.message || e);
  }
}
setInterval(() => {
  try {
    forgetOldMarks();
  } catch {}
}, 60 * 60 * 1000).unref?.();

// Called inside the delete transaction, before the account row is removed.
function countDeletedAccount(kind, createdAt) {
  bumpUsage(viennaMonth(), kind, "deleted");
  if (Number(createdAt) > 0) bumpUsage(viennaMonth(Number(createdAt)), kind, "gone");
}

// ---- the page. Off until ADMIN_PASSWORD (12+ characters) is set. ----
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || "").trim();
const ADMIN_ON = ADMIN_PASSWORD.length >= 12;
if (ADMIN_PASSWORD && !ADMIN_ON) console.warn("⚠️ ADMIN_PASSWORD needs at least 12 characters; /admin stays off.");
// part of the session, so that a new password ends all old sessions
const ADMIN_STAMP = crypto.createHmac("sha256", JWT_SECRET).update(`admin:${ADMIN_PASSWORD}`).digest("hex");
const ADMIN_SESSION_S = 12 * 60 * 60;
const rlAdmin = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 20, keyPrefix: "admin" });
const adminThrottle = createFailureThrottle();

function adminCookie(value, maxAge) {
  return `ah_admin=${value}; Path=/admin; Max-Age=${maxAge}; HttpOnly; SameSite=Strict${IS_PROD ? "; Secure" : ""}`;
}
function isAdmin(req) {
  const m = String(req.headers.cookie || "").match(/(?:^|;\s*)ah_admin=([^;]+)/);
  if (!m) return false;
  try {
    const d = jwt.verify(m[1], JWT_SECRET);
    return d?.type === "admin" && d.stamp === ADMIN_STAMP;
  } catch {
    return false;
  }
}

const ADMIN_CSS = `
*{box-sizing:border-box}body{font:16px/1.45 system-ui,sans-serif;background:#0b0b0e;color:#f6f6f8;margin:0;padding:20px 16px 48px}
main{max-width:1080px;margin:auto}h1{font-size:1.5rem;margin:0}h2{font-size:1.1rem;margin:32px 0 10px}
header{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}
p,.note{color:#b6b6c0}.note{font-size:.88rem;margin:8px 0 0}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.tile{background:#17171d;border-radius:14px;padding:14px}.tile span{display:block;color:#b6b6c0;font-size:.88rem}
.tile b{display:block;font-size:1.8rem;line-height:1.2}.tile small{color:#b6b6c0}
.scroll{overflow-x:auto;background:#17171d;border-radius:14px}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
th,td{padding:10px 12px;text-align:right;white-space:nowrap;border-top:1px solid #2a2a33}
thead th{border-top:0;color:#b6b6c0;font-weight:600;font-size:.85rem}
th:first-child,td:first-child{text-align:left}tbody th{font-weight:600;white-space:normal;min-width:130px}
.bar{display:inline-block;height:10px;border-radius:0 4px 4px 0;background:#e8622a;vertical-align:middle}
td.wide{width:55%;text-align:left}
input,button{font:inherit;min-height:48px;border-radius:12px;border:1px solid #3a3a45;padding:0 14px}
input{width:100%;background:#17171d;color:#fff;margin:6px 0 14px}
button{background:#fa5a1b;color:#160903;font-weight:700;border:0}button.quiet{background:#2b2b33;color:#fff;min-height:44px}
.login{max-width:380px;margin:12vh auto 0}.err{color:#ffb39a}`;
function adminPage(res, status, body) {
  res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  return res
    .status(status)
    .type("html")
    .send(
      `<!doctype html><html lang="bg"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>AutoHelp – статистика</title><style>${ADMIN_CSS}</style></head><body><main>${body}</main></body></html>`
    );
}
function adminLogin(res, status, error = "") {
  return adminPage(
    res,
    status,
    `<form class="login" method="post" action="/admin/login"><h1>AutoHelp – статистика</h1>${error ? `<p class="err" role="alert">${error}</p>` : ""}
     <p><label for="p">Парола</label><input id="p" name="password" type="password" autocomplete="current-password" required autofocus></p><button>Влез</button></form>`
  );
}

const BG_MONTHS = ["януари", "февруари", "март", "април", "май", "юни", "юли", "август", "септември", "октомври", "ноември", "декември"];
const bgMonth = (m) => `${BG_MONTHS[Number(m.slice(5)) - 1]} ${m.slice(0, 4)}`;
const bgDay = (d) => `${d.slice(8)}.${d.slice(5, 7)}.`;
const bgNumber = (n) => Number(n || 0).toLocaleString("bg-BG");

function ownerStats() {
  const month = viennaMonth();
  const day = viennaDay();
  const startedAt = Number(db.prepare("SELECT appliedAt FROM data_fixes WHERE name = ?").get(USAGE_START)?.appliedAt || nowMs());
  const countingFrom = viennaMonth(startedAt);
  const usage = new Map(db.prepare("SELECT period, kind, metric, n FROM app_usage").all().map((r) => [`${r.period}|${r.kind}|${r.metric}`, r.n]));
  const used = (period, kind, metric) => usage.get(`${period}|${kind}|${metric}`) || 0;

  const perMonth = (table) => {
    const out = new Map();
    for (const r of db.prepare(`SELECT createdAt FROM ${table} WHERE createdAt > 0`).all()) {
      const m = viennaMonth(Number(r.createdAt));
      out.set(m, (out.get(m) || 0) + 1);
    }
    return out;
  };
  const users = perMonth("users");
  const companies = perMonth("companies");
  const ratings = perMonth("ratings");
  const gone = [...usage.keys()].filter((k) => k.endsWith("|gone")).map((k) => k.slice(0, 7));

  const first = [month, ...users.keys(), ...companies.keys(), ...gone].sort()[0];
  const months = [];
  for (let [y, m] = month.split("-").map(Number), i = 0; i < 36; i++) {
    const key = `${y}-${String(m).padStart(2, "0")}`;
    if (key < first) break;
    const counted = key >= countingFrom;
    months.push({
      month: key,
      users: (users.get(key) || 0) + used(key, "user", "gone"),
      companies: (companies.get(key) || 0) + used(key, "company", "gone"),
      ratings: ratings.get(key) || 0,
      activeUsers: counted ? used(key, "user", "active") : null,
      activeCompanies: counted ? used(key, "company", "active") : null,
      views: counted ? used(key, "all", "views") : null,
      calls: counted ? used(key, "all", "calls") : null,
      inquiries: counted ? used(key, "all", "inquiries") : null,
      deleted: counted ? used(key, "user", "deleted") + used(key, "company", "deleted") : null,
    });
    m -= 1;
    if (m === 0) [y, m] = [y - 1, 12];
  }

  const days = [];
  const firstDay = viennaDay(startedAt);
  const [dy, dm, dd] = day.split("-").map(Number);
  for (let back = 0; back < 14; back++) {
    const key = new Date(Date.UTC(dy, dm - 1, dd - back)).toISOString().slice(0, 10);
    if (key < firstDay) break;
    days.push({ day: key, users: used(key, "user", "active"), companies: used(key, "company", "active") });
  }

  const one = (sql) => Number(db.prepare(sql).get().n || 0);
  return {
    month,
    startedOn: firstDay,
    totals: {
      users: one("SELECT COUNT(*) AS n FROM users"),
      companies: one("SELECT COUNT(*) AS n FROM companies"),
      vehicles: one("SELECT COUNT(*) AS n FROM vehicles"),
      views: one("SELECT SUM(viewCount) AS n FROM companies"),
      calls: one("SELECT SUM(callCount) AS n FROM companies"),
      inquiries: one("SELECT SUM(n) AS n FROM app_usage WHERE kind = 'all' AND metric = 'inquiries'"),
    },
    months,
    days,
    shops: db
      .prepare(
        `SELECT c.companyName AS name, COALESCE(c.viewCount, 0) AS views, COALESCE(c.callCount, 0) AS calls,
                COALESCE(s.views, 0) AS monthViews, COALESCE(s.calls, 0) AS monthCalls,
                (SELECT COALESCE(SUM(inquiries), 0) FROM company_monthly_stats x WHERE x.companyId = c.id) AS inquiries,
                (SELECT COUNT(*) FROM inquiries q WHERE q.companyId = c.id AND q.reply IS NULL) AS unanswered
         FROM companies c LEFT JOIN company_monthly_stats s ON s.companyId = c.id AND s.month = ?
         ORDER BY views DESC, calls DESC, name`
      )
      .all(month),
  };
}

app.get("/admin", (req, res, next) => {
  if (!ADMIN_ON) return next();
  if (!isAdmin(req)) return adminLogin(res, 200);
  const s = ownerStats();
  const now = s.months[0];
  const today = s.days[0] || { users: 0, companies: 0 };
  const tile = (label, n, small = "") => `<div class="tile"><span>${label}</span><b>${bgNumber(n)}</b>${small ? `<small>${small}</small>` : ""}</div>`;
  const cell = (n) => `<td>${n === null ? "–" : bgNumber(n)}</td>`;
  const max = Math.max(1, ...s.days.map((d) => d.users + d.companies));
  return adminPage(
    res,
    200,
    `<header><h1>AutoHelp – статистика</h1><form method="post" action="/admin/logout"><button class="quiet">Изход</button></form></header>
    <div class="tiles">
      ${tile("Шофьори", s.totals.users, `нови този месец: ${bgNumber(now.users)}`)}
      ${tile("Фирми", s.totals.companies, `нови този месец: ${bgNumber(now.companies)}`)}
      ${tile("Влизали днес", today.users + today.companies, `шофьори ${bgNumber(today.users)}, фирми ${bgNumber(today.companies)}`)}
      ${tile("Влизали този месец", now.activeUsers + now.activeCompanies, `шофьори ${bgNumber(now.activeUsers)}, фирми ${bgNumber(now.activeCompanies)}`)}
      ${tile("Гледания на сервизи", s.totals.views, `този месец: ${bgNumber(now.views)}`)}
      ${tile("Обаждания", s.totals.calls, `този месец: ${bgNumber(now.calls)}`)}
      ${tile("Запитвания", s.totals.inquiries, `този месец: ${bgNumber(now.inquiries)}`)}
      ${tile("Автомобили в гаража", s.totals.vehicles)}
    </div>
    <h2>По месеци</h2>
    <div class="scroll"><table id="months"><thead><tr><th>Месец</th><th>Нови шофьори</th><th>Нови фирми</th><th>Влизали шофьори</th><th>Влизали фирми</th><th>Гледания</th><th>Обаждания</th><th>Запитвания</th><th>Оценки</th><th>Изтрити акаунти</th></tr></thead><tbody>
    ${s.months.map((m) => `<tr><th scope="row">${bgMonth(m.month)}</th>${[m.users, m.companies, m.activeUsers, m.activeCompanies, m.views, m.calls, m.inquiries, m.ratings, m.deleted].map(cell).join("")}</tr>`).join("")}
    </tbody></table></div>
    <p class="note">„–“ значи, че тогава още не се е броило по месеци. Броенето на влизанията започва на ${bgDay(s.startedOn)}${s.startedOn.slice(0, 4)}. Всеки акаунт се брои веднъж на ден и веднъж на месец. Обаждане е натискане на бутона за обаждане.</p>
    <h2>Влизали през последните 14 дни</h2>
    <div class="scroll"><table id="days"><thead><tr><th>Ден</th><th>Шофьори</th><th>Фирми</th><th>Общо</th><th></th></tr></thead><tbody>
    ${s.days
      .map((d) => {
        const n = d.users + d.companies;
        return `<tr><th scope="row">${bgDay(d.day)}</th>${cell(d.users)}${cell(d.companies)}${cell(n)}<td class="wide">${n ? `<span class="bar" style="width:${Math.max(2, Math.round((n / max) * 100))}%"></span>` : ""}</td></tr>`;
      })
      .join("")}
    </tbody></table></div>
    <h2>По сервизи</h2>
    <div class="scroll"><table id="shops"><thead><tr><th>Сервиз</th><th>Гледания общо</th><th>този месец</th><th>Обаждания общо</th><th>този месец</th><th>Запитвания</th><th>Без отговор</th></tr></thead><tbody>
    ${s.shops.map((c) => `<tr><th scope="row">${escapeHtml(c.name)}</th>${[c.views, c.monthViews, c.calls, c.monthCalls, c.inquiries, c.unanswered].map(cell).join("")}</tr>`).join("")}
    </tbody></table></div>`
  );
});

app.post("/admin/login", (req, res, next) => (ADMIN_ON ? rlAdmin(req, res, next) : next("route")), (req, res) => {
  const wait = adminThrottle.retryAfterMs("admin");
  if (wait > 0) return adminLogin(res, 429, "Твърде много опити. Изчакай две минути и опитай пак.");
  const digest = (v) => crypto.createHash("sha256").update(String(v ?? "")).digest();
  if (!crypto.timingSafeEqual(digest(req.body?.password), digest(ADMIN_PASSWORD))) {
    adminThrottle.fail("admin");
    return adminLogin(res, 401, "Грешна парола.");
  }
  adminThrottle.clear("admin");
  res.setHeader("Set-Cookie", adminCookie(jwt.sign({ type: "admin", stamp: ADMIN_STAMP }, JWT_SECRET, { expiresIn: ADMIN_SESSION_S }), ADMIN_SESSION_S));
  return res.redirect(303, "/admin");
});
app.post("/admin/logout", (req, res) => {
  res.setHeader("Set-Cookie", adminCookie("", 0));
  return res.redirect(303, "/admin");
});

// GET /api/company/stats/monthly — the company's own last 6 months, oldest first
app.get("/api/company/stats/monthly", requireCompanyAuth, (req, res) => {
  const companyId = req.company.companyId;
  const [y, m] = viennaMonth().split("-").map(Number);
  const months = [];
  for (let back = 5; back >= 0; back--) {
    const d = new Date(Date.UTC(y, m - 1 - back, 1));
    months.push(`${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`);
  }
  const rows = new Map(
    db.prepare("SELECT * FROM company_monthly_stats WHERE companyId = ? AND month >= ?").all(companyId, months[0]).map((r) => [r.month, r])
  );
  return res.json({
    ok: true,
    months: months.map((month) => {
      const r = rows.get(month);
      return { month, views: r?.views || 0, calls: r?.calls || 0, inquiries: r?.inquiries || 0 };
    }),
  });
});

// ======================
// REVIEWS (text next to the stars)
// ======================
// Shown with the first name and the initial of the last name only.
function reviewAuthor(firstName, lastName) {
  const first = String(firstName || "").trim().slice(0, 40);
  const initial = Array.from(String(lastName || "").trim())[0];
  return [first, initial ? `${initial.toUpperCase()}.` : ""].filter(Boolean).join(" ");
}

// GET /api/companies/:id/reviews?page=1 — newest first, 10 per page
app.get("/api/companies/:id/reviews", (req, res) => {
  const id = String(req.params.id || "").trim();
  if (!db.prepare("SELECT 1 FROM companies WHERE id = ?").get(id)) return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  const limit = 10;
  const page = Math.min(1000, Math.max(1, parseInt(req.query.page) || 1));
  const where = "r.serviceId = ? AND r.comment IS NOT NULL AND r.commentHidden = 0";
  const total = db.prepare(`SELECT COUNT(*) AS n FROM ratings r JOIN users u ON u.id = r.userId WHERE ${where}`).get(id).n;
  const rows = db
    .prepare(
      `SELECT r.id, r.value, r.comment, r.commentAt, u.firstName, u.lastName
       FROM ratings r JOIN users u ON u.id = r.userId
       WHERE ${where} ORDER BY r.commentAt DESC, r.id LIMIT ? OFFSET ?`
    )
    .all(id, limit, (page - 1) * limit);
  return res.json({
    ok: true,
    total,
    page,
    hasMore: page * limit < total,
    items: rows.map((r) => ({ id: r.id, value: r.value, comment: r.comment, createdAt: r.commentAt, author: reviewAuthor(r.firstName, r.lastName) })),
  });
});

// Reported reviews go by e-mail to the operator (MODERATION_EMAIL, else the
// sending mailbox) with a link to a page where the text can be hidden or kept.
// Nothing is hidden automatically: reports alone must not remove a fair review.
const MODERATION_EMAIL = normalizeEmail(process.env.MODERATION_EMAIL || SMTP_USER);
const reportsPerAccount = createKeyLimiter({ windowMs: 60 * 60 * 1000, max: 10 });

app.post("/api/reviews/:id/report", (req, res) => {
  const account = readAccount(req);
  if (!account) return res.status(401).json({ ok: false, error: req.headers.authorization ? "INVALID_TOKEN" : "NO_TOKEN" });
  const id = String(req.params.id || "").trim();
  const review = db
    .prepare("SELECT r.*, c.companyName FROM ratings r JOIN companies c ON c.id = r.serviceId WHERE r.id = ? AND r.comment IS NOT NULL AND r.commentHidden = 0")
    .get(id);
  if (!review) return res.status(404).json({ ok: false, error: "NOT_FOUND" });

  const key = `${account.type}:${account.id}`;
  if (reportsPerAccount.isBlocked(key)) return res.status(429).json({ ok: false, error: "RATE_LIMIT" });
  reportsPerAccount.hit(key);

  const first = !db.prepare("SELECT 1 FROM review_reports WHERE ratingId = ?").get(id);
  db.prepare("INSERT OR IGNORE INTO review_reports (ratingId, reporterType, reporterId, createdAt) VALUES (?, ?, ?, ?)").run(
    id,
    account.type,
    account.id,
    nowMs()
  );

  if (first) {
    const token = jwt.sign({ type: "moderation", ratingId: id }, JWT_SECRET, { expiresIn: "60d" });
    sendMailLater(
      MODERATION_EMAIL,
      "AutoHelp – докладван отзив",
      `Докладван е отзив за: ${review.companyName}\nОценка: ${review.value} / 5\n\n${review.comment}\n\nПрегледай го и реши дали да се скрие:\n${getPublicBaseUrl(req)}/moderation/review?token=${encodeURIComponent(token)}`
    );
  }
  return res.json({ ok: true });
});

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
function readModerationToken(token) {
  try {
    const d = jwt.verify(String(token || ""), JWT_SECRET);
    return d?.type === "moderation" && d.ratingId ? String(d.ratingId) : null;
  } catch {
    return null;
  }
}
function moderationPage(res, status, body) {
  res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  return res
    .status(status)
    .type("html")
    .send(
      `<!doctype html><html lang="bg"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>AutoHelp</title><style>body{font:16px/1.5 system-ui,sans-serif;background:#0b0b0e;color:#f6f6f8;margin:0;padding:24px}main{max-width:560px;margin:auto}blockquote{margin:16px 0;padding:14px;border-radius:12px;background:#1a1a20;white-space:pre-wrap;overflow-wrap:anywhere}button{font:inherit;font-weight:700;min-height:48px;padding:0 18px;border:0;border-radius:12px;margin:0 8px 8px 0}.hide{background:#fa5a1b;color:#160903}.keep{background:#2b2b33;color:#fff}</style></head><body><main>${body}</main></body></html>`
    );
}

// Opening the link changes nothing (mail programs open links by themselves);
// only the buttons do.
app.get("/moderation/review", (req, res) => {
  const id = readModerationToken(req.query.token);
  const r = id && db.prepare("SELECT r.*, c.companyName FROM ratings r JOIN companies c ON c.id = r.serviceId WHERE r.id = ?").get(id);
  if (!r || !r.comment) return moderationPage(res, 404, "<h1>Отзивът вече не съществува или линкът е изтекъл.</h1>");
  return moderationPage(
    res,
    200,
    `<h1>Докладван отзив</h1><p>${escapeHtml(r.companyName)} · ${Number(r.value)} / 5 · ${r.commentHidden ? "скрит" : "видим"}</p><blockquote>${escapeHtml(r.comment)}</blockquote>
     <form method="post" action="/moderation/review"><input type="hidden" name="token" value="${escapeHtml(req.query.token)}">
     <button class="hide" name="action" value="hide">Скрий отзива</button><button class="keep" name="action" value="keep">Остави го видим</button></form>`
  );
});
app.post("/moderation/review", (req, res) => {
  const id = readModerationToken(req.body?.token);
  const action = req.body?.action;
  if (!id || (action !== "hide" && action !== "keep")) return moderationPage(res, 400, "<h1>Невалиден линк.</h1>");
  db.prepare("UPDATE ratings SET commentHidden = ? WHERE id = ?").run(action === "hide" ? 1 : 0, id);
  return moderationPage(res, 200, action === "hide" ? "<h1>Отзивът е скрит.</h1>" : "<h1>Отзивът остава видим.</h1>");
});

// ======================
// ENQUIRIES (driver -> company, one reply)
// ======================
// The company sees the driver's name, and the phone number only if the driver
// entered one; the e-mail address is never shown. E-mails only announce that
// something new is waiting in the app and carry no message text.
const INQUIRY_PER_HOUR = 5;
const INQUIRY_PER_COMPANY_DAY = 3;
const REPLY_MAILS = {
  de: ["AutoHelp – Antwort auf deine Anfrage", (n) => `Hallo,\n\n${n} hat auf deine Anfrage geantwortet.\nÖffne die AutoHelp-App: Menü (⋯) → Meine Anfragen.`],
  en: ["AutoHelp – reply to your enquiry", (n) => `Hi,\n\n${n} has replied to your enquiry.\nOpen the AutoHelp app: menu (⋯) → My enquiries.`],
  bg: ["AutoHelp – отговор на запитването ти", (n) => `Здравей,\n\nИмаш отговор от ${n} на запитването си.\nОтвори приложението AutoHelp: меню (⋯) → Моите запитвания.`],
  ro: ["AutoHelp – răspuns la cererea ta", (n) => `Salut,\n\n${n} a răspuns la cererea ta.\nDeschide aplicația AutoHelp: meniu (⋯) → Cererile mele.`],
  ru: ["AutoHelp – ответ на ваш запрос", (n) => `Здравствуйте,\n\nполучен ответ от ${n} на ваш запрос.\nОткройте приложение AutoHelp: меню (⋯) → Мои запросы.`],
  sr: ["AutoHelp – odgovor na tvoj upit", (n) => `Zdravo,\n\nstigao je odgovor od ${n} na tvoj upit.\nOtvori aplikaciju AutoHelp: meni (⋯) → Moji upiti.`],
  tr: ["AutoHelp – talebine yanıt", (n) => `Merhaba,\n\n${n} talebini yanıtladı.\nAutoHelp uygulamasını aç: menü (⋯) → Taleplerim.`],
  pl: ["AutoHelp – odpowiedź na Twoje zapytanie", (n) => `Cześć,\n\nmasz odpowiedź od ${n} na swoje zapytanie.\nOtwórz aplikację AutoHelp: menu (⋯) → Moje zapytania.`],
};

app.post("/api/companies/:id/inquiries", requireUserAuth, (req, res) => {
  const userId = req.user.userId;
  const companyId = String(req.params.id || "").trim();
  const message = cleanText(req.body?.message, INQUIRY_MAX);
  if (message === null || message.length < INQUIRY_MIN) return res.status(400).json({ ok: false, error: "INVALID_MESSAGE" });

  const phoneRaw = String(req.body?.phone ?? "").trim();
  const phone = phoneRaw ? normalizePhoneInput(phoneRaw) : null;
  if (phone && !/^\+?\d{6,15}$/.test(phone)) return res.status(400).json({ ok: false, error: "PHONE_INVALID" });

  const company = db.prepare("SELECT id, email FROM companies WHERE id = ?").get(companyId);
  if (!company) return res.status(404).json({ ok: false, error: "NOT_FOUND" });

  // A resent request (lost answer) returns the enquiry it already created.
  const refRaw = req.body?.clientRef;
  const clientRef = typeof refRaw === "string" && /^[A-Za-z0-9_-]{8,64}$/.test(refRaw) ? refRaw : null;
  if (clientRef) {
    const same = db.prepare("SELECT id, createdAt FROM inquiries WHERE userId = ? AND clientRef = ?").get(userId, clientRef);
    if (same) return res.json({ ok: true, inquiry: same });
  }

  const now = nowMs();
  const lastHour = db.prepare("SELECT COUNT(*) AS n FROM inquiries WHERE userId = ? AND createdAt > ?").get(userId, now - 60 * 60 * 1000).n;
  const sameDay = db
    .prepare("SELECT COUNT(*) AS n FROM inquiries WHERE userId = ? AND companyId = ? AND createdAt > ?")
    .get(userId, companyId, now - 24 * 60 * 60 * 1000).n;
  if (lastHour >= INQUIRY_PER_HOUR || sameDay >= INQUIRY_PER_COMPANY_DAY) return res.status(429).json({ ok: false, error: "RATE_LIMIT" });

  const lang = String(req.body?.lang || "").toLowerCase();
  const id = createId("q");
  db.transaction(() => {
    db.prepare("INSERT INTO inquiries (id, companyId, userId, message, phone, lang, clientRef, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(
      id,
      companyId,
      userId,
      message,
      phone,
      Object.hasOwn(REPLY_MAILS, lang) ? lang : "de",
      clientRef,
      now
    );
    countMonthly(companyId, "inquiries");
  })();

  sendMailLater(
    company.email,
    "AutoHelp – Neue Kundenanfrage",
    "Hallo,\n\nüber AutoHelp ist eine neue Kundenanfrage eingegangen.\nÖffne die AutoHelp-App und sieh im Firmen-Dashboard unter „Anfragen“ nach.\n\n---\nYou have a new customer enquiry in the AutoHelp app."
  );
  return res.status(201).json({ ok: true, inquiry: { id, createdAt: now } });
});

// The driver's own enquiries. Loading the list marks the replies as seen.
app.get("/api/user/inquiries", requireUserAuth, (req, res) => {
  const items = db
    .prepare(
      `SELECT q.id, q.companyId, c.companyName, q.message, q.phone, q.createdAt, q.reply, q.repliedAt,
              (q.reply IS NOT NULL AND q.replySeenAt IS NULL) AS isNew
       FROM inquiries q JOIN companies c ON c.id = q.companyId
       WHERE q.userId = ? ORDER BY COALESCE(q.repliedAt, q.createdAt) DESC LIMIT 100`
    )
    .all(req.user.userId)
    .map((q) => ({ ...q, isNew: !!q.isNew }));
  db.prepare("UPDATE inquiries SET replySeenAt = ? WHERE userId = ? AND reply IS NOT NULL AND replySeenAt IS NULL").run(nowMs(), req.user.userId);
  return res.json({ ok: true, items });
});
// Deleting removes it for both sides: it is the driver's message.
app.delete("/api/user/inquiries/:id", requireUserAuth, (req, res) => {
  const r = db.prepare("DELETE FROM inquiries WHERE id = ? AND userId = ?").run(String(req.params.id), req.user.userId);
  return r.changes ? res.json({ ok: true }) : res.status(404).json({ ok: false, error: "NOT_FOUND" });
});

app.get("/api/company/inquiries", requireCompanyAuth, (req, res) => {
  const items = db
    .prepare(
      `SELECT q.id, q.message, q.phone, q.createdAt, q.readAt, q.reply, q.repliedAt, u.firstName, u.lastName
       FROM inquiries q JOIN users u ON u.id = q.userId
       WHERE q.companyId = ? AND q.hiddenByCompany = 0 ORDER BY q.createdAt DESC LIMIT 200`
    )
    .all(req.company.companyId)
    .map(({ firstName, lastName, ...q }) => ({
      ...q,
      customerName: [firstName, lastName].map((x) => String(x || "").trim()).filter(Boolean).join(" "),
    }));
  return res.json({ ok: true, items, unread: items.filter((q) => !q.readAt).length });
});

function ownCompanyInquiry(req, res) {
  const q = db
    .prepare("SELECT * FROM inquiries WHERE id = ? AND companyId = ? AND hiddenByCompany = 0")
    .get(String(req.params.id), req.company.companyId);
  if (!q) res.status(404).json({ ok: false, error: "NOT_FOUND" });
  return q;
}
app.post("/api/company/inquiries/:id/read", requireCompanyAuth, (req, res) => {
  const q = ownCompanyInquiry(req, res);
  if (!q) return;
  db.prepare("UPDATE inquiries SET readAt = COALESCE(readAt, ?) WHERE id = ?").run(nowMs(), q.id);
  return res.json({ ok: true });
});
app.post("/api/company/inquiries/:id/reply", requireCompanyAuth, (req, res) => {
  const text = cleanText(req.body?.text, INQUIRY_MAX);
  if (!text) return res.status(400).json({ ok: false, error: "INVALID_MESSAGE" });
  const q = ownCompanyInquiry(req, res);
  if (!q) return;
  if (q.reply !== null) return res.status(409).json({ ok: false, error: "ALREADY_REPLIED" });
  const now = nowMs();
  db.prepare("UPDATE inquiries SET reply = ?, repliedAt = ?, readAt = COALESCE(readAt, ?) WHERE id = ?").run(text, now, now, q.id);

  const user = db.prepare("SELECT email FROM users WHERE id = ?").get(q.userId);
  const company = db.prepare("SELECT companyName FROM companies WHERE id = ?").get(q.companyId);
  const [subject, body] = Object.hasOwn(REPLY_MAILS, q.lang || "") ? REPLY_MAILS[q.lang] : REPLY_MAILS.de;
  if (user) sendMailLater(user.email, subject, body(company?.companyName || "AutoHelp"));
  return res.json({ ok: true, reply: text, repliedAt: now });
});
// Only removes it from the company's list; the driver keeps the conversation.
app.delete("/api/company/inquiries/:id", requireCompanyAuth, (req, res) => {
  const q = ownCompanyInquiry(req, res);
  if (!q) return;
  db.prepare("UPDATE inquiries SET hiddenByCompany = 1 WHERE id = ?").run(q.id);
  return res.json({ ok: true });
});

// ======================
// ✅ DEBUG (dev only)
// ======================
app.get("/api/debug/db", (req, res) => {
  if (IS_PROD) return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  const exists = fs.existsSync(DB_FILE);
  let size = null;
  try {
    size = exists ? fs.statSync(DB_FILE).size : null;
  } catch {}

  const users = db.prepare("SELECT COUNT(*) as n FROM users").get().n;
  const companies = db.prepare("SELECT COUNT(*) as n FROM companies").get().n;
  const withLatLng = db.prepare("SELECT COUNT(*) as n FROM companies WHERE lat IS NOT NULL AND lng IS NOT NULL").get().n;
  const ratings = db.prepare("SELECT COUNT(*) as n FROM ratings").get().n;

  const last5 = db
    .prepare("SELECT id, email, companyName, categoriesJson, lat, lng, logoUrl, imagesJson, servicesText, createdAt FROM companies ORDER BY createdAt DESC LIMIT 5")
    .all()
    .map((r) => ({
      ...r,
      categories: parseCategories(r.categoriesJson),
      images: parseImages(r.imagesJson),
      servicesText: typeof r.servicesText === "string" ? r.servicesText : "",
    }));

  res.json({
    ok: true,
    env: NODE_ENV,
    dbFile: DB_FILE,
    dbFileExists: exists,
    dbFileSize: size,
    hasUploads: hasUploads(),
    uploadDir: UPLOAD_DIR,
    users,
    companies,
    withLatLng,
    ratings,
    last5,
  });
});

// ======================
// USER PROFILE & VEHICLES
// ======================

// GET /api/user/me — профил на логнатия потребител
app.get("/api/user/me", requireUserAuth, (req, res) => {
  const user = db.prepare("SELECT id, firstName, lastName, username, email FROM users WHERE id = ?").get(req.user.userId);
  if (!user) return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  return res.json({ ok: true, user });
});

// PUT /api/user/me — смяна на имейл
app.put("/api/user/me", requireUserAuth, (req, res) => {
  const email = normalizeEmail(req.body.email || "");
  if (!email) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  const current = db.prepare("SELECT email FROM users WHERE id = ?").get(req.user.userId);
  if (normalizeEmail(current?.email) !== email && !isValidEmail(email)) {
    return res.status(400).json({ ok: false, error: "INVALID_EMAIL" });
  }

  // A company's address too: one e-mail belongs to one account, otherwise a
  // password reset for it would reach the driver and never the company.
  const existing =
    db.prepare("SELECT id FROM users WHERE email = ? AND id != ?").get(email, req.user.userId) ||
    db.prepare("SELECT id FROM companies WHERE email = ?").get(email);
  if (existing) return res.status(409).json({ ok: false, error: "EMAIL_EXISTS" });

  db.prepare("UPDATE users SET email = ? WHERE id = ?").run(email, req.user.userId);
  return res.json({ ok: true });
});

// PUT /api/user/password — смяна на парола
app.put("/api/user/password", requireUserAuth, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!currentPassword || !newPassword) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  if (String(newPassword).length < 6) return res.status(400).json({ ok: false, error: "PASS_TOO_SHORT" });

  // Own counter, separate from login: failed logins by others don't block a
  // password change, and vice versa.
  const accountKey = `user:${req.user.userId}`;
  const wait = passwordChangeThrottle.retryAfterMs(accountKey);
  if (wait > 0) return sendRateLimited(res, wait);

  const user = db.prepare("SELECT passwordHash FROM users WHERE id = ?").get(req.user.userId);
  if (!user) return res.status(404).json({ ok: false, error: "NOT_FOUND" });

  const match = bcrypt.compareSync(String(currentPassword), user.passwordHash);
  if (!match) {
    passwordChangeThrottle.fail(accountKey);
    return res.status(401).json({ ok: false, error: "WRONG_PASSWORD" });
  }
  passwordChangeThrottle.clear(accountKey);

  const hashed = bcrypt.hashSync(String(newPassword), 10);
  db.prepare("UPDATE users SET passwordHash = ? WHERE id = ?").run(hashed, req.user.userId);
  return res.json({ ok: true });
});

// Pickerl / §57a month+year: both null (no reminder set) or both valid — never just one.
function parsePickerlFields(monthRaw, yearRaw) {
  const isEmpty = (v) => v === null || v === undefined || v === "";
  const month = isEmpty(monthRaw) ? null : Number(monthRaw);
  const year = isEmpty(yearRaw) ? null : Number(yearRaw);

  if (month !== null && (!Number.isInteger(month) || month < 1 || month > 12)) {
    return { error: "INVALID_PICKERL_MONTH" };
  }
  // Pickerl is a forward-looking due date (unlike reg_year, which looks backward),
  // so the upper bound intentionally does NOT reuse reg_year's "<= current year" rule.
  const maxYear = new Date().getFullYear() + 20;
  if (year !== null && (!Number.isInteger(year) || year < 1900 || year > maxYear)) {
    return { error: "INVALID_PICKERL_YEAR" };
  }
  if ((month === null) !== (year === null)) {
    return { error: "INVALID_INPUT" };
  }

  return { month, year };
}

// ======================
// DIGITAL GARAGE — shared rules
// ======================
// Every garage row belongs to one vehicle AND one user; every route checks
// both. New vehicle fields follow the Pickerl rule above: a key that is not
// in the request keeps its stored value (installed app versions don't know
// these fields and must never wipe them); an explicit null clears it.
const VEHICLE_LIMIT = 5;
const SERVICE_RECORD_LIMIT = 500; // per vehicle
const SERVICE_KINDS = ["oil", "major"];
const TIMING_DRIVES = ["belt", "chain", "unknown", "none"];
const REMIND_DAYS_CHOICES = [7, 14, 30, 60];
const DEFAULT_REMIND_DAYS = 30;
const MAX_KM = 2000000;
const INTERVAL_KM_MIN = 500;
const INTERVAL_KM_MAX = 500000;
const INTERVAL_MONTHS_MIN = 1;
const INTERVAL_MONTHS_MAX = 240;
// Parts per kind. Order here is the order they are stored and returned in.
const SERVICE_ITEMS = {
  oil: ["engine_oil", "oil_filter", "air_filter", "cabin_filter", "fuel_filter"],
  major: ["timing_belt", "timing_chain", "tensioner_pulleys", "water_pump", "serpentine_belt"],
};

const hasKey = (obj, key) => !!obj && Object.prototype.hasOwnProperty.call(obj, key);
const isBlank = (v) => v === null || v === undefined || (typeof v === "string" && v.trim() === "");

// Whole number from a JSON number or a plain digit string ("120000"); never
// "120.000" (read as 120 by Number()) or "1e5". Returns NaN when invalid.
function toWholeNumber(raw) {
  if (typeof raw === "number") return Number.isInteger(raw) ? raw : NaN;
  if (typeof raw === "string" && /^\d{1,9}$/.test(raw.trim())) return Number(raw.trim());
  return NaN;
}

function parseKm(raw, code) {
  if (isBlank(raw)) return { value: null };
  const n = toWholeNumber(raw);
  if (!Number.isInteger(n) || n < 0 || n > MAX_KM) return { error: code };
  return { value: n };
}

function parsePlate(raw) {
  if (isBlank(raw)) return { value: null };
  if (typeof raw !== "string") return { error: "INVALID_PLATE" };
  const s = raw.trim().replace(/\s+/g, " ").toLocaleUpperCase("de-AT");
  if (s.length > 16 || !/^[\p{L}\p{N}][\p{L}\p{N} .-]*$/u.test(s)) return { error: "INVALID_PLATE" };
  return { value: s };
}

function parseTimingDrive(raw) {
  if (isBlank(raw)) return { value: null };
  if (!TIMING_DRIVES.includes(raw)) return { error: "INVALID_TIMING_DRIVE" };
  return { value: raw };
}

function parseFlag(raw, code) {
  if (raw === true || raw === 1) return { value: 1 };
  if (raw === false || raw === 0) return { value: 0 };
  return { error: code };
}

function parseClientRef(raw) {
  if (raw === undefined || raw === null) return { value: null };
  if (typeof raw !== "string" || !/^[A-Za-z0-9_-]{8,64}$/.test(raw)) return { error: "INVALID_CLIENT_REF" };
  return { value: raw };
}

function parseText(raw, maxLen, code) {
  if (isBlank(raw)) return { value: null };
  if (typeof raw !== "string") return { error: code };
  const s = raw.trim();
  if (s.length > maxLen) return { error: code };
  return { value: s };
}

// Today's calendar date in Vienna ("YYYY-MM-DD"), whatever the server's own zone.
const viennaDateFormat = new Intl.DateTimeFormat("en-CA", {
  timeZone: BUSINESS_TIME_ZONE,
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
});
function viennaToday(now = new Date()) {
  const p = Object.fromEntries(viennaDateFormat.formatToParts(now).map((x) => [x.type, x.value]));
  return `${p.year}-${p.month}-${p.day}`;
}

// A real calendar date "YYYY-MM-DD" from 1950 up to tomorrow in Vienna (one
// day of slack for a phone in a time zone ahead of Vienna). Never in the future.
function parseServiceDate(raw) {
  if (typeof raw !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(raw)) return { error: "INVALID_DATE" };
  const [y, m, d] = raw.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) return { error: "INVALID_DATE" };
  if (raw < "1950-01-01") return { error: "INVALID_DATE" };
  const latest = viennaToday(new Date(Date.now() + 24 * 60 * 60 * 1000));
  if (raw > latest) return { error: "DATE_IN_FUTURE" };
  return { value: raw };
}

function parseItems(raw, kind) {
  if (raw === undefined || raw === null) return { value: [] };
  if (!Array.isArray(raw) || raw.length > 20) return { error: "INVALID_ITEMS" };
  const allowed = SERVICE_ITEMS[kind];
  for (const it of raw) if (!allowed.includes(it)) return { error: "INVALID_ITEMS" };
  return { value: allowed.filter((it) => raw.includes(it)) };
}

function parseIntervalKm(raw) {
  if (raw === null) return { value: null };
  const n = toWholeNumber(raw);
  if (!Number.isInteger(n) || n < INTERVAL_KM_MIN || n > INTERVAL_KM_MAX) return { error: "INVALID_INTERVAL_KM" };
  return { value: n };
}

function parseIntervalMonths(raw) {
  if (raw === null) return { value: null };
  const n = toWholeNumber(raw);
  if (!Number.isInteger(n) || n < INTERVAL_MONTHS_MIN || n > INTERVAL_MONTHS_MAX) return { error: "INVALID_INTERVAL_MONTHS" };
  return { value: n };
}

function parseRemindDays(raw) {
  const n = toWholeNumber(raw);
  if (!REMIND_DAYS_CHOICES.includes(n)) return { error: "INVALID_REMIND_DAYS" };
  return { value: n };
}

// Garage fields of a vehicle request. `stored` = the current row (update) or
// null (create). Absent keys keep `stored` values. The odometer is set only
// on create; afterwards it changes only through PATCH .../odometer, which
// knows the rules for a lower reading.
function readGarageVehicleFields(body, stored) {
  const out = {
    plate: stored ? stored.plate : null,
    timing_drive: stored ? stored.timing_drive : null,
    odometer_reminder: stored ? stored.odometer_reminder ?? 0 : 0,
  };
  if (hasKey(body, "plate")) {
    const r = parsePlate(body.plate);
    if (r.error) return { error: r.error };
    out.plate = r.value;
  }
  if (hasKey(body, "timing_drive")) {
    const r = parseTimingDrive(body.timing_drive);
    if (r.error) return { error: r.error };
    out.timing_drive = r.value;
  }
  if (hasKey(body, "odometer_reminder")) {
    const r = parseFlag(body.odometer_reminder, "INVALID_ODOMETER_REMINDER");
    if (r.error) return { error: r.error };
    out.odometer_reminder = r.value;
  }
  if (!stored && hasKey(body, "current_km")) {
    const r = parseKm(body.current_km, "INVALID_KM");
    if (r.error) return { error: r.error };
    out.current_km = r.value;
  }
  return { values: out };
}

// Loads :id and checks it belongs to the signed-in user. Answers the request
// itself (400 / 404 / 403 — the same codes the vehicle routes always used)
// and returns null when the caller must stop.
function ownedVehicle(req, res) {
  const id = toWholeNumber(String(req.params.id ?? ""));
  if (!Number.isInteger(id) || id < 1) {
    res.status(400).json({ ok: false, error: "INVALID_INPUT" });
    return null;
  }
  const vehicle = db.prepare("SELECT * FROM vehicles WHERE id = ?").get(id);
  if (!vehicle) {
    res.status(404).json({ ok: false, error: "NOT_FOUND" });
    return null;
  }
  if (vehicle.user_id !== req.user.userId) {
    res.status(403).json({ ok: false, error: "FORBIDDEN" });
    return null;
  }
  return vehicle;
}

function serviceKindParam(req, res) {
  const kind = String(req.params.kind || "");
  if (!SERVICE_KINDS.includes(kind)) {
    res.status(400).json({ ok: false, error: "INVALID_KIND" });
    return null;
  }
  return kind;
}

// Highest odometer value the garage knows for a vehicle: the last reading or
// the highest km of any service record.
function knownMaxKm(vehicle) {
  const row = db.prepare("SELECT MAX(km) AS m FROM service_records WHERE vehicle_id = ? AND user_id = ?").get(vehicle.id, vehicle.user_id);
  const values = [vehicle.current_km, row?.m].filter((v) => Number.isInteger(v));
  return values.length ? Math.max(...values) : null;
}

// A service done at a higher km than the last reading moves the reading up
// (never down): the car has at least that many km.
function raiseOdometer(vehicleId, userId, km) {
  if (!Number.isInteger(km)) return;
  db.prepare(
    "UPDATE vehicles SET current_km = ?, current_km_at = ? WHERE id = ? AND user_id = ? AND (current_km IS NULL OR current_km < ?)"
  ).run(km, nowMs(), vehicleId, userId, km);
}

function planOut(row) {
  if (!row) return null;
  return {
    kind: row.kind,
    interval_km: row.interval_km ?? null,
    interval_months: row.interval_months ?? null,
    remind_days_before: row.remind_days_before,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function plansFor(vehicle) {
  const rows = db.prepare("SELECT * FROM service_plans WHERE vehicle_id = ? AND user_id = ?").all(vehicle.id, vehicle.user_id);
  const plans = { oil: null, major: null };
  for (const r of rows) plans[r.kind] = planOut(r);
  return plans;
}

function recordOut(row) {
  let items = [];
  try {
    const parsed = JSON.parse(row.items_json || "[]");
    if (Array.isArray(parsed)) items = parsed.filter((x) => typeof x === "string");
  } catch {}
  return {
    id: row.id,
    vehicle_id: row.vehicle_id,
    kind: row.kind,
    service_date: row.service_date,
    km: row.km ?? null,
    items,
    oil_spec: row.oil_spec ?? null,
    note: row.note ?? null,
    client_ref: row.client_ref ?? null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

// Newest first: by date, then km, then entry order.
function recordsFor(vehicle, kind = null) {
  const rows = kind
    ? db.prepare(
        "SELECT * FROM service_records WHERE vehicle_id = ? AND user_id = ? AND kind = ? ORDER BY service_date DESC, km IS NULL, km DESC, id DESC"
      ).all(vehicle.id, vehicle.user_id, kind)
    : db.prepare(
        "SELECT * FROM service_records WHERE vehicle_id = ? AND user_id = ? ORDER BY service_date DESC, km IS NULL, km DESC, id DESC"
      ).all(vehicle.id, vehicle.user_id);
  return rows.map(recordOut);
}

function ownedRecord(req, res, vehicle) {
  const id = toWholeNumber(String(req.params.recordId ?? ""));
  if (!Number.isInteger(id) || id < 1) {
    res.status(400).json({ ok: false, error: "INVALID_INPUT" });
    return null;
  }
  // Only inside this vehicle of this user: another user's record id is simply "not found".
  const row = db.prepare("SELECT * FROM service_records WHERE id = ? AND vehicle_id = ? AND user_id = ?").get(id, vehicle.id, vehicle.user_id);
  if (!row) {
    res.status(404).json({ ok: false, error: "NOT_FOUND" });
    return null;
  }
  return row;
}

const isUniqueViolation = (e) => /UNIQUE constraint failed/i.test(String(e?.message || ""));

// GET /api/user/vehicles — всички автомобили на потребителя
app.get("/api/user/vehicles", requireUserAuth, (req, res) => {
  const vehicles = db.prepare("SELECT * FROM vehicles WHERE user_id = ? ORDER BY created_at ASC").all(req.user.userId);
  return res.json({ ok: true, vehicles });
});

// POST /api/user/vehicles — добавяне на нов автомобил
app.post("/api/user/vehicles", requireUserAuth, (req, res) => {
  const { make, model, reg_month, reg_year } = req.body;
  const makeStr = String(make || "").trim();
  const modelStr = String(model || "").trim();
  const month = reg_month ? Number(reg_month) : null;
  const year = reg_year ? Number(reg_year) : null;

  if (month !== null && (month < 1 || month > 12)) return res.status(400).json({ ok: false, error: "INVALID_MONTH" });
  if (year !== null && (year < 1900 || year > new Date().getFullYear())) return res.status(400).json({ ok: false, error: "INVALID_YEAR" });

  const pickerl = parsePickerlFields(req.body?.pickerl_month, req.body?.pickerl_year);
  if (pickerl.error) return res.status(400).json({ ok: false, error: pickerl.error });

  const garage = readGarageVehicleFields(req.body, null);
  if (garage.error) return res.status(400).json({ ok: false, error: garage.error });
  const ref = parseClientRef(req.body?.client_ref);
  if (ref.error) return res.status(400).json({ ok: false, error: ref.error });

  const userId = req.user.userId;
  const findByRef = () => db.prepare("SELECT * FROM vehicles WHERE user_id = ? AND client_ref = ?").get(userId, ref.value);
  // A resent "create" (same client_ref) answers with the vehicle it already made.
  if (ref.value) {
    const existing = findByRef();
    if (existing) return res.status(200).json({ ok: true, vehicle: existing, replayed: true });
  }

  const g = garage.values;
  const kmAt = Number.isInteger(g.current_km) ? nowMs() : null;
  const insert = db.transaction(() => {
    const count = db.prepare("SELECT COUNT(*) AS n FROM vehicles WHERE user_id = ?").get(userId).n;
    if (count >= VEHICLE_LIMIT) return null;
    return db.prepare(
      `INSERT INTO vehicles (user_id, make, model, reg_month, reg_year, pickerl_month, pickerl_year,
         plate, current_km, current_km_at, timing_drive, odometer_reminder, client_ref)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(userId, makeStr || null, modelStr || null, month, year, pickerl.month, pickerl.year,
      g.plate, g.current_km ?? null, kmAt, g.timing_drive, g.odometer_reminder, ref.value);
  });

  let result;
  try {
    result = insert();
  } catch (e) {
    // The same client_ref arrived twice at the same moment: the first one won.
    if (ref.value && isUniqueViolation(e)) {
      const existing = findByRef();
      if (existing) return res.status(200).json({ ok: true, vehicle: existing, replayed: true });
    }
    throw e;
  }
  if (!result) return res.status(409).json({ ok: false, error: "VEHICLE_LIMIT", limit: VEHICLE_LIMIT });

  const vehicle = db.prepare("SELECT * FROM vehicles WHERE id = ?").get(result.lastInsertRowid);
  return res.status(201).json({ ok: true, vehicle });
});

// PUT /api/user/vehicles/:id — редактиране на автомобил
app.put("/api/user/vehicles/:id", requireUserAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!id) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });

  const vehicle = db.prepare("SELECT id, user_id FROM vehicles WHERE id = ?").get(id);
  if (!vehicle) return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  if (vehicle.user_id !== req.user.userId) return res.status(403).json({ ok: false, error: "FORBIDDEN" });

  const { make, model, reg_month, reg_year } = req.body;
  const makeStr = String(make || "").trim();
  const modelStr = String(model || "").trim();
  const month = reg_month ? Number(reg_month) : null;
  const year = reg_year ? Number(reg_year) : null;

  if (month !== null && (month < 1 || month > 12)) return res.status(400).json({ ok: false, error: "INVALID_MONTH" });
  if (year !== null && (year < 1900 || year > new Date().getFullYear())) return res.status(400).json({ ok: false, error: "INVALID_YEAR" });

  // App versions released before Pickerl support send PUT without these keys
  // at all; keep the stored values then instead of wiping a confirmed date.
  // An explicit null (key present) still clears it.
  const body = req.body || {};
  const sendsPickerl = Object.prototype.hasOwnProperty.call(body, "pickerl_month") ||
    Object.prototype.hasOwnProperty.call(body, "pickerl_year");
  const stored = db.prepare("SELECT pickerl_month, pickerl_year FROM vehicles WHERE id = ?").get(id);
  const pickerl = sendsPickerl
    ? parsePickerlFields(body.pickerl_month, body.pickerl_year)
    : { month: stored?.pickerl_month ?? null, year: stored?.pickerl_year ?? null };
  if (pickerl.error) return res.status(400).json({ ok: false, error: pickerl.error });

  // Garage fields: same rule as Pickerl above — a key the app didn't send
  // keeps the stored value (installed versions don't know these fields).
  // The odometer is not changed here (see PATCH .../odometer).
  const storedGarage = db.prepare("SELECT plate, timing_drive, odometer_reminder FROM vehicles WHERE id = ?").get(id);
  const garage = readGarageVehicleFields(body, storedGarage);
  if (garage.error) return res.status(400).json({ ok: false, error: garage.error });
  const g = garage.values;

  db.prepare(
    `UPDATE vehicles SET make = ?, model = ?, reg_month = ?, reg_year = ?, pickerl_month = ?, pickerl_year = ?,
       plate = ?, timing_drive = ?, odometer_reminder = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
  ).run(makeStr || null, modelStr || null, month, year, pickerl.month, pickerl.year,
    g.plate, g.timing_drive, g.odometer_reminder, id);

  const updated = db.prepare("SELECT * FROM vehicles WHERE id = ?").get(id);
  return res.json({ ok: true, vehicle: updated });
});

// DELETE /api/user/vehicles/:id — изтриване (готов за Фаза 2+)
app.delete("/api/user/vehicles/:id", requireUserAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!id) return res.status(400).json({ ok: false, error: "INVALID_INPUT" });

  const vehicle = db.prepare("SELECT id, user_id FROM vehicles WHERE id = ?").get(id);
  if (!vehicle) return res.status(404).json({ ok: false, error: "NOT_FOUND" });
  if (vehicle.user_id !== req.user.userId) return res.status(403).json({ ok: false, error: "FORBIDDEN" });

  // The vehicle's service plans and history go with it, in one transaction
  // (the schema has no foreign keys, so nothing would remove them otherwise).
  db.transaction(() => {
    db.prepare("DELETE FROM service_records WHERE vehicle_id = ? AND user_id = ?").run(id, vehicle.user_id);
    db.prepare("DELETE FROM service_plans WHERE vehicle_id = ? AND user_id = ?").run(id, vehicle.user_id);
    db.prepare("DELETE FROM vehicles WHERE id = ?").run(id);
  })();
  return res.json({ ok: true });
});

// ======================
// DIGITAL GARAGE — routes
// ======================

// GET /api/user/garage — every vehicle of the user with its plans and full
// history in one answer (dashboard start, reminder re-sync after a new phone).
app.get("/api/user/garage", requireUserAuth, (req, res) => {
  const vehicles = db.prepare("SELECT * FROM vehicles WHERE user_id = ? ORDER BY created_at ASC, id ASC").all(req.user.userId);
  return res.json({
    ok: true,
    limit: VEHICLE_LIMIT,
    vehicles: vehicles.map((v) => ({ vehicle: v, plans: plansFor(v), records: recordsFor(v) })),
  });
});

// GET /api/user/vehicles/:id/services — one vehicle: plans + full history.
app.get("/api/user/vehicles/:id/services", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  return res.json({ ok: true, vehicle, plans: plansFor(vehicle), records: recordsFor(vehicle) });
});

// PATCH /api/user/vehicles/:id/odometer  { km, confirm_decrease? }
// A reading below what the garage already knows (last reading or a service
// record) is refused with 409 ODOMETER_DECREASE unless confirm_decrease is
// true (e.g. a replaced instrument cluster or a typo being corrected).
app.patch("/api/user/vehicles/:id/odometer", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const body = req.body || {};
  if (isBlank(body.km)) return res.status(400).json({ ok: false, error: "INVALID_KM" });
  const km = parseKm(body.km, "INVALID_KM");
  if (km.error) return res.status(400).json({ ok: false, error: km.error });
  if (hasKey(body, "confirm_decrease") && typeof body.confirm_decrease !== "boolean") {
    return res.status(400).json({ ok: false, error: "INVALID_INPUT" });
  }

  const known = knownMaxKm(vehicle);
  if (known !== null && km.value < known && body.confirm_decrease !== true) {
    return res.status(409).json({ ok: false, error: "ODOMETER_DECREASE", known_km: known });
  }

  db.prepare("UPDATE vehicles SET current_km = ?, current_km_at = ? WHERE id = ? AND user_id = ?").run(km.value, nowMs(), vehicle.id, vehicle.user_id);
  const updated = db.prepare("SELECT * FROM vehicles WHERE id = ?").get(vehicle.id);
  return res.json({ ok: true, vehicle: updated });
});

// GET /api/user/vehicles/:id/service-plans
app.get("/api/user/vehicles/:id/service-plans", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  return res.json({ ok: true, plans: plansFor(vehicle) });
});

// PUT /api/user/vehicles/:id/service-plans/:kind
//   { interval_km?, interval_months?, remind_days_before? }
// Creates or updates the driver's own interval. A key that isn't sent keeps
// its stored value; null clears it; at least one of km / months must remain.
// Repeating the same request gives the same result (no duplicates: one plan
// per vehicle and kind).
app.put("/api/user/vehicles/:id/service-plans/:kind", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const kind = serviceKindParam(req, res);
  if (!kind) return;
  const body = req.body || {};

  const stored = db.prepare("SELECT * FROM service_plans WHERE vehicle_id = ? AND user_id = ? AND kind = ?").get(vehicle.id, vehicle.user_id, kind);
  const next = {
    interval_km: stored ? stored.interval_km : null,
    interval_months: stored ? stored.interval_months : null,
    remind_days_before: stored ? stored.remind_days_before : DEFAULT_REMIND_DAYS,
  };
  if (hasKey(body, "interval_km")) {
    const r = parseIntervalKm(body.interval_km);
    if (r.error) return res.status(400).json({ ok: false, error: r.error });
    next.interval_km = r.value;
  }
  if (hasKey(body, "interval_months")) {
    const r = parseIntervalMonths(body.interval_months);
    if (r.error) return res.status(400).json({ ok: false, error: r.error });
    next.interval_months = r.value;
  }
  if (hasKey(body, "remind_days_before")) {
    const r = parseRemindDays(body.remind_days_before);
    if (r.error) return res.status(400).json({ ok: false, error: r.error });
    next.remind_days_before = r.value;
  }
  if (next.interval_km === null && next.interval_months === null) {
    return res.status(400).json({ ok: false, error: "INTERVAL_REQUIRED" });
  }

  const now = nowMs();
  db.prepare(
    `INSERT INTO service_plans (vehicle_id, user_id, kind, interval_km, interval_months, remind_days_before, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(vehicle_id, kind) DO UPDATE SET
       interval_km = excluded.interval_km,
       interval_months = excluded.interval_months,
       remind_days_before = excluded.remind_days_before,
       updated_at = excluded.updated_at`
  ).run(vehicle.id, vehicle.user_id, kind, next.interval_km, next.interval_months, next.remind_days_before, now, now);

  return res.json({ ok: true, plan: plansFor(vehicle)[kind] });
});

// DELETE /api/user/vehicles/:id/service-plans/:kind — no interval any more
// (no reminders). The history stays.
app.delete("/api/user/vehicles/:id/service-plans/:kind", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const kind = serviceKindParam(req, res);
  if (!kind) return;
  db.prepare("DELETE FROM service_plans WHERE vehicle_id = ? AND user_id = ? AND kind = ?").run(vehicle.id, vehicle.user_id, kind);
  return res.json({ ok: true, plans: plansFor(vehicle) });
});

// GET /api/user/vehicles/:id/service-records[?kind=oil|major] — full history, newest first.
app.get("/api/user/vehicles/:id/service-records", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const kind = req.query.kind === undefined ? null : String(req.query.kind);
  if (kind !== null && !SERVICE_KINDS.includes(kind)) return res.status(400).json({ ok: false, error: "INVALID_KIND" });
  return res.json({ ok: true, records: recordsFor(vehicle, kind) });
});

// Validated fields of a record request. `stored` = existing row (update) or
// null (create). Absent keys keep the stored value; on create, kind and
// service_date are required.
function readRecordFields(body, stored) {
  const kind = stored ? stored.kind : body.kind;
  if (!SERVICE_KINDS.includes(kind)) return { error: "INVALID_KIND" };
  if (stored && hasKey(body, "kind") && body.kind !== stored.kind) return { error: "KIND_IMMUTABLE" };

  const out = {
    kind,
    service_date: stored ? stored.service_date : null,
    km: stored ? stored.km : null,
    items: stored ? recordOut(stored).items : [],
    oil_spec: stored ? stored.oil_spec : null,
    note: stored ? stored.note : null,
  };

  if (!stored || hasKey(body, "service_date")) {
    const r = parseServiceDate(body.service_date);
    if (r.error) return { error: r.error };
    out.service_date = r.value;
  }
  if (hasKey(body, "km")) {
    const r = parseKm(body.km, "INVALID_KM");
    if (r.error) return { error: r.error };
    out.km = r.value;
  }
  if (hasKey(body, "items")) {
    const r = parseItems(body.items, kind);
    if (r.error) return { error: r.error };
    out.items = r.value;
  }
  if (hasKey(body, "oil_spec")) {
    const r = parseText(body.oil_spec, 60, "INVALID_OIL_SPEC");
    if (r.error) return { error: r.error };
    if (r.value !== null && kind !== "oil") return { error: "INVALID_OIL_SPEC" };
    out.oil_spec = r.value;
  }
  if (hasKey(body, "note")) {
    const r = parseText(body.note, 1000, "INVALID_NOTE");
    if (r.error) return { error: r.error };
    out.note = r.value;
  }
  return { values: out };
}

// POST /api/user/vehicles/:id/service-records
//   { kind, service_date, km?, items?, oil_spec?, note?, client_ref? }
// "Service done" and "add an older service" both land here. Earlier records
// are never touched; plans aren't changed (the next due date is derived from
// the newest record). A resent request with the same client_ref returns the
// record it already created (200, replayed: true) instead of a duplicate.
app.post("/api/user/vehicles/:id/service-records", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const body = req.body || {};

  const ref = parseClientRef(body.client_ref);
  if (ref.error) return res.status(400).json({ ok: false, error: ref.error });
  const findByRef = () => db.prepare("SELECT * FROM service_records WHERE user_id = ? AND client_ref = ?").get(vehicle.user_id, ref.value);
  const replay = (row) =>
    row.vehicle_id === vehicle.id
      ? res.status(200).json({ ok: true, record: recordOut(row), vehicle: db.prepare("SELECT * FROM vehicles WHERE id = ?").get(vehicle.id), replayed: true })
      : res.status(409).json({ ok: false, error: "CLIENT_REF_CONFLICT" });
  if (ref.value) {
    const existing = findByRef();
    if (existing) return replay(existing);
  }

  const fields = readRecordFields(body, null);
  if (fields.error) return res.status(400).json({ ok: false, error: fields.error });
  const f = fields.values;

  const create = db.transaction(() => {
    const count = db.prepare("SELECT COUNT(*) AS n FROM service_records WHERE vehicle_id = ? AND user_id = ?").get(vehicle.id, vehicle.user_id).n;
    if (count >= SERVICE_RECORD_LIMIT) return null;
    const now = nowMs();
    const r = db.prepare(
      `INSERT INTO service_records (vehicle_id, user_id, kind, service_date, km, items_json, oil_spec, note, client_ref, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(vehicle.id, vehicle.user_id, f.kind, f.service_date, f.km, JSON.stringify(f.items), f.oil_spec, f.note, ref.value, now, now);
    raiseOdometer(vehicle.id, vehicle.user_id, f.km);
    return r;
  });

  let result;
  try {
    result = create();
  } catch (e) {
    if (ref.value && isUniqueViolation(e)) {
      const existing = findByRef();
      if (existing) return replay(existing);
    }
    throw e;
  }
  if (!result) return res.status(409).json({ ok: false, error: "RECORD_LIMIT", limit: SERVICE_RECORD_LIMIT });

  const row = db.prepare("SELECT * FROM service_records WHERE id = ?").get(result.lastInsertRowid);
  const updatedVehicle = db.prepare("SELECT * FROM vehicles WHERE id = ?").get(vehicle.id);
  return res.status(201).json({ ok: true, record: recordOut(row), vehicle: updatedVehicle });
});

// GET /api/user/vehicles/:id/service-records/:recordId — details.
app.get("/api/user/vehicles/:id/service-records/:recordId", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const row = ownedRecord(req, res, vehicle);
  if (!row) return;
  return res.json({ ok: true, record: recordOut(row) });
});

// PUT /api/user/vehicles/:id/service-records/:recordId — edit. Absent keys
// keep their values; the kind can't change. Other records and the plan are
// untouched, so editing the newest record simply moves the derived next due
// date. The odometer only ever moves up (as on create).
app.put("/api/user/vehicles/:id/service-records/:recordId", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const row = ownedRecord(req, res, vehicle);
  if (!row) return;

  const fields = readRecordFields(req.body || {}, row);
  if (fields.error) return res.status(400).json({ ok: false, error: fields.error });
  const f = fields.values;

  db.transaction(() => {
    db.prepare(
      "UPDATE service_records SET service_date = ?, km = ?, items_json = ?, oil_spec = ?, note = ?, updated_at = ? WHERE id = ? AND user_id = ?"
    ).run(f.service_date, f.km, JSON.stringify(f.items), f.oil_spec, f.note, nowMs(), row.id, vehicle.user_id);
    raiseOdometer(vehicle.id, vehicle.user_id, f.km);
  })();

  const updated = db.prepare("SELECT * FROM service_records WHERE id = ?").get(row.id);
  return res.json({ ok: true, record: recordOut(updated), vehicle: db.prepare("SELECT * FROM vehicles WHERE id = ?").get(vehicle.id) });
});

// DELETE /api/user/vehicles/:id/service-records/:recordId — removes only this
// record. The plan stays; the next due date is derived from whatever record
// is now the newest (or none). The odometer reading is left as it is.
app.delete("/api/user/vehicles/:id/service-records/:recordId", requireUserAuth, (req, res) => {
  const vehicle = ownedVehicle(req, res);
  if (!vehicle) return;
  const row = ownedRecord(req, res, vehicle);
  if (!row) return;
  db.prepare("DELETE FROM service_records WHERE id = ? AND user_id = ?").run(row.id, vehicle.user_id);
  return res.json({ ok: true });
});

// ======================
// ERRORS (always JSON, never a stack trace or internal path)
// ======================
app.use("/api", (req, res) => res.status(404).json({ ok: false, error: "NOT_FOUND" }));

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  if (err instanceof multer.MulterError) {
    if (err.code === "LIMIT_FILE_SIZE") return res.status(413).json({ ok: false, error: "FILE_TOO_LARGE" });
    if (err.code === "LIMIT_FILE_COUNT" || err.code === "LIMIT_UNEXPECTED_FILE") {
      return res.status(400).json({ ok: false, error: "TOO_MANY_FILES" });
    }
    return res.status(400).json({ ok: false, error: "INVALID_UPLOAD" });
  }
  if (err?.type === "entity.parse.failed") return res.status(400).json({ ok: false, error: "INVALID_JSON" });
  if (err?.type === "entity.too.large") return res.status(413).json({ ok: false, error: "PAYLOAD_TOO_LARGE" });
  // Our own httpError(...) values (CORS_NOT_ALLOWED, INVALID_UPLOAD)
  if (err?.status >= 400 && err.status < 500 && /^[A-Z_]+$/.test(String(err.code || ""))) {
    return res.status(err.status).json({ ok: false, error: err.code });
  }
  if (err?.status === 400 || err?.statusCode === 400) return res.status(400).json({ ok: false, error: "BAD_REQUEST" });

  console.error("Unhandled error:", req.method, req.originalUrl.split("?")[0], err?.message || err);
  return res.status(500).json({ ok: false, error: "SERVER_ERROR" });
});

// ======================
// START
// ======================
app.listen(PORT, () => console.log(`✅ Server running on port ${PORT} (env: ${NODE_ENV})`));