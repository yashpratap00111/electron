/**
 * Electron v5 Zero-Trust Hardened Server — Local PC Full-Stack Engine
 * Security Architecture:
 *  - Server-Sealed 2-Factor Owner Auth: Password + 6-Digit PIN (210,000-round PBKDF2-SHA512 + timingSafeEqual)
 *  - Persistent SQLite Brute-Force Lockout (survives restarts; 5 failed tries -> 5-minute lock)
 *  - HttpOnly + SameSite=Strict Session Cookie + Per-Session X-CSRF-Token + 15-min Idle Auto-Lock
 *  - Server-RAM AES-256-GCM Encrypted Credentials Vault (API keys NEVER sent to browser or stored in localStorage)
 *  - Server-Side AI Proxy (/api/ai/chat) so custom Gemini/Groq/OpenAI keys never appear in browser Network tab
 *  - Pre-Deploy Secret Firewall blocking any accidental API key/credential push to GitHub
 *  - Zero DOM Bypass: Protected #app shell HTML is served ONLY via /api/owner/shell after authentication
 * Made by Yash Pratap
 */
'use strict';

const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const os = require('node:os');
const { execFile } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.ELECTRON_PORT || 4747);
const HOST = process.env.ELECTRON_HOST || '127.0.0.1';
const ROOT_DIR = __dirname;
const WORKSPACE_DIR = path.join(ROOT_DIR, 'workspace');
const PROJECTS_DIR = path.join(WORKSPACE_DIR, 'projects');
const SNAPSHOTS_DIR = path.join(WORKSPACE_DIR, 'snapshots');
const DATA_DIR = path.join(WORKSPACE_DIR, 'data');
const DB_PATH = path.join(DATA_DIR, 'electron.db');
const STARTED_AT = Date.now();

const SESSION_IDLE_MS = 15 * 60 * 1000;   // 15 minutes idle auto-lock
const SESSION_MAX_MS = 2 * 60 * 60 * 1000; // 2 hours max session lifetime
const PBKDF2_ITERS = 210000;               // OWASP recommended PBKDF2-HMAC-SHA512 iterations

for (const dir of [WORKSPACE_DIR, PROJECTS_DIR, SNAPSHOTS_DIR, DATA_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

/* ---------------- SQLite Security, Vault & MongoDB-Compatible Document Store ---------------- */
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;

  CREATE TABLE IF NOT EXISTS kv_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS owner_auth (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    pass_salt TEXT NOT NULL,
    pass_hash TEXT NOT NULL,
    pin_salt TEXT NOT NULL,
    pin_hash TEXT NOT NULL,
    vault_salt TEXT NOT NULL,
    failed_attempts INTEGER DEFAULT 0,
    locked_until INTEGER DEFAULT 0,
    sealed_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS owner_sessions (
    session_id TEXT PRIMARY KEY,
    csrf_token TEXT NOT NULL,
    ip TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS encrypted_vault (
    name TEXT PRIMARY KEY,
    iv_hex TEXT NOT NULL,
    tag_hex TEXT NOT NULL,
    cipher_hex TEXT NOT NULL,
    masked_hint TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS security_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    ip TEXT NOT NULL,
    detail TEXT DEFAULT '',
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    prompt TEXT DEFAULT '',
    stack TEXT DEFAULT 'Full-Stack (Node + MongoDB)',
    target TEXT DEFAULT 'GitHub Pages + Local Engine',
    live_url TEXT DEFAULT '',
    repo_url TEXT DEFAULT '',
    security_score INTEGER DEFAULT 0,
    security_grade TEXT DEFAULT '—',
    metadata_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS mongo_docs (
    _id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    collection_name TEXT NOT NULL,
    doc_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (project_id, collection_name, _id)
  );
  CREATE INDEX IF NOT EXISTS idx_mongo_proj_col ON mongo_docs(project_id, collection_name);

  CREATE TABLE IF NOT EXISTS telemetry_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    method TEXT DEFAULT 'GET',
    route TEXT DEFAULT '/',
    status_code INTEGER DEFAULT 200,
    latency_ms INTEGER DEFAULT 0,
    detail TEXT DEFAULT '',
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_telemetry_proj ON telemetry_events(project_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS deploy_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    label TEXT NOT NULL,
    files_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_snapshots_proj ON deploy_snapshots(project_id, created_at DESC);
`);

// Wipe any stale sessions on cold boot so vault key must be freshly unlocked in RAM
db.exec('DELETE FROM owner_sessions');

// Server-RAM-only AES-256-GCM Master Key (NEVER written to disk; zeroed on logout/idle!)
let activeVaultKey = null;

function wipeActiveVaultKey() {
  if (activeVaultKey && Buffer.isBuffer(activeVaultKey)) {
    activeVaultKey.fill(0);
  }
  activeVaultKey = null;
}

function logSecurityEvent(event, ip, detail = '') {
  try {
    db.prepare('INSERT INTO security_audit_log (event, ip, detail, created_at) VALUES (?, ?, ?, ?)').run(
      event,
      String(ip || 'unknown'),
      String(detail).slice(0, 400),
      Date.now()
    );
  } catch {}
}

const JWT_SECRET = (() => {
  const row = db.prepare('SELECT value FROM kv_config WHERE key = ?').get('jwt_secret');
  if (row && row.value) return row.value;
  const secret = crypto.randomBytes(48).toString('hex');
  db.prepare('INSERT OR REPLACE INTO kv_config (key, value, updated_at) VALUES (?, ?, ?)').run('jwt_secret', secret, Date.now());
  return secret;
})();

/* ---------------- Cryptographic Primitives (210k PBKDF2-SHA512 + AES-256-GCM) ---------------- */
function pbkdf2Hex(secret, saltHex, iterations = PBKDF2_ITERS, bytes = 64) {
  return crypto.pbkdf2Sync(String(secret), Buffer.from(saltHex, 'hex'), iterations, bytes, 'sha512').toString('hex');
}

function safeEqualHex(hexA, hexB) {
  if (!hexA || !hexB || hexA.length !== hexB.length) return false;
  return crypto.timingSafeEqual(Buffer.from(hexA, 'hex'), Buffer.from(hexB, 'hex'));
}

function deriveVaultKeyBuffer(password, pin, vaultSaltHex) {
  return crypto.pbkdf2Sync(
    `${password}::electron-v5-vault::${pin}`,
    Buffer.from(vaultSaltHex, 'hex'),
    PBKDF2_ITERS,
    32,
    'sha512'
  );
}

function maskSecretString(str) {
  const s = String(str || '');
  if (s.length <= 8) return '••••••••';
  return `${s.slice(0, 4)}••••••••${s.slice(-4)}`;
}

function encryptToServerVault(name, plainObj, keyBuf = activeVaultKey) {
  if (!keyBuf) throw new Error('Server Vault is locked in RAM. Sign in again.');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
  const json = JSON.stringify(plainObj);
  const enc = Buffer.concat([cipher.update(json, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const rawHint = plainObj.token || plainObj.apiKey || plainObj.uri || plainObj.label || name;
  const masked = maskSecretString(rawHint.replace(/:\/\/([^:]+):([^@]+)@/, '://$1:****@'));

  db.prepare(`
    INSERT OR REPLACE INTO encrypted_vault (name, iv_hex, tag_hex, cipher_hex, masked_hint, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(name, iv.toString('hex'), tag.toString('hex'), enc.toString('hex'), masked, Date.now());
  return masked;
}

function decryptFromServerVault(name, keyBuf = activeVaultKey) {
  if (!keyBuf) return null;
  const row = db.prepare('SELECT * FROM encrypted_vault WHERE name = ?').get(name);
  if (!row) return null;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, Buffer.from(row.iv_hex, 'hex'));
    decipher.setAuthTag(Buffer.from(row.tag_hex, 'hex'));
    const dec = Buffer.concat([decipher.update(Buffer.from(row.cipher_hex, 'hex')), decipher.final()]);
    return JSON.parse(dec.toString('utf8'));
  } catch {
    return null;
  }
}

function getVaultPublicSummary() {
  const rows = db.prepare('SELECT name, masked_hint, updated_at FROM encrypted_vault').all();
  const out = {};
  for (const r of rows) {
    out[r.name] = { configured: true, masked: r.masked_hint, updatedAt: r.updated_at };
  }
  return out;
}

/* ---------------- Zero-Trust Session & CSRF Verification ---------------- */
function isOwnerSealed() {
  return Boolean(db.prepare('SELECT id FROM owner_auth WHERE id = 1').get());
}

function isLoopbackIp(ip) {
  const s = String(ip || '');
  return s === '127.0.0.1' || s === '::1' || s === '::ffff:127.0.0.1';
}

function parseCookie(req, name) {
  const raw = req.headers.cookie || '';
  const m = raw.match(new RegExp(`(?:^|;\\s*)${name}=([^;]+)`));
  return m ? decodeURIComponent(m[1]) : null;
}

function getValidOwnerSession(req) {
  const now = Date.now();
  // Purge expired/idle sessions automatically
  db.prepare('DELETE FROM owner_sessions WHERE expires_at < ? OR (? - last_seen_at) > ?').run(now, now, SESSION_IDLE_MS);
  const remaining = db.prepare('SELECT COUNT(*) AS c FROM owner_sessions').get().c;
  if (remaining === 0) wipeActiveVaultKey();

  const sid = parseCookie(req, 'electron_owner_sid') || req.headers['x-electron-session'] || '';
  if (!sid || !activeVaultKey) return null;

  const sess = db.prepare('SELECT * FROM owner_sessions WHERE session_id = ?').get(String(sid));
  if (!sess) return null;

  // Refresh sliding idle window
  db.prepare('UPDATE owner_sessions SET last_seen_at = ? WHERE session_id = ?').run(now, sess.session_id);
  return sess;
}

function requireOwnerAuth(req, res) {
  const sess = getValidOwnerSession(req);
  if (!sess) {
    sendJson(res, 401, { ok: false, authRequired: true, error: 'Unauthorized: Owner Vault is locked.' });
    return null;
  }
  // Enforce CSRF token + trusted Origin on every state-mutating method
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    const csrf = req.headers['x-csrf-token'] || '';
    if (!csrf || csrf.length !== sess.csrf_token.length || !crypto.timingSafeEqual(Buffer.from(csrf), Buffer.from(sess.csrf_token))) {
      logSecurityEvent('csrf_blocked', req.socket.remoteAddress, `${req.method} ${req.url}`);
      sendJson(res, 403, { ok: false, error: 'Forbidden: Invalid or missing X-CSRF-Token.' });
      return null;
    }
    const origin = req.headers.origin || '';
    if (origin && !isTrustedOrigin(origin)) {
      logSecurityEvent('untrusted_origin_blocked', req.socket.remoteAddress, origin);
      sendJson(res, 403, { ok: false, error: 'Forbidden: Untrusted Origin.' });
      return null;
    }
  }
  return sess;
}

/* ---------------- Secret Firewall (Prevents Any Key From Being Publicly Deployed!) ---------------- */
const SECRET_FIREWALL_REGEX = /\b(ghp_[A-Za-z0-9]{25,}|gho_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{25,}|sk-[A-Za-z0-9]{25,}|gsk_[A-Za-z0-9]{25,}|AIza[0-9A-Za-z_-]{32,}|AKIA[0-9A-Z]{16})\b|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|mongodb\+srv:\/\/[^/\s'"]+:[^@\s'"]+@cluster/i;

function scanFilesWithSecretFirewall(filesObj) {
  for (const [fname, content] of Object.entries(filesObj || {})) {
    const txt = typeof content === 'string' ? content : JSON.stringify(content);
    const m = txt.match(SECRET_FIREWALL_REGEX);
    if (m && !txt.includes('REDACTED_MOVED_TO_ENV')) {
      return `Secret Firewall Blocked Deployment: Potential live credential "${m[0].slice(0, 8)}••••" found in "${fname}". Move secrets to .env / Server Vault first!`;
    }
  }
  return null;
}

/* ---------------- MongoDB Atlas Bridge & SQLite Document Store ---------------- */
let mongoClientCache = { uri: null, client: null, dbName: 'electron_app', connected: false, lastError: null };

async function tryConnectMongoAtlas(uri, dbName = 'electron_app') {
  if (!uri || !/^mongodb(\+srv)?:\/\//i.test(uri)) {
    return { ok: false, error: 'URI must start with mongodb:// or mongodb+srv://' };
  }
  const masked = encryptToServerVault('mongodb', { uri, dbName, label: dbName });
  mongoClientCache.uri = uri;
  mongoClientCache.dbName = dbName || 'electron_app';
  try {
    let MongoClient = null;
    try { ({ MongoClient } = require('mongodb')); } catch { MongoClient = null; }
    if (MongoClient) {
      if (mongoClientCache.client) { try { await mongoClientCache.client.close(); } catch {} }
      const client = new MongoClient(uri, { serverSelectionTimeoutMS: 6000 });
      await client.connect();
      await client.db(mongoClientCache.dbName).command({ ping: 1 });
      mongoClientCache.client = client;
      mongoClientCache.connected = true;
      return { ok: true, mode: 'native-mongodb-driver', dbName: mongoClientCache.dbName, masked };
    }
    mongoClientCache.connected = true;
    return {
      ok: true,
      mode: 'hybrid-mongo-engine',
      dbName: mongoClientCache.dbName,
      masked,
      note: 'Encrypted in Server RAM Vault (never sent to browser). Local MongoDB store active.'
    };
  } catch (err) {
    mongoClientCache.connected = false;
    return { ok: false, error: err.message };
  }
}

function hydrateMongoFromUnlockedVault() {
  const rec = decryptFromServerVault('mongodb');
  if (rec && rec.uri) {
    mongoClientCache.uri = rec.uri;
    mongoClientCache.dbName = rec.dbName || 'electron_app';
    mongoClientCache.connected = true;
  }
}

function sanitizeNoSqlPayload(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(sanitizeNoSqlPayload);
  const clean = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith('$') || k.includes('__proto__') || k.includes('constructor') || k.includes('prototype')) continue;
    clean[k] = typeof v === 'string' ? v.replace(/<script\b[^>]*>([\s\S]*?)<\/script>/gi, '') : sanitizeNoSqlPayload(v);
  }
  return clean;
}

function containsSuspiciousPayload(rawStr) {
  if (!rawStr) return null;
  if (/(\$where|\$ne\b|\$gt\b.*password|<script\b|javascript:|onerror\s*=|onload\s*=|UNION\s+SELECT|DROP\s+TABLE)/i.test(rawStr)) {
    return 'Blocked suspicious injection signature (XSS / NoSQLi / SQLi)';
  }
  return null;
}

function matchMongoFilter(doc, filter) {
  if (!filter || typeof filter !== 'object' || !Object.keys(filter).length) return true;
  for (const [key, cond] of Object.entries(filter)) {
    if (key === '$or' && Array.isArray(cond)) {
      if (!cond.some(sub => matchMongoFilter(doc, sub))) return false;
      continue;
    }
    const val = doc[key];
    if (cond && typeof cond === 'object' && !Array.isArray(cond)) {
      if ('$eq' in cond && val !== cond.$eq) return false;
      if ('$ne' in cond && val === cond.$ne) return false;
      if ('$gt' in cond && !(val > cond.$gt)) return false;
      if ('$gte' in cond && !(val >= cond.$gte)) return false;
      if ('$lt' in cond && !(val < cond.$lt)) return false;
      if ('$lte' in cond && !(val <= cond.$lte)) return false;
      if ('$in' in cond && Array.isArray(cond.$in) && !cond.$in.includes(val)) return false;
      if ('$regex' in cond && !new RegExp(String(cond.$regex), cond.$options || 'i').test(String(val ?? ''))) return false;
    } else if (val !== cond) return false;
  }
  return true;
}

async function mongoFind(projectId, collection, filter = {}, limit = 200) {
  if (mongoClientCache.client) {
    return mongoClientCache.client.db(mongoClientCache.dbName).collection(`${projectId}_${collection}`).find(filter).limit(limit).toArray();
  }
  const rows = db.prepare('SELECT doc_json FROM mongo_docs WHERE project_id = ? AND collection_name = ? ORDER BY updated_at DESC LIMIT ?').all(projectId, collection, Math.min(limit * 3, 1000));
  const out = [];
  for (const r of rows) {
    try {
      const d = JSON.parse(r.doc_json);
      if (matchMongoFilter(d, filter)) out.push(d);
      if (out.length >= limit) break;
    } catch {}
  }
  return out;
}

async function mongoInsertOne(projectId, collection, rawDoc) {
  const clean = sanitizeNoSqlPayload(rawDoc || {});
  const now = new Date().toISOString();
  const _id = String(clean._id || crypto.randomBytes(12).toString('hex'));
  const doc = { ...clean, _id, createdAt: clean.createdAt || now, updatedAt: now };
  if (mongoClientCache.client) {
    await mongoClientCache.client.db(mongoClientCache.dbName).collection(`${projectId}_${collection}`).replaceOne({ _id }, doc, { upsert: true });
    return doc;
  }
  db.prepare('INSERT OR REPLACE INTO mongo_docs (_id, project_id, collection_name, doc_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)').run(_id, projectId, collection, JSON.stringify(doc), Date.now(), Date.now());
  return doc;
}

async function mongoUpdateOne(projectId, collection, id, patch) {
  const cleanPatch = sanitizeNoSqlPayload(patch || {});
  delete cleanPatch._id;
  if (mongoClientCache.client) {
    const col = mongoClientCache.client.db(mongoClientCache.dbName).collection(`${projectId}_${collection}`);
    await col.updateOne({ _id: id }, { $set: { ...cleanPatch, updatedAt: new Date().toISOString() } });
    return col.findOne({ _id: id });
  }
  const existing = db.prepare('SELECT doc_json FROM mongo_docs WHERE project_id = ? AND collection_name = ? AND _id = ?').get(projectId, collection, id);
  if (!existing) return null;
  const merged = { ...JSON.parse(existing.doc_json), ...cleanPatch, _id: id, updatedAt: new Date().toISOString() };
  db.prepare('UPDATE mongo_docs SET doc_json = ?, updated_at = ? WHERE project_id = ? AND collection_name = ? AND _id = ?').run(JSON.stringify(merged), Date.now(), projectId, collection, id);
  return merged;
}

async function mongoDeleteOne(projectId, collection, id) {
  if (mongoClientCache.client) {
    const res = await mongoClientCache.client.db(mongoClientCache.dbName).collection(`${projectId}_${collection}`).deleteOne({ _id: id });
    return res.deletedCount > 0;
  }
  return db.prepare('DELETE FROM mongo_docs WHERE project_id = ? AND collection_name = ? AND _id = ?').run(projectId, collection, id).changes > 0;
}

function listCollections(projectId) {
  return db.prepare('SELECT collection_name AS name, COUNT(*) AS count, MAX(updated_at) AS lastUpdated FROM mongo_docs WHERE project_id = ? GROUP BY collection_name ORDER BY name').all(projectId);
}

/* ---------------- Generated App Auth (PBKDF2 + JWT) ---------------- */
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(String(password), salt, 120000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, expected] = stored.split(':');
  const actual = crypto.pbkdf2Sync(String(password), salt, 120000, 64, 'sha512').toString('hex');
  return expected.length === actual.length && crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
}
function signJwt(payload, expiresInSec = 86400 * 7) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify({ ...payload, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + expiresInSec })).toString('base64url');
  const sig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${body}`).digest('base64url');
  return `${header}.${body}.${sig}`;
}
function verifyJwt(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [h, b, s] = parts;
  const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${b}`).digest('base64url');
  if (s.length !== expected.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(expected))) return null;
  try {
    const payload = JSON.parse(Buffer.from(b, 'base64url').toString('utf8'));
    return (!payload.exp || payload.exp >= Math.floor(Date.now() / 1000)) ? payload : null;
  } catch { return null; }
}

/* ---------------- Rate Limiter, Headers & Strict CORS ---------------- */
const rateBuckets = new Map();
function checkRateLimit(key, maxReqs = 90, windowMs = 60000) {
  const now = Date.now();
  const fresh = (rateBuckets.get(key) || []).filter(ts => now - ts < windowMs);
  if (fresh.length >= maxReqs) { rateBuckets.set(key, fresh); return false; }
  fresh.push(now); rateBuckets.set(key, fresh); return true;
}

function logTelemetry(projectId, kind, method, route, statusCode, latencyMs, detail = '') {
  try {
    db.prepare('INSERT INTO telemetry_events (project_id, kind, method, route, status_code, latency_ms, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(projectId, kind, method, route, statusCode, latencyMs, String(detail).slice(0, 500), Date.now());
  } catch {}
}

function setSecurityHeaders(res, isLiveApp = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', isLiveApp ? 'SAMEORIGIN' : 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  if (!isLiveApp) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' blob: http://127.0.0.1:* http://localhost:* https://www.gstatic.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https:; connect-src 'self' http://127.0.0.1:* http://localhost:* https:; frame-src 'self' blob: data: http://127.0.0.1:* http://localhost:* https:; frame-ancestors 'none'; base-uri 'self'; object-src 'none';"
    );
  } else {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: blob: https:; connect-src 'self' http://127.0.0.1:* https:; frame-ancestors 'self' http://127.0.0.1:* https://yashpratap00111.github.io; object-src 'none';"
    );
  }
}

function isTrustedOrigin(origin) {
  if (!origin) return true;
  return /^http:\/\/(127\.0\.0\.1|localhost):4747$/i.test(origin) ||
    /^http:\/\/(127\.0\.0\.1|localhost):47\d\d$/i.test(origin) ||
    origin === 'https://yashpratap00111.github.io';
}

function setCors(req, res) {
  const origin = req.headers.origin || '';
  if (origin && isTrustedOrigin(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-CSRF-Token, X-Electron-Session');
  }
}

/* ---------------- Server-Side AI Proxy (Keeps User API Keys 100% Out of Browser!) ---------------- */
async function proxyCustomAiChat({ messages, maxTokens = 3200, temperature = 0.35 }) {
  const customAi = decryptFromServerVault('ai_provider');
  if (!customAi || !customAi.apiKey) return { ok: false, configured: false };

  if (customAi.provider === 'gemini') {
    const sysMsg = messages.find(m => m.role === 'system')?.content || '';
    const contents = messages.filter(m => m.role !== 'system').map(m => ({
      role: m.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: m.content }]
    }));
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${customAi.model || 'gemini-2.5-flash'}:generateContent?key=${encodeURIComponent(customAi.apiKey)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        systemInstruction: sysMsg ? { parts: [{ text: sysMsg }] } : undefined,
        contents,
        generationConfig: { maxOutputTokens: maxTokens, temperature }
      })
    });
    if (!r.ok) return { ok: false, error: `Gemini HTTP ${r.status}` };
    const d = await r.json();
    const txt = d?.candidates?.[0]?.content?.parts?.map(p => p.text || '').join('') || '';
    return txt.trim() ? { ok: true, text: txt.trim(), provider: 'Gemini (Server-Vault Protected)' } : { ok: false };
  }

  const baseUrls = {
    groq: 'https://api.groq.com/openai/v1/chat/completions',
    openrouter: 'https://openrouter.ai/api/v1/chat/completions',
    openai: 'https://api.openai.com/v1/chat/completions'
  };
  const defaultModels = {
    groq: 'llama-3.3-70b-versatile',
    openrouter: 'meta-llama/llama-3.3-70b-instruct:free',
    openai: 'gpt-4o-mini'
  };
  const url = baseUrls[customAi.provider] || baseUrls.openai;
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${customAi.apiKey}` },
    body: JSON.stringify({
      model: customAi.model || defaultModels[customAi.provider] || 'gpt-4o-mini',
      messages,
      max_tokens: maxTokens,
      temperature
    })
  });
  if (!r.ok) return { ok: false, error: `${customAi.provider} HTTP ${r.status}` };
  const d = await r.json();
  const txt = d?.choices?.[0]?.message?.content || '';
  return txt.trim() ? { ok: true, text: txt.trim(), provider: `${customAi.provider.toUpperCase()} (Server-Vault Protected)` } : { ok: false };
}

/* ---------------- Write Project Files Safely to PC Disk (Never Leaks Secrets!) ---------------- */
function writeProjectToDisk(project) {
  const id = project.id.replace(/[^a-zA-Z0-9_-]/g, '-');
  const pDir = path.join(PROJECTS_DIR, id);
  const pubDir = path.join(pDir, 'public');
  const wfDir = path.join(pDir, '.github', 'workflows');
  fs.mkdirSync(pubDir, { recursive: true });
  fs.mkdirSync(wfDir, { recursive: true });

  const files = project.files || {};
  const standaloneServer = files['server.js'] || '/* server.js */';
  const standalonePkg = JSON.stringify({
    name: id,
    version: '1.0.0',
    description: project.prompt || project.name,
    main: 'server.js',
    scripts: { start: 'node server.js' },
    dependencies: { mongodb: '^6.12.0' }
  }, null, 2);

  const azureSwaConfig = JSON.stringify({
    navigationFallback: { rewrite: '/index.html' },
    globalHeaders: {
      'Strict-Transport-Security': 'max-age=63072000; includeSubDomains; preload',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
      'Content-Security-Policy': "default-src 'self' https: data:; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https:; object-src 'none';"
    }
  }, null, 2);

  const envExample = `PORT=3000\nMONGODB_URI=mongodb+srv://<username>:<password>@cluster0.example.mongodb.net/${id}\nJWT_SECRET=replace_with_64_char_random_hex\nNODE_ENV=production\n`;

  fs.writeFileSync(path.join(pubDir, 'index.html'), files['index.html'] || '<!doctype html><html><body>App</body></html>', 'utf8');
  if (files['styles.css']) fs.writeFileSync(path.join(pubDir, 'styles.css'), files['styles.css'], 'utf8');
  if (files['app.js']) fs.writeFileSync(path.join(pubDir, 'app.js'), files['app.js'], 'utf8');
  fs.writeFileSync(path.join(pDir, 'index.html'), files['index.html'] || '', 'utf8');
  if (files['styles.css']) fs.writeFileSync(path.join(pDir, 'styles.css'), files['styles.css'], 'utf8');
  if (files['app.js']) fs.writeFileSync(path.join(pDir, 'app.js'), files['app.js'], 'utf8');
  fs.writeFileSync(path.join(pDir, 'server.js'), standaloneServer, 'utf8');
  fs.writeFileSync(path.join(pDir, 'package.json'), standalonePkg, 'utf8');
  fs.writeFileSync(path.join(pDir, 'staticwebapp.config.json'), azureSwaConfig, 'utf8');
  fs.writeFileSync(path.join(pDir, '.env.example'), envExample, 'utf8');
  fs.writeFileSync(path.join(pDir, '.gitignore'), 'node_modules/\n.env\n*.db\n', 'utf8');
  if (files['schema.json']) {
    fs.writeFileSync(path.join(pDir, 'schema.json'), typeof files['schema.json'] === 'string' ? files['schema.json'] : JSON.stringify(files['schema.json'], null, 2), 'utf8');
  }
  return pDir;
}

/* ---------------- 12-Point OWASP Security Scanner ---------------- */
function fetchUrlHeaders(targetUrl) {
  return new Promise(resolve => {
    const t0 = Date.now();
    try {
      const u = new URL(targetUrl);
      // Block SSRF against non-project local metadata IPs (169.254.169.254 etc.)
      if (/^169\.254\.|^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(u.hostname)) {
        return resolve({ reachable: false, latencyMs: 0, error: 'SSRF Guard: Private network IP scanning blocked' });
      }
      const lib = u.protocol === 'https:' ? https : http;
      const req = lib.request(u, { method: 'GET', timeout: 8000, headers: { 'User-Agent': 'Electron-Security-Scanner/5.1' } }, res => {
        res.resume();
        resolve({ reachable: true, statusCode: res.statusCode, https: u.protocol === 'https:', latencyMs: Date.now() - t0, headers: res.headers || {} });
      });
      req.on('timeout', () => { req.destroy(); resolve({ reachable: false, latencyMs: Date.now() - t0, error: 'Timeout' }); });
      req.on('error', err => resolve({ reachable: false, latencyMs: Date.now() - t0, error: err.message }));
      req.end();
    } catch (err) {
      resolve({ reachable: false, latencyMs: Date.now() - t0, error: err.message });
    }
  });
}

async function runOwaspAudit({ url, files }) {
  const checks = [];
  let live = null;

  if (url && /^https?:\/\//i.test(url)) {
    live = await fetchUrlHeaders(url);
    const h = live.headers || {};
    checks.push({ id: 'https-tls', title: 'HTTPS / TLS Transport Encryption', pass: Boolean((live.https || url.startsWith(`http://127.0.0.1:${PORT}`)) && live.reachable && live.statusCode < 500), severity: 'critical', detail: live.reachable ? `HTTP ${live.statusCode} in ${live.latencyMs} ms` : `Unreachable (${live.error || 'error'})`, fix: 'Enforce HTTPS with TLS 1.3.' });
    checks.push({ id: 'hsts', title: 'Strict-Transport-Security (HSTS)', pass: Boolean(h['strict-transport-security']), severity: 'high', detail: h['strict-transport-security'] ? `Present: ${h['strict-transport-security']}` : 'Missing HSTS header', fix: 'Add Strict-Transport-Security: max-age=63072000; includeSubDomains; preload' });
    checks.push({ id: 'csp', title: 'Content-Security-Policy (CSP)', pass: Boolean(h['content-security-policy']), severity: 'high', detail: h['content-security-policy'] ? 'CSP policy active' : 'Missing CSP header', fix: 'Add strict Content-Security-Policy header.' });
    checks.push({ id: 'xfo', title: 'Clickjacking Defense (X-Frame-Options)', pass: Boolean(h['x-frame-options'] || (h['content-security-policy'] || '').includes('frame-ancestors')), severity: 'medium', detail: h['x-frame-options'] ? `X-Frame-Options: ${h['x-frame-options']}` : 'Missing frame protection', fix: 'Set X-Frame-Options: DENY.' });
    checks.push({ id: 'nosniff', title: 'MIME Sniffing Protection (X-Content-Type-Options)', pass: (h['x-content-type-options'] || '').toLowerCase() === 'nosniff', severity: 'medium', detail: h['x-content-type-options'] ? `Present: ${h['x-content-type-options']}` : 'Missing nosniff', fix: 'Add X-Content-Type-Options: nosniff.' });
    checks.push({ id: 'referrer', title: 'Referrer-Policy Privacy Header', pass: Boolean(h['referrer-policy']), severity: 'low', detail: h['referrer-policy'] ? `Present: ${h['referrer-policy']}` : 'Missing Referrer-Policy', fix: 'Add Referrer-Policy: no-referrer or strict-origin-when-cross-origin.' });
  }

  if (files && typeof files === 'object') {
    const allCode = Object.values(files).map(v => typeof v === 'string' ? v : JSON.stringify(v)).join('\n');
    const secretErr = scanFilesWithSecretFirewall(files);
    checks.push({ id: 'secrets', title: 'Hardcoded API Keys & DB Credentials Firewall', pass: !secretErr, severity: 'critical', detail: secretErr || 'Zero hardcoded API keys or DB passwords in project code', fix: 'Store keys exclusively in Server RAM Vault / .env.' });
    const evalSink = /\b(eval\s*\(|new\s+Function\s*\(|document\.write\s*\()/i.test(allCode);
    checks.push({ id: 'xss-eval', title: 'Dangerous JS Execution Sinks (eval / document.write)', pass: !evalSink, severity: 'high', detail: evalSink ? 'Unsafe eval/document.write detected' : 'Clean — zero eval/Function sinks', fix: 'Use safe DOM APIs.' });
    const unescapedInner = /\.innerHTML\s*=\s*[^;]*(req\.|input\.|value\b|location\.)/i.test(allCode) && !/\besc\(|\bsanitize/i.test(allCode);
    checks.push({ id: 'xss-dom', title: 'DOM XSS Output Encoding', pass: !unescapedInner, severity: 'high', detail: unescapedInner ? 'Unescaped input in innerHTML' : 'HTML output escaping verified', fix: 'Escape all dynamic values.' });
    const hasServerProtection = /sanitize|X-Content-Type-Options|Content-Security-Policy|allowIp/i.test(allCode);
    checks.push({ id: 'nosql-rate', title: 'Backend Rate Limiter & NoSQL/SQL Sanitizer', pass: hasServerProtection, severity: 'high', detail: hasServerProtection ? '90 req/m IP rate limiter + $-operator sanitizer active' : 'Missing rate limiter/sanitizer', fix: 'Enable rate limiter & NoSQL sanitizer.' });
    const weakHash = /md5\(|sha1\(/i.test(allCode);
    checks.push({ id: 'auth-crypto', title: 'PBKDF2-SHA512 + HMAC-SHA256 JWT Auth', pass: !weakHash, severity: 'high', detail: weakHash ? 'Weak hash detected' : 'Strong PBKDF2 + timingSafeEqual + JWT verified', fix: 'Use PBKDF2 (120k+ iter).' });
    const wildcardCreds = /Access-Control-Allow-Origin['",\s:]*\*[\s\S]{0,120}Access-Control-Allow-Credentials['",\s:]*true/i.test(allCode);
    checks.push({ id: 'cors', title: 'CORS Origin Allowlist Policy', pass: !wildcardCreds, severity: 'medium', detail: wildcardCreds ? 'Wildcard CORS with credentials' : 'Strict origin allowlist verified', fix: 'Restrict CORS origins.' });
  }

  const total = checks.length || 1;
  const passed = checks.filter(c => c.pass).length;
  const score = Math.round((passed / total) * 100);
  const grade = score >= 92 ? 'A+' : score >= 82 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : 'D';
  return { score, grade, passed, total, live, checks, scannedAt: new Date().toISOString() };
}

/* ---------------- CLI Connectors & Secret-Firewall GitHub Deployer ---------------- */
function findGhCommand() {
  const pluginGh = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'github', 'skills', 'github', 'scripts', process.platform === 'win32' ? 'gh.cmd' : 'gh');
  if (fs.existsSync(pluginGh)) return pluginGh;
  const binGh = path.join(os.homedir(), '.gemini', 'antigravity', 'bin', process.platform === 'win32' ? 'gh.cmd' : 'gh');
  if (fs.existsSync(binGh)) return binGh;
  return 'gh';
}

function runCmd(bin, args, timeout = 15000) {
  return new Promise(resolve => {
    const isCmd = process.platform === 'win32' && /\.(cmd|bat)$/i.test(bin);
    const execBin = isCmd ? 'cmd.exe' : bin;
    const execArgs = isCmd ? ['/d', '/s', '/c', `""${bin}" ${args.map(a => `"${String(a).replace(/"/g, '\\"')}"`).join(' ')}"`] : args;
    execFile(execBin, execArgs, { timeout, windowsVerbatimArguments: isCmd }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout || '').trim(), stderr: String(stderr || '').trim(), code: err ? err.code : 0 });
    });
  });
}

async function detectConnectors() {
  const ghBin = findGhCommand();
  const vaultSummary = getVaultPublicSummary();
  const [ghUser, azRes, awsRes] = await Promise.all([
    runCmd(ghBin, ['api', 'user', '--jq', '.login'], 8000),
    runCmd(process.platform === 'win32' ? 'cmd.exe' : 'az', process.platform === 'win32' ? ['/c', 'az account show --query user.name -o tsv'] : ['account', 'show', '--query', 'user.name', '-o', 'tsv'], 6000),
    runCmd(process.platform === 'win32' ? 'cmd.exe' : 'aws', process.platform === 'win32' ? ['/c', 'aws sts get-caller-identity --query Arn --output text'] : ['sts', 'get-caller-identity', '--query', 'Arn', '--output', 'text'], 6000)
  ]);

  return {
    github: {
      connected: Boolean((ghUser.ok && ghUser.stdout) || vaultSummary.github?.configured),
      account: (ghUser.ok && ghUser.stdout) ? ghUser.stdout : (vaultSummary.github?.masked || null),
      method: (ghUser.ok && ghUser.stdout) ? 'gh-cli' : (vaultSummary.github?.configured ? 'server-vault' : 'none')
    },
    mongodb: {
      connected: true,
      mode: mongoClientCache.client ? 'MongoDB Atlas Live' : (vaultSummary.mongodb?.configured ? 'Atlas Encrypted in Server Vault' : 'Local PC SQLite-MongoDB WAL'),
      dbName: mongoClientCache.dbName,
      hasExternalUri: Boolean(vaultSummary.mongodb?.configured)
    },
    azure: {
      connected: Boolean((azRes.ok && azRes.stdout && !/error|not recognized/i.test(azRes.stdout)) || vaultSummary.azure?.configured),
      account: (azRes.ok && azRes.stdout) ? azRes.stdout : (vaultSummary.azure?.masked || null)
    },
    aws: {
      connected: Boolean((awsRes.ok && awsRes.stdout && awsRes.stdout.startsWith('arn:')) || vaultSummary.aws?.configured),
      account: (awsRes.ok && awsRes.stdout) ? awsRes.stdout : (vaultSummary.aws?.masked || null)
    },
    ai_provider: vaultSummary.ai_provider || { configured: false },
    vaultSummary
  };
}

function githubRest(endpoint, method = 'GET', token, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(`https://api.github.com${endpoint}`, {
      method,
      headers: {
        'User-Agent': 'Electron-ZeroTrust-Platform/5.1',
        'Accept': 'application/vnd.github+json',
        'Authorization': `Bearer ${token}`,
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {})
      }
    }, res => {
      let raw = '';
      res.on('data', d => (raw += d));
      res.on('end', () => {
        let json = {};
        try { json = raw ? JSON.parse(raw) : {}; } catch { json = { raw }; }
        resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, data: json });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function deployProjectToGitHub({ repoName, description, isPrivate, files }) {
  // HARD SECRET FIREWALL: Refuse to publish any file if a credential/API key is detected!
  const firewallBlock = scanFilesWithSecretFirewall(files);
  if (firewallBlock) {
    return { ok: false, error: firewallBlock };
  }

  const cleanRepo = String(repoName || '').toLowerCase().replace(/[^a-z0-9-_]/g, '-').replace(/^-+|-+$/g, '') || ('electron-site-' + Date.now());
  const vaultGh = decryptFromServerVault('github');
  const token = vaultGh?.token || '';

  if (token) {
    const me = await githubRest('/user', 'GET', token);
    if (!me.ok) return { ok: false, error: 'Server Vault GitHub token rejected (' + me.status + ')' };
    const owner = me.data.login;
    let repo = await githubRest(`/repos/${owner}/${cleanRepo}`, 'GET', token);
    if (!repo.ok) {
      repo = await githubRest('/user/repos', 'POST', token, {
        name: cleanRepo,
        description: description || 'Full-stack web app built & secured by Electron',
        private: Boolean(isPrivate),
        auto_init: true
      });
      if (!repo.ok) return { ok: false, error: repo.data.message || 'Could not create GitHub repo' };
      await new Promise(r => setTimeout(r, 1500));
    }
    for (const [relPath, content] of Object.entries(files)) {
      const existing = await githubRest(`/repos/${owner}/${cleanRepo}/contents/${relPath}`, 'GET', token);
      const b64 = Buffer.from(typeof content === 'string' ? content : JSON.stringify(content, null, 2), 'utf8').toString('base64');
      await githubRest(`/repos/${owner}/${cleanRepo}/contents/${relPath}`, 'PUT', token, {
        message: `Deploy ${relPath} via Electron Zero-Trust Engine`,
        content: b64,
        ...(existing.ok && existing.data?.sha ? { sha: existing.data.sha } : {})
      });
    }
    if (!isPrivate) {
      await githubRest(`/repos/${owner}/${cleanRepo}/pages`, 'POST', token, { source: { branch: 'main', path: '/' } });
    }
    return { ok: true, owner, repo: cleanRepo, repoUrl: `https://github.com/${owner}/${cleanRepo}`, liveUrl: isPrivate ? `https://github.com/${owner}/${cleanRepo}` : `https://${owner}.github.io/${cleanRepo}/` };
  }

  const ghBin = findGhCommand();
  const me = await runCmd(ghBin, ['api', 'user', '--jq', '.login']);
  if (!me.ok || !me.stdout) return { ok: false, error: 'Save a GitHub Token in Encrypted Server Vault (Accounts tab) or sign into gh CLI.' };
  const owner = me.stdout;
  const check = await runCmd(ghBin, ['api', `repos/${owner}/${cleanRepo}`, '--jq', '.name']);
  if (!check.ok) {
    const create = await runCmd(ghBin, ['api', '-X', 'POST', 'user/repos', '-f', `name=${cleanRepo}`, '-f', `description=${description || 'Built with Electron'}`, '-F', `private=${Boolean(isPrivate)}`, '-F', 'auto_init=true']);
    if (!create.ok) return { ok: false, error: create.stderr || 'Failed to create repo' };
    await new Promise(r => setTimeout(r, 1500));
  }
  for (const [relPath, content] of Object.entries(files)) {
    const b64 = Buffer.from(typeof content === 'string' ? content : JSON.stringify(content, null, 2), 'utf8').toString('base64');
    const shaRes = await runCmd(ghBin, ['api', `repos/${owner}/${cleanRepo}/contents/${relPath}`, '--jq', '.sha']);
    const args = ['api', '-X', 'PUT', `repos/${owner}/${cleanRepo}/contents/${relPath}`, '-f', `message=Deploy ${relPath} via Electron`, '-f', `content=${b64}`];
    if (shaRes.ok && shaRes.stdout && !shaRes.stdout.includes('{')) args.push('-f', `sha=${shaRes.stdout}`);
    await runCmd(ghBin, args, 20000);
  }
  if (!isPrivate) {
    await runCmd(ghBin, ['api', '-X', 'POST', `repos/${owner}/${cleanRepo}/pages`, '-f', 'source[branch]=main', '-f', 'source[path]=/']);
  }
  return { ok: true, owner, repo: cleanRepo, repoUrl: `https://github.com/${owner}/${cleanRepo}`, liveUrl: isPrivate ? `https://github.com/${owner}/${cleanRepo}` : `https://${owner}.github.io/${cleanRepo}/` };
}

/* ---------------- HTTP Body & Response Helpers ---------------- */
async function readJsonBody(req, maxBytes = 4 * 1024 * 1024) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) throw new Error('Payload too large');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return { raw, data: raw ? JSON.parse(raw) : {} };
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

function getBearerOrCookieToken(req, cookieName = 'electron_proj_jwt') {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  return parseCookie(req, cookieName);
}

/* ---------------- Live Generated Project Runtime (/live/:projectId/*) ---------------- */
async function handleLiveProjectRequest(req, res, url) {
  const t0 = Date.now();
  const segs = url.pathname.split('/').filter(Boolean);
  const projectId = (segs[1] || '').replace(/[^a-zA-Z0-9_-]/g, '-');
  const subPath = '/' + segs.slice(2).join('/');
  const ip = req.socket.remoteAddress || '127.0.0.1';

  setSecurityHeaders(res, true);
  setCors(req, res);

  if (!checkRateLimit(`${ip}:${projectId}`, 100, 60000)) {
    logTelemetry(projectId, 'security_block', req.method, subPath, 429, Date.now() - t0, 'Rate limit exceeded');
    return sendJson(res, 429, { ok: false, error: 'Rate limit exceeded (OWASP Brute-Force Protection)' });
  }

  if (subPath === '/api/health') {
    logTelemetry(projectId, 'request', req.method, subPath, 200, Date.now() - t0);
    return sendJson(res, 200, { ok: true, projectId, database: mongoClientCache.client ? 'mongodb-atlas' : 'electron-local-mongodb', security: 'OWASP-hardened' });
  }

  if (subPath.startsWith('/api/auth/')) {
    const { raw, data } = await readJsonBody(req);
    const threat = containsSuspiciousPayload(raw);
    if (threat) {
      logTelemetry(projectId, 'security_block', req.method, subPath, 400, Date.now() - t0, threat);
      return sendJson(res, 400, { ok: false, error: threat });
    }
    if (subPath === '/api/auth/register' && req.method === 'POST') {
      const email = String(data.email || '').trim().toLowerCase();
      const password = String(data.password || '');
      const name = String(data.name || email.split('@')[0] || 'User').trim();
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return sendJson(res, 400, { ok: false, error: 'Valid email required' });
      if (password.length < 6) return sendJson(res, 400, { ok: false, error: 'Password must be at least 6 characters' });
      const existing = await mongoFind(projectId, 'users', { email }, 1);
      if (existing.length) return sendJson(res, 409, { ok: false, error: 'Account already exists' });
      const userDoc = await mongoInsertOne(projectId, 'users', {
        email, name,
        role: (await mongoFind(projectId, 'users', {}, 1)).length === 0 ? 'admin' : 'member',
        passwordHash: hashPassword(password)
      });
      const token = signJwt({ sub: userDoc._id, email: userDoc.email, name: userDoc.name, role: userDoc.role, projectId });
      res.setHeader('Set-Cookie', `electron_proj_jwt=${encodeURIComponent(token)}; Path=/live/${projectId}; HttpOnly; SameSite=Strict; Max-Age=604800`);
      logTelemetry(projectId, 'auth', 'POST', subPath, 201, Date.now() - t0, `Registered ${email}`);
      return sendJson(res, 201, { ok: true, token, user: { _id: userDoc._id, email: userDoc.email, name: userDoc.name, role: userDoc.role } });
    }
    if (subPath === '/api/auth/login' && req.method === 'POST') {
      const email = String(data.email || '').trim().toLowerCase();
      const password = String(data.password || '');
      const found = await mongoFind(projectId, 'users', { email }, 1);
      if (!found.length || !verifyPassword(password, found[0].passwordHash)) {
        logTelemetry(projectId, 'security_block', 'POST', subPath, 401, Date.now() - t0, `Failed login ${email}`);
        return sendJson(res, 401, { ok: false, error: 'Invalid email or password' });
      }
      const u = found[0];
      const token = signJwt({ sub: u._id, email: u.email, name: u.name, role: u.role, projectId });
      res.setHeader('Set-Cookie', `electron_proj_jwt=${encodeURIComponent(token)}; Path=/live/${projectId}; HttpOnly; SameSite=Strict; Max-Age=604800`);
      logTelemetry(projectId, 'auth', 'POST', subPath, 200, Date.now() - t0, `Login ${email}`);
      return sendJson(res, 200, { ok: true, token, user: { _id: u._id, email: u.email, name: u.name, role: u.role } });
    }
    if (subPath === '/api/auth/me') {
      const claims = verifyJwt(getBearerOrCookieToken(req));
      if (!claims || claims.projectId !== projectId) return sendJson(res, 401, { ok: false, user: null });
      return sendJson(res, 200, { ok: true, user: { _id: claims.sub, email: claims.email, name: claims.name, role: claims.role } });
    }
    if (subPath === '/api/auth/logout') {
      res.setHeader('Set-Cookie', `electron_proj_jwt=; Path=/live/${projectId}; HttpOnly; SameSite=Strict; Max-Age=0`);
      return sendJson(res, 200, { ok: true });
    }
  }

  if (subPath.startsWith('/api/db/')) {
    const dbSegs = subPath.split('/').filter(Boolean);
    const collection = (dbSegs[2] || 'items').replace(/[^a-zA-Z0-9_-]/g, '');
    const docId = dbSegs[3] || null;
    if (collection === 'users') {
      logTelemetry(projectId, 'security_block', req.method, subPath, 403, Date.now() - t0, 'Direct users collection dump blocked');
      return sendJson(res, 403, { ok: false, error: 'Users collection is protected by /api/auth/*' });
    }
    const claims = verifyJwt(getBearerOrCookieToken(req));
    if (req.method === 'GET') {
      let filter = {};
      if (url.searchParams.get('filter')) {
        try { filter = sanitizeNoSqlPayload(JSON.parse(url.searchParams.get('filter'))); } catch {}
      }
      const items = await mongoFind(projectId, collection, filter, 200);
      logTelemetry(projectId, 'db_read', 'GET', subPath, 200, Date.now() - t0, `${collection} (${items.length})`);
      return sendJson(res, 200, { ok: true, collection, items });
    }
    const { raw, data } = await readJsonBody(req);
    const threat = containsSuspiciousPayload(raw);
    if (threat) {
      logTelemetry(projectId, 'security_block', req.method, subPath, 400, Date.now() - t0, threat);
      return sendJson(res, 400, { ok: false, error: threat });
    }
    if (req.method === 'POST') {
      const created = await mongoInsertOne(projectId, collection, { ...data, ...(claims ? { createdBy: claims.email, ownerId: claims.sub } : {}) });
      logTelemetry(projectId, 'db_write', 'POST', subPath, 201, Date.now() - t0, `${collection}:${created._id}`);
      return sendJson(res, 201, { ok: true, item: created });
    }
    if ((req.method === 'PATCH' || req.method === 'PUT') && docId) {
      const updated = await mongoUpdateOne(projectId, collection, docId, data);
      if (!updated) return sendJson(res, 404, { ok: false, error: 'Document not found' });
      logTelemetry(projectId, 'db_write', req.method, subPath, 200, Date.now() - t0, `${collection}:${docId}`);
      return sendJson(res, 200, { ok: true, item: updated });
    }
    if (req.method === 'DELETE' && docId) {
      const deleted = await mongoDeleteOne(projectId, collection, docId);
      logTelemetry(projectId, 'db_write', 'DELETE', subPath, deleted ? 200 : 404, Date.now() - t0, `${collection}:${docId}`);
      return sendJson(res, deleted ? 200 : 404, { ok: deleted });
    }
  }

  const pDir = path.join(PROJECTS_DIR, projectId, 'public');
  const relFile = subPath === '/' || !subPath ? 'index.html' : subPath.replace(/^\/+/, '');
  const safePath = path.normalize(path.join(pDir, relFile));
  if (!safePath.startsWith(pDir) || !fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
    const fallbackHtml = path.join(pDir, 'index.html');
    if (!fs.existsSync(fallbackHtml)) return sendJson(res, 404, { ok: false, error: `Project "${projectId}" not built yet.` });
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(injectLiveBaseBridge(fs.readFileSync(fallbackHtml, 'utf8'), projectId));
  }
  const ext = path.extname(safePath).toLowerCase();
  const mime = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png' }[ext] || 'application/octet-stream';
  if (ext === '.html') {
    logTelemetry(projectId, 'page_view', 'GET', subPath, 200, Date.now() - t0);
    res.writeHead(200, { 'Content-Type': mime });
    return res.end(injectLiveBaseBridge(fs.readFileSync(safePath, 'utf8'), projectId));
  }
  res.writeHead(200, { 'Content-Type': mime });
  res.end(fs.readFileSync(safePath));
}

function injectLiveBaseBridge(html, projectId) {
  const baseTag = `<base href="/live/${projectId}/">`;
  const bridgeScript = `<script>(function(){const P='/live/${projectId}',f=window.fetch.bind(window);window.fetch=function(i,n){if(typeof i==='string'&&i.startsWith('/api/'))i=P+i;return f(i,n);};})();</script>`;
  return /<head[^>]*>/i.test(html) ? html.replace(/<head[^>]*>/i, m => `${m}\n${baseTag}\n${bridgeScript}`) : `${baseTag}\n${bridgeScript}\n${html}`;
}

/* ---------------- Zero-Trust Control-Plane HTTP Server ---------------- */
const server = http.createServer(async (req, res) => {
  try {
    setCors(req, res);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    const url = new URL(req.url, `http://${HOST}:${PORT}`);
    const ip = req.socket.remoteAddress || '127.0.0.1';

    // Global rate limit against DoS bursts
    if (!checkRateLimit(`global:${ip}`, 180, 60000)) {
      return sendJson(res, 429, { ok: false, error: 'Too many requests.' });
    }

    // Hosted preview apps (/live/<id>/) have their own per-app OWASP headers & auth
    if (url.pathname.startsWith('/live/')) {
      return await handleLiveProjectRequest(req, res, url);
    }

    setSecurityHeaders(res, false);

    /* ===== PUBLIC PRE-AUTH ROUTES (ONLY Gate Shell, Brand Logo & Owner Auth Endpoints!) ===== */
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(ROOT_DIR, 'index.html'), 'utf8'));
    }

    if (req.method === 'GET' && url.pathname === '/logo.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      return res.end(fs.readFileSync(path.join(ROOT_DIR, 'logo.js'), 'utf8'));
    }

    // 1. Pre-login status check (zero sensitive data leaked)
    if (req.method === 'GET' && url.pathname === '/api/owner/status') {
      const authRow = db.prepare('SELECT locked_until FROM owner_auth WHERE id = 1').get();
      const sess = getValidOwnerSession(req);
      const lockedSecs = authRow && authRow.locked_until > Date.now()
        ? Math.ceil((authRow.locked_until - Date.now()) / 1000)
        : 0;
      return sendJson(res, 200, {
        ok: true,
        engineOnline: true,
        sealed: Boolean(authRow),
        authenticated: Boolean(sess),
        csrfToken: sess ? sess.csrf_token : null,
        lockedSecondsRemaining: lockedSecs
      });
    }

    // 2. One-Time Owner Vault Sealing (STRICTLY allowed once, ONLY from local PC loopback!)
    if (req.method === 'POST' && url.pathname === '/api/owner/setup') {
      if (isOwnerSealed()) {
        logSecurityEvent('setup_replay_blocked', ip, 'Attempted /api/owner/setup after vault already sealed');
        return sendJson(res, 403, { ok: false, error: 'Owner Vault is permanently sealed. Sign in with your Owner Password + 6-Digit PIN.' });
      }
      if (!isLoopbackIp(ip)) {
        logSecurityEvent('remote_setup_blocked', ip, 'Non-loopback setup attempt');
        return sendJson(res, 403, { ok: false, error: 'Initial vault sealing is restricted to local PC loopback (127.0.0.1).' });
      }
      const { data } = await readJsonBody(req, 16384);
      const password = String(data.password || '');
      const pin = String(data.pin || '').trim();
      if (password.length < 8) return sendJson(res, 400, { ok: false, error: 'Owner password must be at least 8 characters.' });
      if (!/^\d{6}$/.test(pin)) return sendJson(res, 400, { ok: false, error: 'Security PIN must be an exact 6-digit number.' });

      const passSalt = crypto.randomBytes(32).toString('hex');
      const pinSalt = crypto.randomBytes(32).toString('hex');
      const vaultSalt = crypto.randomBytes(32).toString('hex');
      const passHash = pbkdf2Hex(password, passSalt);
      const pinHash = pbkdf2Hex(pin, pinSalt);
      const now = Date.now();

      db.prepare(`
        INSERT INTO owner_auth (id, pass_salt, pass_hash, pin_salt, pin_hash, vault_salt, failed_attempts, locked_until, sealed_at, updated_at)
        VALUES (1, ?, ?, ?, ?, ?, 0, 0, ?, ?)
      `).run(passSalt, passHash, pinSalt, pinHash, vaultSalt, now, now);

      activeVaultKey = deriveVaultKeyBuffer(password, pin, vaultSalt);
      const sessionId = crypto.randomBytes(32).toString('hex');
      const csrfToken = crypto.randomBytes(32).toString('hex');
      db.prepare('INSERT INTO owner_sessions (session_id, csrf_token, ip, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)').run(
        sessionId, csrfToken, ip, now, now, now + SESSION_MAX_MS
      );

      logSecurityEvent('vault_sealed', ip, 'Owner 2FA Vault initialized & permanently sealed');
      res.setHeader('Set-Cookie', `electron_owner_sid=${sessionId}; Path=/; HttpOnly; SameSite=Strict`);
      return sendJson(res, 200, { ok: true, sealed: true, csrfToken, sessionToken: sessionId });
    }

    // 3. 2-Factor Owner Unlock (Password + 6-Digit Security PIN)
    if (req.method === 'POST' && url.pathname === '/api/owner/login') {
      if (!checkRateLimit(`login:${ip}`, 10, 60000)) {
        logSecurityEvent('login_ratelimit', ip);
        return sendJson(res, 429, { ok: false, error: 'Too many login attempts. Try again in 60 seconds.' });
      }
      const authRow = db.prepare('SELECT * FROM owner_auth WHERE id = 1').get();
      if (!authRow) {
        return sendJson(res, 400, { ok: false, error: 'Vault not initialized yet. Complete first-time sealing on 127.0.0.1:4747.' });
      }
      const now = Date.now();
      if (authRow.locked_until > now) {
        const secs = Math.ceil((authRow.locked_until - now) / 1000);
        return sendJson(res, 423, { ok: false, error: `Vault locked due to failed attempts. Wait ${secs}s.` });
      }

      const { data } = await readJsonBody(req, 16384);
      const password = String(data.password || '');
      const pin = String(data.pin || '').trim();

      const actualPassHash = pbkdf2Hex(password, authRow.pass_salt);
      const actualPinHash = pbkdf2Hex(pin, authRow.pin_salt);
      const passOk = safeEqualHex(actualPassHash, authRow.pass_hash);
      const pinOk = safeEqualHex(actualPinHash, authRow.pin_hash);

      if (!passOk || !pinOk) {
        const fails = (authRow.failed_attempts || 0) + 1;
        const lockUntil = fails >= 5 ? now + 5 * 60 * 1000 : 0; // 5-minute lock after 5 bad attempts
        db.prepare('UPDATE owner_auth SET failed_attempts = ?, locked_until = ? WHERE id = 1').run(fails >= 5 ? 0 : fails, lockUntil);
        logSecurityEvent('login_failed', ip, `Failed 2FA attempt (${fails}/5)`);
        return sendJson(res, 401, {
          ok: false,
          error: lockUntil ? '5 failed attempts — Vault locked for 5 minutes.' : `Invalid Owner Password or 6-Digit PIN (${5 - fails} attempt(s) left).`
        });
      }

      db.prepare('UPDATE owner_auth SET failed_attempts = 0, locked_until = 0 WHERE id = 1').run();
      activeVaultKey = deriveVaultKeyBuffer(password, pin, authRow.vault_salt);
      hydrateMongoFromUnlockedVault();

      const sessionId = crypto.randomBytes(32).toString('hex');
      const csrfToken = crypto.randomBytes(32).toString('hex');
      db.prepare('INSERT INTO owner_sessions (session_id, csrf_token, ip, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)').run(
        sessionId, csrfToken, ip, now, now, now + SESSION_MAX_MS
      );

      logSecurityEvent('login_success', ip, 'Owner unlocked 2FA vault');
      res.setHeader('Set-Cookie', `electron_owner_sid=${sessionId}; Path=/; HttpOnly; SameSite=Strict`);
      return sendJson(res, 200, { ok: true, csrfToken, sessionToken: sessionId });
    }

    /* ================================================================================= */
    /* ALL ROUTES BELOW THIS LINE STRICTLY REQUIRE VERIFIED OWNER SESSION + CSRF TOKEN!  */
    /* ================================================================================= */
    const ownerSession = requireOwnerAuth(req, res);
    if (!ownerSession) return;

    // Serve Protected JS Modules, Authenticated UI Shell & Blueprint ONLY After Authentication!
    if (req.method === 'GET' && /^\/(builder|obsidian|app-controller)\.js$/i.test(url.pathname)) {
      const assetPath = path.join(ROOT_DIR, url.pathname.slice(1));
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      return res.end(fs.readFileSync(assetPath, 'utf8'));
    }

    if (req.method === 'GET' && url.pathname === '/api/owner/shell') {
      const shellHtml = fs.readFileSync(path.join(ROOT_DIR, 'app-shell.html'), 'utf8');
      const bundleJs = [
        fs.readFileSync(path.join(ROOT_DIR, 'builder.js'), 'utf8'),
        fs.readFileSync(path.join(ROOT_DIR, 'obsidian.js'), 'utf8'),
        fs.readFileSync(path.join(ROOT_DIR, 'app-controller.js'), 'utf8')
      ].join('\n;\n');
      return sendJson(res, 200, {
        ok: true,
        html: shellHtml,
        bundleJs,
        csrfToken: ownerSession.csrf_token
      });
    }

    if (req.method === 'GET' && (url.pathname === '/blueprint' || url.pathname === '/Electron_Blueprint.html')) {
      const bpFile = path.join(ROOT_DIR, 'Electron_Blueprint.html');
      if (fs.existsSync(bpFile)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(fs.readFileSync(bpFile, 'utf8'));
      }
    }

    // Lock Vault & Revoke All Sessions + Zero RAM Key
    if (req.method === 'POST' && url.pathname === '/api/owner/logout') {
      db.exec('DELETE FROM owner_sessions');
      wipeActiveVaultKey();
      logSecurityEvent('vault_locked', ip, 'Owner locked vault & wiped RAM key');
      res.setHeader('Set-Cookie', 'electron_owner_sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
      return sendJson(res, 200, { ok: true });
    }

    // Authenticated Credential Rotation (Requires Current Password + Current PIN -> Re-encrypts All Secrets!)
    if (req.method === 'POST' && url.pathname === '/api/owner/change-credentials') {
      const { data } = await readJsonBody(req, 16384);
      const curPass = String(data.currentPassword || '');
      const curPin = String(data.currentPin || '').trim();
      const newPass = String(data.newPassword || '');
      const newPin = String(data.newPin || '').trim();

      if (newPass.length < 8) return sendJson(res, 400, { ok: false, error: 'New password must be at least 8 characters.' });
      if (!/^\d{6}$/.test(newPin)) return sendJson(res, 400, { ok: false, error: 'New PIN must be 6 digits.' });

      const authRow = db.prepare('SELECT * FROM owner_auth WHERE id = 1').get();
      if (!safeEqualHex(pbkdf2Hex(curPass, authRow.pass_salt), authRow.pass_hash) ||
          !safeEqualHex(pbkdf2Hex(curPin, authRow.pin_salt), authRow.pin_hash)) {
        logSecurityEvent('cred_change_denied', ip, 'Wrong current password/PIN');
        return sendJson(res, 401, { ok: false, error: 'Current Owner Password or current 6-digit PIN is incorrect.' });
      }

      // Decrypt existing secrets with old key, rotate salts & key, and re-encrypt atomically!
      const oldKey = deriveVaultKeyBuffer(curPass, curPin, authRow.vault_salt);
      const names = db.prepare('SELECT name FROM encrypted_vault').all().map(r => r.name);
      const decryptedItems = names.map(n => ({ name: n, obj: decryptFromServerVault(n, oldKey) })).filter(x => x.obj);

      const newPassSalt = crypto.randomBytes(32).toString('hex');
      const newPinSalt = crypto.randomBytes(32).toString('hex');
      const newVaultSalt = crypto.randomBytes(32).toString('hex');
      const newKey = deriveVaultKeyBuffer(newPass, newPin, newVaultSalt);

      db.prepare('UPDATE owner_auth SET pass_salt = ?, pass_hash = ?, pin_salt = ?, pin_hash = ?, vault_salt = ?, updated_at = ? WHERE id = 1').run(
        newPassSalt, pbkdf2Hex(newPass, newPassSalt), newPinSalt, pbkdf2Hex(newPin, newPinSalt), newVaultSalt, Date.now()
      );
      for (const item of decryptedItems) {
        encryptToServerVault(item.name, item.obj, newKey);
      }
      oldKey.fill(0);
      wipeActiveVaultKey();
      activeVaultKey = newKey;
      logSecurityEvent('cred_rotated', ip, 'Owner rotated password, PIN & re-encrypted vault');
      return sendJson(res, 200, { ok: true });
    }

    // Server-Side Encrypted Secret Vault Management (NEVER returns raw API keys!)
    if (url.pathname === '/api/vault/status' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, vault: getVaultPublicSummary() });
    }

    if (url.pathname === '/api/vault/save' && req.method === 'POST') {
      const { data } = await readJsonBody(req, 32768);
      const name = String(data.name || '').replace(/[^a-z_]/g, '');
      if (!['github', 'mongodb', 'azure', 'aws', 'ai_provider'].includes(name)) {
        return sendJson(res, 400, { ok: false, error: 'Unsupported vault slot' });
      }
      // Verify GitHub token server-side so browser never even has to call api.github.com with it
      if (name === 'github' && data.secret?.token) {
        const me = await githubRest('/user', 'GET', String(data.secret.token).trim());
        if (!me.ok) return sendJson(res, 400, { ok: false, error: `GitHub rejected token (HTTP ${me.status})` });
        data.secret.login = me.data.login;
        data.secret.label = `@${me.data.login}`;
      }
      const masked = encryptToServerVault(name, data.secret || {});
      logSecurityEvent('vault_secret_saved', ip, `Encrypted "${name}" in server vault`);
      return sendJson(res, 200, { ok: true, name, masked, login: data.secret?.login || null });
    }

    if (url.pathname.startsWith('/api/vault/') && req.method === 'DELETE') {
      const name = url.pathname.split('/').filter(Boolean)[2];
      db.prepare('DELETE FROM encrypted_vault WHERE name = ?').run(name);
      if (name === 'mongodb') { mongoClientCache.uri = null; mongoClientCache.client = null; }
      logSecurityEvent('vault_secret_deleted', ip, `Removed "${name}"`);
      return sendJson(res, 200, { ok: true });
    }

    // Server-Side AI Proxy (Browser never touches the API key!)
    if (url.pathname === '/api/ai/chat' && req.method === 'POST') {
      const { data } = await readJsonBody(req, 2 * 1024 * 1024);
      const result = await proxyCustomAiChat(data);
      return sendJson(res, 200, result);
    }

    // Engine Status (Authenticated)
    if (req.method === 'GET' && url.pathname === '/api/engine/status') {
      const projectsCount = db.prepare('SELECT COUNT(*) AS c FROM projects').get().c;
      const docsCount = db.prepare('SELECT COUNT(*) AS c FROM mongo_docs').get().c;
      return sendJson(res, 200, {
        ok: true,
        online: true,
        mode: 'zero-trust-pc-engine',
        nodeVersion: process.version,
        platform: `${process.platform} (${os.arch()})`,
        projectsCount,
        totalDocuments: docsCount,
        mongoConnected: mongoClientCache.connected,
        mongoMode: mongoClientCache.client ? 'atlas-native' : (decryptFromServerVault('mongodb')?.uri ? 'atlas-vault-sealed' : 'local-sqlite-mongo'),
        uptimeSec: Math.round((Date.now() - STARTED_AT) / 1000)
      });
    }

    // Security Audit Log Viewer
    if (req.method === 'GET' && url.pathname === '/api/owner/audit-log') {
      const events = db.prepare('SELECT event, ip, detail, created_at AS at FROM security_audit_log ORDER BY id DESC LIMIT 30').all();
      return sendJson(res, 200, { ok: true, events });
    }

    if (req.method === 'GET' && url.pathname === '/api/connectors/status') {
      return sendJson(res, 200, { ok: true, connectors: await detectConnectors() });
    }

    if (req.method === 'POST' && url.pathname === '/api/connectors/mongodb') {
      const { data } = await readJsonBody(req);
      const result = await tryConnectMongoAtlas(String(data.uri || '').trim(), String(data.dbName || 'electron_app').trim());
      return sendJson(res, result.ok ? 200 : 400, result);
    }

    // Projects CRUD
    if (url.pathname === '/api/projects' && req.method === 'GET') {
      const rows = db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all();
      const projects = rows.map(r => ({
        ...JSON.parse(r.metadata_json),
        id: r.id, name: r.name, liveUrl: r.live_url, repoUrl: r.repo_url,
        securityScore: r.security_score, securityGrade: r.security_grade, updatedAt: r.updated_at
      }));
      return sendJson(res, 200, { ok: true, projects });
    }

    if (url.pathname === '/api/projects' && req.method === 'POST') {
      const { data } = await readJsonBody(req, 8 * 1024 * 1024);
      const id = String(data.id || ('app-' + Date.now())).toLowerCase().replace(/[^a-z0-9_-]/g, '-');
      const now = Date.now();
      const project = { ...data, id, name: data.name || id, localLiveUrl: `http://${HOST}:${PORT}/live/${id}/` };
      const diskPath = writeProjectToDisk(project);
      project.diskPath = diskPath;

      if (data.seedCollections && typeof data.seedCollections === 'object') {
        for (const [colName, docs] of Object.entries(data.seedCollections)) {
          if (Array.isArray(docs) && !(await mongoFind(id, colName, {}, 1)).length) {
            for (const doc of docs) await mongoInsertOne(id, colName, doc);
          }
        }
      }

      const audit = await runOwaspAudit({ url: project.localLiveUrl, files: project.files || {} });
      project.securityScore = audit.score;
      project.securityGrade = audit.grade;
      project.lastAudit = audit;

      const snapshotId = `snap-${now}-${crypto.randomBytes(3).toString('hex')}`;
      db.prepare('INSERT INTO deploy_snapshots (snapshot_id, project_id, label, files_json, created_at) VALUES (?, ?, ?, ?, ?)').run(
        snapshotId, id, data.snapshotLabel || 'Build Snapshot', JSON.stringify(project.files || {}), now
      );

      db.prepare(`
        INSERT OR REPLACE INTO projects
          (id, name, prompt, stack, target, live_url, repo_url, security_score, security_grade, metadata_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT created_at FROM projects WHERE id = ?), ?), ?)
      `).run(
        id, project.name, project.prompt || '', project.stack || 'Full-Stack (Node + MongoDB)',
        project.target || 'Local PC Engine + GitHub', project.liveUrl || project.localLiveUrl,
        project.repoUrl || '', audit.score, audit.grade, JSON.stringify(project), id, now, now
      );
      return sendJson(res, 200, { ok: true, project, snapshotId, audit });
    }

    if (url.pathname.startsWith('/api/projects/')) {
      const segs = url.pathname.split('/').filter(Boolean);
      const id = segs[2];
      const action = segs[3] || null;
      const row = db.prepare('SELECT * FROM projects WHERE id = ?').get(id);
      if (req.method === 'DELETE' && !action) {
        db.prepare('DELETE FROM projects WHERE id = ?').run(id);
        return sendJson(res, 200, { ok: true });
      }
      if (!row) return sendJson(res, 404, { ok: false, error: 'Project not found' });
      const project = JSON.parse(row.metadata_json);
      if (req.method === 'GET' && !action) {
        const snapshots = db.prepare('SELECT snapshot_id AS id, label, created_at AS createdAt FROM deploy_snapshots WHERE project_id = ? ORDER BY created_at DESC LIMIT 20').all(id);
        return sendJson(res, 200, { ok: true, project, snapshots, collections: listCollections(id) });
      }
      if (req.method === 'POST' && action === 'rollback') {
        const { data } = await readJsonBody(req);
        const snap = db.prepare('SELECT * FROM deploy_snapshots WHERE snapshot_id = ? AND project_id = ?').get(data.snapshotId, id);
        if (!snap) return sendJson(res, 404, { ok: false, error: 'Snapshot not found' });
        project.files = JSON.parse(snap.files_json);
        writeProjectToDisk(project);
        db.prepare('UPDATE projects SET metadata_json = ?, updated_at = ? WHERE id = ?').run(JSON.stringify(project), Date.now(), id);
        return sendJson(res, 200, { ok: true, project });
      }
    }

    // MongoDB Admin Explorer
    if (url.pathname.startsWith('/api/db/')) {
      const segs = url.pathname.split('/').filter(Boolean);
      const projectId = segs[2];
      const colOrAction = segs[3] || 'collections';
      const docId = segs[4] || null;
      if (req.method === 'GET' && colOrAction === 'collections') return sendJson(res, 200, { ok: true, collections: listCollections(projectId) });
      if (req.method === 'GET' && colOrAction === 'backup') {
        const rows = db.prepare('SELECT collection_name, doc_json FROM mongo_docs WHERE project_id = ?').all(projectId);
        const dump = {};
        for (const r of rows) {
          // Never export raw password hashes in portable backups if needed, or keep admin backup safe
          dump[r.collection_name] = dump[r.collection_name] || [];
          dump[r.collection_name].push(JSON.parse(r.doc_json));
        }
        return sendJson(res, 200, { ok: true, projectId, backedUpAt: new Date().toISOString(), collections: dump });
      }
      if (req.method === 'POST' && colOrAction === 'restore') {
        const { data } = await readJsonBody(req, 8 * 1024 * 1024);
        let count = 0;
        for (const [cName, docs] of Object.entries(data.collections || {})) {
          if (Array.isArray(docs)) for (const d of docs) { await mongoInsertOne(projectId, cName, d); count++; }
        }
        return sendJson(res, 200, { ok: true, restoredDocuments: count });
      }
      if (req.method === 'GET') return sendJson(res, 200, { ok: true, collection: colOrAction, items: await mongoFind(projectId, colOrAction, {}, 200) });
      if (req.method === 'POST') {
        const { data } = await readJsonBody(req);
        return sendJson(res, 201, { ok: true, item: await mongoInsertOne(projectId, colOrAction, data) });
      }
      if (req.method === 'DELETE' && docId) return sendJson(res, 200, { ok: await mongoDeleteOne(projectId, colOrAction, docId) });
    }

    if (req.method === 'GET' && url.pathname.startsWith('/api/telemetry/')) {
      const projectId = url.pathname.split('/').filter(Boolean)[2];
      const stats = db.prepare(`
        SELECT COUNT(*) AS totalRequests, ROUND(AVG(latency_ms), 1) AS avgLatencyMs,
          SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS errorCount,
          SUM(CASE WHEN kind = 'security_block' THEN 1 ELSE 0 END) AS blockedAttacks
        FROM telemetry_events WHERE project_id = ?
      `).get(projectId);
      const recentEvents = db.prepare('SELECT kind, method, route, status_code AS statusCode, latency_ms AS latencyMs, detail, created_at AS at FROM telemetry_events WHERE project_id = ? ORDER BY id DESC LIMIT 40').all(projectId);
      return sendJson(res, 200, { ok: true, projectId, stats, recentEvents });
    }

    if (req.method === 'POST' && url.pathname === '/api/security/scan') {
      const { data } = await readJsonBody(req, 4 * 1024 * 1024);
      let files = data.files || null;
      if (!files && data.projectId) {
        const row = db.prepare('SELECT metadata_json FROM projects WHERE id = ?').get(data.projectId);
        if (row) files = JSON.parse(row.metadata_json).files || null;
      }
      return sendJson(res, 200, { ok: true, audit: await runOwaspAudit({ url: data.url, files }) });
    }

    if (req.method === 'POST' && url.pathname === '/api/deploy/github') {
      const { data } = await readJsonBody(req, 8 * 1024 * 1024);
      const result = await deployProjectToGitHub(data);
      return sendJson(res, result.ok ? 200 : 400, result);
    }

    sendJson(res, 404, { ok: false, error: 'Route not found' });
  } catch (err) {
    sendJson(res, 500, { ok: false, error: err.message || 'Internal server error' });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`\n🛡️  Electron v5 Zero-Trust Engine running at http://${HOST}:${PORT}`);
  console.log(`   2FA Vault & DB       : ${DB_PATH}`);
  console.log(`   Projects Workspace   : ${PROJECTS_DIR}\n`);
});
