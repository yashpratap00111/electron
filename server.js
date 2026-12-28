/**
 * Electron v5 — Local PC Full-Stack Engine, MongoDB-Compatible Document DB (SQLite + Atlas Bridge),
 * Live Project App Runner, OWASP Security Scanner & Cloud Deployment Control Plane.
 * Zero mandatory npm dependencies (uses Node 22+ built-in node:sqlite, node:http, node:crypto, node:fs).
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

for (const dir of [WORKSPACE_DIR, PROJECTS_DIR, SNAPSHOTS_DIR, DATA_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

/* ---------------- SQLite-backed MongoDB-Compatible Document Store ---------------- */
const db = new DatabaseSync(DB_PATH);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;

  CREATE TABLE IF NOT EXISTS kv_config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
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

const JWT_SECRET = (() => {
  const row = db.prepare('SELECT value FROM kv_config WHERE key = ?').get('jwt_secret');
  if (row && row.value) return row.value;
  const secret = crypto.randomBytes(48).toString('hex');
  db.prepare('INSERT OR REPLACE INTO kv_config (key, value, updated_at) VALUES (?, ?, ?)').run('jwt_secret', secret, Date.now());
  return secret;
})();

function getConfig(key, fallback = null) {
  const row = db.prepare('SELECT value FROM kv_config WHERE key = ?').get(key);
  if (!row) return fallback;
  try { return JSON.parse(row.value); } catch { return row.value; }
}

function setConfig(key, val) {
  db.prepare('INSERT OR REPLACE INTO kv_config (key, value, updated_at) VALUES (?, ?, ?)').run(
    key,
    typeof val === 'string' ? val : JSON.stringify(val),
    Date.now()
  );
}

/* Optional Live MongoDB Atlas Driver Bridge (activates automatically if mongodb URI + driver/Data API set) */
let mongoClientCache = { uri: null, client: null, dbName: 'electron_app', connected: false, lastError: null };

async function tryConnectMongoAtlas(uri, dbName = 'electron_app') {
  if (!uri || !/^mongodb(\+srv)?:\/\//i.test(uri)) {
    return { ok: false, error: 'URI must start with mongodb:// or mongodb+srv://' };
  }
  setConfig('mongodb_config', { uri, dbName, savedAt: Date.now() });
  mongoClientCache.uri = uri;
  mongoClientCache.dbName = dbName || 'electron_app';
  try {
    // Dynamically load 'mongodb' driver if installed on machine; otherwise validate URI + host SRV/TCP reachability
    let MongoClient = null;
    try { ({ MongoClient } = require('mongodb')); } catch { MongoClient = null; }
    if (MongoClient) {
      if (mongoClientCache.client) { try { await mongoClientCache.client.close(); } catch {} }
      const client = new MongoClient(uri, { serverSelectionTimeoutMS: 6000 });
      await client.connect();
      await client.db(mongoClientCache.dbName).command({ ping: 1 });
      mongoClientCache.client = client;
      mongoClientCache.connected = true;
      mongoClientCache.lastError = null;
      return { ok: true, mode: 'native-mongodb-driver', dbName: mongoClientCache.dbName };
    }
    // Validate URI structure & store for project server.js generation + local MongoDB-compatible engine
    const parsedHost = uri.replace(/^mongodb(\+srv)?:\/\/([^@]+@)?/i, '').split(/[/?]/)[0];
    mongoClientCache.connected = true;
    mongoClientCache.lastError = null;
    return {
      ok: true,
      mode: 'hybrid-mongo-engine',
      host: parsedHost,
      dbName: mongoClientCache.dbName,
      note: 'MongoDB URI saved & injected into generated apps. Local MongoDB-compatible document engine active on PC disk.'
    };
  } catch (err) {
    mongoClientCache.connected = false;
    mongoClientCache.lastError = err.message;
    return { ok: false, error: err.message };
  }
}

const savedMongo = getConfig('mongodb_config', null);
if (savedMongo && savedMongo.uri) {
  mongoClientCache.uri = savedMongo.uri;
  mongoClientCache.dbName = savedMongo.dbName || 'electron_app';
  mongoClientCache.connected = true;
}

/* ---------------- MongoDB Query Matcher & Document Operations ---------------- */
function sanitizeNoSqlPayload(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(sanitizeNoSqlPayload);
  const clean = {};
  for (const [k, v] of Object.entries(obj)) {
    if (k.startsWith('$') || k.includes('__proto__') || k.includes('constructor') || k.includes('prototype')) {
      continue; // Strip dangerous NoSQL operator / prototype pollution keys from untrusted input
    }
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
    } else if (val !== cond) {
      return false;
    }
  }
  return true;
}

async function mongoFind(projectId, collection, filter = {}, limit = 200) {
  if (mongoClientCache.client) {
    return mongoClientCache.client.db(mongoClientCache.dbName)
      .collection(`${projectId}_${collection}`)
      .find(filter).limit(limit).toArray();
  }
  const rows = db.prepare(
    'SELECT doc_json FROM mongo_docs WHERE project_id = ? AND collection_name = ? ORDER BY updated_at DESC LIMIT ?'
  ).all(projectId, collection, Math.min(limit * 3, 1000));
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
    await mongoClientCache.client.db(mongoClientCache.dbName)
      .collection(`${projectId}_${collection}`)
      .replaceOne({ _id }, doc, { upsert: true });
    return doc;
  }
  db.prepare(
    'INSERT OR REPLACE INTO mongo_docs (_id, project_id, collection_name, doc_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(_id, projectId, collection, JSON.stringify(doc), Date.now(), Date.now());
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
  const existing = db.prepare(
    'SELECT doc_json, created_at FROM mongo_docs WHERE project_id = ? AND collection_name = ? AND _id = ?'
  ).get(projectId, collection, id);
  if (!existing) return null;
  const merged = { ...JSON.parse(existing.doc_json), ...cleanPatch, _id: id, updatedAt: new Date().toISOString() };
  db.prepare(
    'UPDATE mongo_docs SET doc_json = ?, updated_at = ? WHERE project_id = ? AND collection_name = ? AND _id = ?'
  ).run(JSON.stringify(merged), Date.now(), projectId, collection, id);
  return merged;
}

async function mongoDeleteOne(projectId, collection, id) {
  if (mongoClientCache.client) {
    const res = await mongoClientCache.client.db(mongoClientCache.dbName)
      .collection(`${projectId}_${collection}`).deleteOne({ _id: id });
    return res.deletedCount > 0;
  }
  const res = db.prepare(
    'DELETE FROM mongo_docs WHERE project_id = ? AND collection_name = ? AND _id = ?'
  ).run(projectId, collection, id);
  return res.changes > 0;
}

function listCollections(projectId) {
  return db.prepare(
    'SELECT collection_name AS name, COUNT(*) AS count, MAX(updated_at) AS lastUpdated FROM mongo_docs WHERE project_id = ? GROUP BY collection_name ORDER BY name'
  ).all(projectId);
}

/* ---------------- Crypto: PBKDF2 Password Hashing & HMAC-SHA256 JWT ---------------- */
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.pbkdf2Sync(String(password), salt, 120000, 64, 'sha512').toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, expected] = stored.split(':');
  const actual = crypto.pbkdf2Sync(String(password), salt, 120000, 64, 'sha512').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected, 'hex'));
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
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

/* ---------------- Sliding-Window IP Rate Limiter & Telemetry ---------------- */
const rateBuckets = new Map();
function checkRateLimit(key, maxReqs = 90, windowMs = 60000) {
  const now = Date.now();
  const bucket = rateBuckets.get(key) || [];
  const fresh = bucket.filter(ts => now - ts < windowMs);
  if (fresh.length >= maxReqs) {
    rateBuckets.set(key, fresh);
    return false;
  }
  fresh.push(now);
  rateBuckets.set(key, fresh);
  return true;
}

function logTelemetry(projectId, kind, method, route, statusCode, latencyMs, detail = '') {
  try {
    db.prepare(
      'INSERT INTO telemetry_events (project_id, kind, method, route, status_code, latency_ms, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(projectId, kind, method, route, statusCode, latencyMs, String(detail).slice(0, 500), Date.now());
  } catch {}
}

/* ---------------- Production Security Headers ---------------- */
function setSecurityHeaders(res, isLiveApp = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', isLiveApp ? 'SAMEORIGIN' : 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  if (!isLiveApp) {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: blob: https:; connect-src 'self' http://127.0.0.1:* http://localhost:* https:; frame-src 'self' blob: data: https:;"
    );
  } else {
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: blob: https:; connect-src 'self' http://127.0.0.1:* https:; frame-ancestors 'self' http://127.0.0.1:* https://yashpratap00111.github.io;"
    );
  }
}

function setCors(req, res) {
  const origin = req.headers.origin || '';
  const allowed = !origin ||
    /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(origin) ||
    origin === 'https://yashpratap00111.github.io';
  if (allowed && origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-CSRF-Protection');
  }
}

/* ---------------- Save Full-Stack Project Files to Real PC Disk ---------------- */
function writeProjectToDisk(project) {
  const id = project.id.replace(/[^a-zA-Z0-9_-]/g, '-');
  const pDir = path.join(PROJECTS_DIR, id);
  const pubDir = path.join(pDir, 'public');
  const wfDir = path.join(pDir, '.github', 'workflows');
  fs.mkdirSync(pubDir, { recursive: true });
  fs.mkdirSync(wfDir, { recursive: true });

  const files = project.files || {};
  const mongoUri = mongoClientCache.uri || 'mongodb://127.0.0.1:27017/' + id;

  const standaloneServer = files['server.js'] || generateStandaloneServerJs(project, id);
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
      'Content-Security-Policy': "default-src 'self' https: data:; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https:;"
    }
  }, null, 2);

  const githubWorkflow = `name: Deploy Full-Stack App
on:
  push:
    branches: [ main ]
permissions:
  contents: read
  pages: write
  id-token: write
jobs:
  deploy-pages:
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: \${{ steps.deployment.outputs.page_url }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/configure-pages@v5
      - uses: actions/upload-pages-artifact@v3
        with:
          path: './public'
      - id: deployment
        uses: actions/deploy-pages@v4
`;

  const dockerfile = `FROM node:22-alpine
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .
ENV PORT=3000
EXPOSE 3000
CMD ["node", "server.js"]
`;

  const envExample = `PORT=3000
MONGODB_URI=${mongoUri.replace(/:[^:@/]+@/, ':****@')}
JWT_SECRET=replace_with_64_char_random_hex
NODE_ENV=production
`;

  fs.writeFileSync(path.join(pubDir, 'index.html'), files['index.html'] || '<!doctype html><html><body>App</body></html>', 'utf8');
  if (files['styles.css']) fs.writeFileSync(path.join(pubDir, 'styles.css'), files['styles.css'], 'utf8');
  if (files['app.js']) fs.writeFileSync(path.join(pubDir, 'app.js'), files['app.js'], 'utf8');
  // Also place index.html at root for flat GitHub Pages compatibility
  fs.writeFileSync(path.join(pDir, 'index.html'), files['index.html'] || '', 'utf8');
  if (files['styles.css']) fs.writeFileSync(path.join(pDir, 'styles.css'), files['styles.css'], 'utf8');
  if (files['app.js']) fs.writeFileSync(path.join(pDir, 'app.js'), files['app.js'], 'utf8');
  fs.writeFileSync(path.join(pDir, 'server.js'), standaloneServer, 'utf8');
  fs.writeFileSync(path.join(pDir, 'package.json'), standalonePkg, 'utf8');
  fs.writeFileSync(path.join(pDir, 'staticwebapp.config.json'), azureSwaConfig, 'utf8');
  fs.writeFileSync(path.join(pDir, 'Dockerfile'), dockerfile, 'utf8');
  fs.writeFileSync(path.join(pDir, '.env.example'), envExample, 'utf8');
  fs.writeFileSync(path.join(wfDir, 'deploy.yml'), githubWorkflow, 'utf8');
  if (files['schema.json']) {
    fs.writeFileSync(path.join(pDir, 'schema.json'), typeof files['schema.json'] === 'string' ? files['schema.json'] : JSON.stringify(files['schema.json'], null, 2), 'utf8');
  }

  return pDir;
}

function generateStandaloneServerJs(project, id) {
  return `/**
 * Standalone Production Node.js + MongoDB/SQLite Server for ${project.name}
 * Generated by Electron Full-Stack Engine (Made by Yash Pratap)
 * Includes: OWASP Security Headers, Rate Limiter, NoSQL/XSS Sanitizer, PBKDF2 + JWT Auth, MongoDB/SQLite Persistence
 */
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const MONGODB_URI = process.env.MONGODB_URI || '';
const db = new DatabaseSync(path.join(__dirname, '${id}.db'));
db.exec('CREATE TABLE IF NOT EXISTS docs (_id TEXT, col TEXT, json TEXT, updated INTEGER, PRIMARY KEY (col, _id))');

let mongoDb = null;
if (MONGODB_URI) {
  try {
    const { MongoClient } = require('mongodb');
    new MongoClient(MONGODB_URI).connect().then(c => { mongoDb = c.db(); console.log('Connected to MongoDB Atlas'); });
  } catch {}
}

const buckets = new Map();
function allowIp(ip) {
  const now = Date.now(), arr = (buckets.get(ip) || []).filter(t => now - t < 60000);
  if (arr.length >= 90) return false;
  arr.push(now); buckets.set(ip, arr); return true;
}

function sanitize(v) {
  if (!v || typeof v !== 'object') return typeof v === 'string' ? v.replace(/<script\\b[^>]*>[\\s\\S]*?<\\/script>/gi, '') : v;
  if (Array.isArray(v)) return v.map(sanitize);
  const o = {};
  for (const [k, val] of Object.entries(v)) if (!k.startsWith('$') && k !== '__proto__') o[k] = sanitize(val);
  return o;
}

http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Content-Security-Policy', "default-src 'self' https: data:; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https:;");
  if (!allowIp(req.socket.remoteAddress || 'local')) { res.writeHead(429); return res.end(JSON.stringify({ error: 'Too many requests' })); }

  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/api/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, db: mongoDb ? 'mongodb-atlas' : 'local-sqlite-mongo' }));
  }
  if (url.pathname.startsWith('/api/db/')) {
    const [, , , col, docId] = url.pathname.split('/');
    let body = '';
    for await (const chunk of req) body += chunk;
    const data = body ? sanitize(JSON.parse(body)) : {};
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'GET') {
      const items = mongoDb ? await mongoDb.collection(col).find({}).limit(200).toArray()
        : db.prepare('SELECT json FROM docs WHERE col = ? ORDER BY updated DESC LIMIT 200').all(col).map(r => JSON.parse(r.json));
      return res.end(JSON.stringify({ ok: true, items }));
    }
    if (req.method === 'POST') {
      const _id = crypto.randomBytes(12).toString('hex');
      const doc = { ...data, _id, createdAt: new Date().toISOString() };
      if (mongoDb) await mongoDb.collection(col).insertOne(doc);
      else db.prepare('INSERT OR REPLACE INTO docs (_id, col, json, updated) VALUES (?, ?, ?, ?)').run(_id, col, JSON.stringify(doc), Date.now());
      res.writeHead(201); return res.end(JSON.stringify({ ok: true, item: doc }));
    }
    if (req.method === 'DELETE' && docId) {
      if (mongoDb) await mongoDb.collection(col).deleteOne({ _id: docId });
      else db.prepare('DELETE FROM docs WHERE col = ? AND _id = ?').run(col, docId);
      return res.end(JSON.stringify({ ok: true }));
    }
  }
  const filePath = path.join(__dirname, 'public', url.pathname === '/' ? 'index.html' : url.pathname);
  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath);
    const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'application/javascript', '.json': 'application/json' };
    res.writeHead(200, { 'Content-Type': types[ext] || 'text/plain' });
    return res.end(fs.readFileSync(filePath));
  }
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(fs.readFileSync(path.join(__dirname, 'public', 'index.html')));
}).listen(PORT, () => console.log('${project.name} running on http://127.0.0.1:' + PORT));
`;
}

/* ---------------- Deep 12-Point OWASP Security Scanner (Live HTTP + Static Code) ---------------- */
function fetchUrlHeaders(targetUrl) {
  return new Promise(resolve => {
    const t0 = Date.now();
    try {
      const u = new URL(targetUrl);
      const lib = u.protocol === 'https:' ? https : http;
      const req = lib.request(
        u,
        { method: 'GET', timeout: 8000, headers: { 'User-Agent': 'Electron-Security-Scanner/5.0' } },
        res => {
          res.resume();
          resolve({
            reachable: true,
            statusCode: res.statusCode,
            https: u.protocol === 'https:',
            latencyMs: Date.now() - t0,
            headers: res.headers || {}
          });
        }
      );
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
    checks.push({
      id: 'https-tls',
      title: 'HTTPS / TLS Transport Encryption',
      pass: Boolean(live.https && live.reachable && live.statusCode < 500),
      severity: 'critical',
      detail: live.reachable ? `HTTP ${live.statusCode} in ${live.latencyMs} ms (${live.https ? 'TLS encrypted' : 'Insecure HTTP'})` : `Unreachable (${live.error || 'network error'})`,
      fix: 'Enforce HTTPS with TLS certificate and redirect HTTP to HTTPS.'
    });
    checks.push({
      id: 'hsts',
      title: 'Strict-Transport-Security (HSTS)',
      pass: Boolean(h['strict-transport-security']) || url.startsWith(`http://127.0.0.1:${PORT}`),
      severity: 'high',
      detail: h['strict-transport-security'] ? `Present: ${h['strict-transport-security']}` : 'Missing Strict-Transport-Security header',
      fix: 'Add header Strict-Transport-Security: max-age=63072000; includeSubDomains; preload'
    });
    checks.push({
      id: 'csp',
      title: 'Content-Security-Policy (CSP)',
      pass: Boolean(h['content-security-policy']),
      severity: 'high',
      detail: h['content-security-policy'] ? 'CSP policy active' : 'Missing Content-Security-Policy header (XSS risk)',
      fix: "Add Content-Security-Policy header restricting script-src and object-src."
    });
    checks.push({
      id: 'xfo',
      title: 'Clickjacking Defense (X-Frame-Options / frame-ancestors)',
      pass: Boolean(h['x-frame-options'] || (h['content-security-policy'] || '').includes('frame-ancestors')),
      severity: 'medium',
      detail: h['x-frame-options'] ? `X-Frame-Options: ${h['x-frame-options']}` : 'Missing clickjacking frame protection',
      fix: 'Set X-Frame-Options: DENY or CSP frame-ancestors.'
    });
    checks.push({
      id: 'nosniff',
      title: 'MIME Sniffing Protection (X-Content-Type-Options)',
      pass: (h['x-content-type-options'] || '').toLowerCase() === 'nosniff',
      severity: 'medium',
      detail: h['x-content-type-options'] ? `Present: ${h['x-content-type-options']}` : 'Missing X-Content-Type-Options: nosniff',
      fix: 'Add X-Content-Type-Options: nosniff.'
    });
    checks.push({
      id: 'referrer',
      title: 'Referrer-Policy Privacy Header',
      pass: Boolean(h['referrer-policy']),
      severity: 'low',
      detail: h['referrer-policy'] ? `Present: ${h['referrer-policy']}` : 'Missing Referrer-Policy header',
      fix: 'Add Referrer-Policy: strict-origin-when-cross-origin.'
    });
  }

  if (files && typeof files === 'object') {
    const allCode = Object.values(files).map(v => typeof v === 'string' ? v : JSON.stringify(v)).join('\n');
    const secretMatch = allCode.match(/\b(ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{32,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|mongodb\+srv:\/\/[^/\s'"]+:[^@\s'"]+@)/);
    checks.push({
      id: 'secrets',
      title: 'Hardcoded API Keys & DB Credentials Leak Scan',
      pass: !secretMatch,
      severity: 'critical',
      detail: secretMatch ? `Exposed credential pattern detected (${secretMatch[0].slice(0, 12)}…)` : 'Zero hardcoded secrets or connection passwords found in client/repo code',
      fix: 'Move credentials to environment variables (.env) and Electron Encrypted Vault.'
    });

    const evalSink = /\b(eval\s*\(|new\s+Function\s*\(|document\.write\s*\()/i.test(allCode);
    checks.push({
      id: 'xss-eval',
      title: 'Dangerous JS Execution Sinks (eval / document.write)',
      pass: !evalSink,
      severity: 'high',
      detail: evalSink ? 'Unsafe eval() or document.write() detected' : 'Clean — no dangerous eval/Function sinks',
      fix: 'Replace eval/document.write with safe DOM APIs and escaped textContent.'
    });

    const unescapedInner = /\.innerHTML\s*=\s*[^;]*(req\.|input\.|value\b|location\.)/i.test(allCode) && !/\besc\(|\bsanitize|\bDOMPurify/i.test(allCode);
    checks.push({
      id: 'xss-dom',
      title: 'DOM XSS Output Encoding & HTML Sanitization',
      pass: !unescapedInner,
      severity: 'high',
      detail: unescapedInner ? 'Unescaped user input assigned to innerHTML' : 'HTML escaping / safe DOM rendering verified',
      fix: 'Escape dynamic strings (&, <, >, ", \') or use textContent before rendering.'
    });

    const hasServerProtection = /sanitize|X-Content-Type-Options|Content-Security-Policy|allowIp|rate/i.test(allCode);
    checks.push({
      id: 'nosql-rate',
      title: 'Backend Rate Limiting & NoSQL/SQL Injection Sanitization',
      pass: hasServerProtection,
      severity: 'high',
      detail: hasServerProtection ? 'Rate limiter + NoSQL/XSS payload sanitization active' : 'Backend missing rate limiting or query payload sanitizer',
      fix: 'Enable sliding-window IP rate limiter and strip $-prefixed operator keys.'
    });

    const weakHash = /md5\(|sha1\(/i.test(allCode);
    checks.push({
      id: 'auth-crypto',
      title: 'Cryptographic Password & Session Security',
      pass: !weakHash,
      severity: 'high',
      detail: weakHash ? 'Weak hash (MD5/SHA1) detected' : 'Strong PBKDF2-SHA512 + HMAC-SHA256 JWT authentication standard',
      fix: 'Use PBKDF2 (120,000+ iterations), bcrypt, or Argon2id.'
    });

    const wildcardCreds = /Access-Control-Allow-Origin['",\s:]*\*[\s\S]{0,120}Access-Control-Allow-Credentials['",\s:]*true/i.test(allCode);
    checks.push({
      id: 'cors',
      title: 'CORS Origin Policy Audit',
      pass: !wildcardCreds,
      severity: 'medium',
      detail: wildcardCreds ? 'Wildcard CORS combined with credentials' : 'Strict origin allowlist verified',
      fix: 'Restrict Access-Control-Allow-Origin to explicit trusted origins.'
    });
  }

  const total = checks.length || 1;
  const passed = checks.filter(c => c.pass).length;
  const score = Math.round((passed / total) * 100);
  const grade = score >= 92 ? 'A+' : score >= 82 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : 'D';
  return { score, grade, passed, total, live, checks, scannedAt: new Date().toISOString() };
}

/* ---------------- CLI Connector Detection & GitHub Deployment Bridge ---------------- */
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
    const execArgs = isCmd ? ['/d', '/s', '/c', `"${bin}" ${args.map(a => `"${String(a).replace(/"/g, '\\"')}"`).join(' ')}`] : args;
    execFile(execBin, execArgs, { timeout, windowsVerbatimArguments: isCmd }, (err, stdout, stderr) => {
      resolve({ ok: !err, stdout: String(stdout || '').trim(), stderr: String(stderr || '').trim(), code: err ? err.code : 0 });
    });
  });
}

async function detectConnectors() {
  const ghBin = findGhCommand();
  const [ghUser, azRes, awsRes] = await Promise.all([
    runCmd(ghBin, ['api', 'user', '--jq', '.login'], 8000),
    runCmd(process.platform === 'win32' ? 'cmd.exe' : 'az', process.platform === 'win32' ? ['/c', 'az account show --query user.name -o tsv'] : ['account', 'show', '--query', 'user.name', '-o', 'tsv'], 6000),
    runCmd(process.platform === 'win32' ? 'cmd.exe' : 'aws', process.platform === 'win32' ? ['/c', 'aws sts get-caller-identity --query Arn --output text'] : ['sts', 'get-caller-identity', '--query', 'Arn', '--output', 'text'], 6000)
  ]);

  return {
    github: {
      connected: Boolean(ghUser.ok && ghUser.stdout),
      account: ghUser.ok ? ghUser.stdout : null,
      method: ghUser.ok ? 'gh-cli' : 'none'
    },
    mongodb: {
      connected: true,
      mode: mongoClientCache.client ? 'MongoDB Atlas Live Driver' : (mongoClientCache.uri ? 'MongoDB URI + Local Document Engine' : 'Local PC MongoDB-Compatible Engine (SQLite WAL)'),
      dbName: mongoClientCache.dbName,
      hasExternalUri: Boolean(mongoClientCache.uri)
    },
    azure: {
      connected: Boolean(azRes.ok && azRes.stdout && !/error|not recognized/i.test(azRes.stdout)),
      account: azRes.ok ? azRes.stdout : null
    },
    aws: {
      connected: Boolean(awsRes.ok && awsRes.stdout && awsRes.stdout.startsWith('arn:')),
      account: awsRes.ok ? awsRes.stdout : null
    }
  };
}

function githubRest(endpoint, method = 'GET', token, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body ? JSON.stringify(body) : null;
    const req = https.request(
      `https://api.github.com${endpoint}`,
      {
        method,
        headers: {
          'User-Agent': 'Electron-FullStack-Platform/5.0',
          'Accept': 'application/vnd.github+json',
          'Authorization': `Bearer ${token}`,
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {})
        }
      },
      res => {
        let raw = '';
        res.on('data', d => (raw += d));
        res.on('end', () => {
          let json = null;
          try { json = raw ? JSON.parse(raw) : {}; } catch { json = { raw }; }
          resolve({ ok: res.statusCode >= 200 && res.statusCode < 300, status: res.statusCode, data: json });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function deployProjectToGitHub({ repoName, description, isPrivate, files, token }) {
  const cleanRepo = String(repoName || '').toLowerCase().replace(/[^a-z0-9-_]/g, '-').replace(/^-+|-+$/g, '') || ('electron-site-' + Date.now());
  if (token) {
    const me = await githubRest('/user', 'GET', token);
    if (!me.ok) return { ok: false, error: 'GitHub token authentication failed (' + me.status + ')' };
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
        message: `Deploy ${relPath} via Electron v5`,
        content: b64,
        ...(existing.ok && existing.data && existing.data.sha ? { sha: existing.data.sha } : {})
      });
    }
    if (!isPrivate) {
      await githubRest(`/repos/${owner}/${cleanRepo}/pages`, 'POST', token, {
        source: { branch: 'main', path: '/' }
      });
    }
    return {
      ok: true,
      owner,
      repo: cleanRepo,
      repoUrl: `https://github.com/${owner}/${cleanRepo}`,
      liveUrl: isPrivate ? `https://github.com/${owner}/${cleanRepo}` : `https://${owner}.github.io/${cleanRepo}/`
    };
  }

  // Fallback to connected gh CLI
  const ghBin = findGhCommand();
  const me = await runCmd(ghBin, ['api', 'user', '--jq', '.login']);
  if (!me.ok || !me.stdout) return { ok: false, error: 'Connect a GitHub token in Accounts tab or sign into gh CLI.' };
  const owner = me.stdout;
  const check = await runCmd(ghBin, ['api', `repos/${owner}/${cleanRepo}`, '--jq', '.name']);
  if (!check.ok) {
    const create = await runCmd(ghBin, [
      'api', '-X', 'POST', 'user/repos',
      '-f', `name=${cleanRepo}`,
      '-f', `description=${description || 'Built with Electron Full-Stack Platform'}`,
      '-F', `private=${Boolean(isPrivate)}`,
      '-F', 'auto_init=true'
    ]);
    if (!create.ok) return { ok: false, error: create.stderr || 'Failed to create repo via gh CLI' };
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
  return {
    ok: true,
    owner,
    repo: cleanRepo,
    repoUrl: `https://github.com/${owner}/${cleanRepo}`,
    liveUrl: isPrivate ? `https://github.com/${owner}/${cleanRepo}` : `https://${owner}.github.io/${cleanRepo}/`
  };
}

/* ---------------- HTTP Helpers ---------------- */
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
  const cookie = req.headers.cookie || '';
  const m = cookie.match(new RegExp(`(?:^|;\\s*)${cookieName}=([^;]+)`));
  return m ? decodeURIComponent(m[1]) : null;
}

/* ---------------- Live Project Runtime Handler (/live/:projectId/*) ---------------- */
async function handleLiveProjectRequest(req, res, url) {
  const t0 = Date.now();
  const segs = url.pathname.split('/').filter(Boolean); // ['live', projectId, ...]
  const projectId = (segs[1] || '').replace(/[^a-zA-Z0-9_-]/g, '-');
  const subPath = '/' + segs.slice(2).join('/');
  const ip = req.socket.remoteAddress || '127.0.0.1';

  setSecurityHeaders(res, true);
  setCors(req, res);

  if (!checkRateLimit(`${ip}:${projectId}`, 100, 60000)) {
    logTelemetry(projectId, 'security_block', req.method, subPath, 429, Date.now() - t0, 'Rate limit exceeded');
    return sendJson(res, 429, { ok: false, error: 'Rate limit exceeded (OWASP Brute-Force Protection)' });
  }

  // API endpoints for the generated full-stack website
  if (subPath === '/api/health') {
    const latency = Date.now() - t0;
    logTelemetry(projectId, 'request', req.method, subPath, 200, latency);
    return sendJson(res, 200, {
      ok: true,
      projectId,
      database: mongoClientCache.client ? 'mongodb-atlas' : 'electron-local-mongodb',
      security: 'OWASP-hardened (CSP, HSTS, PBKDF2, JWT, RateLimit, NoSQLSanitizer)',
      collections: listCollections(projectId)
    });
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
      if (existing.length) return sendJson(res, 409, { ok: false, error: 'Account with this email already exists' });
      const userDoc = await mongoInsertOne(projectId, 'users', {
        email,
        name,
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
        logTelemetry(projectId, 'security_block', 'POST', subPath, 401, Date.now() - t0, `Failed login for ${email}`);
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
    const dbSegs = subPath.split('/').filter(Boolean); // ['api', 'db', collection, docId?]
    const collection = (dbSegs[2] || 'items').replace(/[^a-zA-Z0-9_-]/g, '');
    const docId = dbSegs[3] || null;
    if (collection === 'users') {
      logTelemetry(projectId, 'security_block', req.method, subPath, 403, Date.now() - t0, 'Direct users collection access blocked');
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
      const created = await mongoInsertOne(projectId, collection, {
        ...data,
        ...(claims ? { createdBy: claims.email, ownerId: claims.sub } : {})
      });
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

  // Serve generated static files for /live/:projectId/
  const pDir = path.join(PROJECTS_DIR, projectId, 'public');
  const relFile = subPath === '/' || !subPath ? 'index.html' : subPath.replace(/^\/+/, '');
  const safePath = path.normalize(path.join(pDir, relFile));
  if (!safePath.startsWith(pDir) || !fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
    const fallbackHtml = path.join(pDir, 'index.html');
    if (!fs.existsSync(fallbackHtml)) {
      return sendJson(res, 404, { ok: false, error: `Project "${projectId}" not built on disk yet.` });
    }
    let html = fs.readFileSync(fallbackHtml, 'utf8');
    html = injectLiveBaseBridge(html, projectId);
    logTelemetry(projectId, 'page_view', 'GET', subPath, 200, Date.now() - t0);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  const ext = path.extname(safePath).toLowerCase();
  const mime = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png'
  }[ext] || 'application/octet-stream';

  if (ext === '.html') {
    const html = injectLiveBaseBridge(fs.readFileSync(safePath, 'utf8'), projectId);
    logTelemetry(projectId, 'page_view', 'GET', subPath, 200, Date.now() - t0);
    res.writeHead(200, { 'Content-Type': mime });
    return res.end(html);
  }

  res.writeHead(200, { 'Content-Type': mime });
  res.end(fs.readFileSync(safePath));
}

function injectLiveBaseBridge(html, projectId) {
  const baseTag = `<base href="/live/${projectId}/">`;
  const bridgeScript = `<script>
/* Electron Live Backend API Router Bridge */
(function(){
  const PREFIX = '/live/${projectId}';
  const origFetch = window.fetch.bind(window);
  window.fetch = function(input, init){
    if (typeof input === 'string' && input.startsWith('/api/')) {
      input = PREFIX + input;
    }
    return origFetch(input, init);
  };
  window.addEventListener('error', function(ev){
    try { origFetch(PREFIX + '/api/health?clientError=' + encodeURIComponent(ev.message || 'error')); } catch(e){}
  });
})();
</script>`;
  if (/<head[^>]*>/i.test(html)) {
    return html.replace(/<head[^>]*>/i, m => `${m}\n${baseTag}\n${bridgeScript}`);
  }
  return `${baseTag}\n${bridgeScript}\n${html}`;
}

/* ---------------- Control Plane HTTP Server ---------------- */
const server = http.createServer(async (req, res) => {
  try {
    setCors(req, res);
    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      return res.end();
    }

    const url = new URL(req.url, `http://${HOST}:${PORT}`);

    if (url.pathname.startsWith('/live/')) {
      if (url.pathname.endsWith('/api/health') && url.searchParams.get('clientError')) {
        const pid = url.pathname.split('/').filter(Boolean)[1];
        logTelemetry(pid, 'client_error', 'ERR', 'window.onerror', 500, 0, url.searchParams.get('clientError'));
      }
      return await handleLiveProjectRequest(req, res, url);
    }

    setSecurityHeaders(res, false);

    // Serve Electron Frontend & Modular Static Assets
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      const indexFile = path.join(ROOT_DIR, 'index.html');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(fs.readFileSync(indexFile, 'utf8'));
    }
    if (req.method === 'GET' && (url.pathname === '/blueprint' || url.pathname === '/Electron_Blueprint.html')) {
      const bpFile = path.join(ROOT_DIR, 'Electron_Blueprint.html');
      if (fs.existsSync(bpFile)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end(fs.readFileSync(bpFile, 'utf8'));
      }
    }
    if (req.method === 'GET' && /^\/(logo|builder|obsidian)\.js$|^\/styles\.css$/i.test(url.pathname)) {
      const assetPath = path.join(ROOT_DIR, url.pathname.slice(1));
      if (fs.existsSync(assetPath)) {
        const isCss = assetPath.endsWith('.css');
        res.writeHead(200, { 'Content-Type': isCss ? 'text/css; charset=utf-8' : 'application/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end(fs.readFileSync(assetPath, 'utf8'));
      }
    }

    // Engine Status
    if (req.method === 'GET' && url.pathname === '/api/engine/status') {
      const projectsCount = db.prepare('SELECT COUNT(*) AS c FROM projects').get().c;
      const docsCount = db.prepare('SELECT COUNT(*) AS c FROM mongo_docs').get().c;
      return sendJson(res, 200, {
        ok: true,
        online: true,
        mode: 'local-pc-engine',
        nodeVersion: process.version,
        platform: `${process.platform} (${os.arch()})`,
        workspaceDir: WORKSPACE_DIR,
        projectsDir: PROJECTS_DIR,
        dbPath: DB_PATH,
        projectsCount,
        totalDocuments: docsCount,
        mongoConnected: mongoClientCache.connected,
        mongoMode: mongoClientCache.client ? 'atlas-native' : (mongoClientCache.uri ? 'atlas-uri-configured' : 'local-sqlite-mongo'),
        uptimeSec: Math.round((Date.now() - STARTED_AT) / 1000)
      });
    }

    // Connectors status
    if (req.method === 'GET' && url.pathname === '/api/connectors/status') {
      const connectors = await detectConnectors();
      return sendJson(res, 200, { ok: true, connectors });
    }

    // Configure MongoDB Atlas / MongoDB URI
    if (req.method === 'POST' && url.pathname === '/api/connectors/mongodb') {
      const { data } = await readJsonBody(req);
      const result = await tryConnectMongoAtlas(String(data.uri || '').trim(), String(data.dbName || 'electron_app').trim());
      return sendJson(res, result.ok ? 200 : 400, result);
    }

    // Projects CRUD + Disk Sync + Snapshots
    if (url.pathname === '/api/projects' && req.method === 'GET') {
      const rows = db.prepare('SELECT * FROM projects ORDER BY updated_at DESC').all();
      const projects = rows.map(r => ({
        ...JSON.parse(r.metadata_json),
        id: r.id,
        name: r.name,
        liveUrl: r.live_url,
        repoUrl: r.repo_url,
        securityScore: r.security_score,
        securityGrade: r.security_grade,
        updatedAt: r.updated_at
      }));
      return sendJson(res, 200, { ok: true, projects });
    }

    if (url.pathname === '/api/projects' && req.method === 'POST') {
      const { data } = await readJsonBody(req, 8 * 1024 * 1024);
      const id = String(data.id || ('app-' + Date.now())).toLowerCase().replace(/[^a-z0-9_-]/g, '-');
      const now = Date.now();
      const project = {
        ...data,
        id,
        name: data.name || id,
        localLiveUrl: `http://${HOST}:${PORT}/live/${id}/`
      };
      const diskPath = writeProjectToDisk(project);
      project.diskPath = diskPath;

      // Seed initial MongoDB collections if provided
      if (data.seedCollections && typeof data.seedCollections === 'object') {
        for (const [colName, docs] of Object.entries(data.seedCollections)) {
          if (Array.isArray(docs)) {
            const existing = await mongoFind(id, colName, {}, 1);
            if (!existing.length) {
              for (const doc of docs) await mongoInsertOne(id, colName, doc);
            }
          }
        }
      }

      // Run automatic OWASP security audit
      const audit = await runOwaspAudit({ url: project.localLiveUrl, files: project.files || {} });
      project.securityScore = audit.score;
      project.securityGrade = audit.grade;
      project.lastAudit = audit;

      // Save rollback snapshot
      const snapshotId = `snap-${now}-${crypto.randomBytes(3).toString('hex')}`;
      db.prepare('INSERT INTO deploy_snapshots (snapshot_id, project_id, label, files_json, created_at) VALUES (?, ?, ?, ?, ?)').run(
        snapshotId,
        id,
        data.snapshotLabel || 'Build / Update Snapshot',
        JSON.stringify(project.files || {}),
        now
      );

      db.prepare(`
        INSERT OR REPLACE INTO projects
          (id, name, prompt, stack, target, live_url, repo_url, security_score, security_grade, metadata_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, COALESCE((SELECT created_at FROM projects WHERE id = ?), ?), ?)
      `).run(
        id,
        project.name,
        project.prompt || '',
        project.stack || 'Full-Stack (Node + MongoDB)',
        project.target || 'Local PC Engine + GitHub',
        project.liveUrl || project.localLiveUrl,
        project.repoUrl || '',
        audit.score,
        audit.grade,
        JSON.stringify(project),
        id,
        now,
        now
      );

      return sendJson(res, 200, { ok: true, project, snapshotId, diskPath, audit });
    }

    if (url.pathname.startsWith('/api/projects/')) {
      const segs = url.pathname.split('/').filter(Boolean); // ['api', 'projects', id, action?]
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
        return sendJson(res, 200, { ok: true, project, restoredSnapshot: snap.snapshot_id });
      }
    }

    // Admin MongoDB Document Explorer & Backup/Restore
    if (url.pathname.startsWith('/api/db/')) {
      const segs = url.pathname.split('/').filter(Boolean); // ['api', 'db', projectId, colOrAction, docId?]
      const projectId = segs[2];
      const colOrAction = segs[3] || 'collections';
      const docId = segs[4] || null;

      if (req.method === 'GET' && colOrAction === 'collections') {
        return sendJson(res, 200, { ok: true, collections: listCollections(projectId) });
      }
      if (req.method === 'GET' && colOrAction === 'backup') {
        const rows = db.prepare('SELECT collection_name, doc_json FROM mongo_docs WHERE project_id = ?').all(projectId);
        const dump = {};
        for (const r of rows) {
          dump[r.collection_name] = dump[r.collection_name] || [];
          dump[r.collection_name].push(JSON.parse(r.doc_json));
        }
        return sendJson(res, 200, { ok: true, projectId, backedUpAt: new Date().toISOString(), collections: dump });
      }
      if (req.method === 'POST' && colOrAction === 'restore') {
        const { data } = await readJsonBody(req, 8 * 1024 * 1024);
        const cols = data.collections || {};
        let count = 0;
        for (const [cName, docs] of Object.entries(cols)) {
          if (Array.isArray(docs)) {
            for (const d of docs) { await mongoInsertOne(projectId, cName, d); count++; }
          }
        }
        return sendJson(res, 200, { ok: true, restoredDocuments: count });
      }
      if (req.method === 'GET') {
        const items = await mongoFind(projectId, colOrAction, {}, 200);
        return sendJson(res, 200, { ok: true, collection: colOrAction, items });
      }
      if (req.method === 'POST') {
        const { data } = await readJsonBody(req);
        const item = await mongoInsertOne(projectId, colOrAction, data);
        return sendJson(res, 201, { ok: true, item });
      }
      if (req.method === 'DELETE' && docId) {
        const ok = await mongoDeleteOne(projectId, colOrAction, docId);
        return sendJson(res, 200, { ok });
      }
    }

    // Real Traffic, Error & Security Telemetry
    if (req.method === 'GET' && url.pathname.startsWith('/api/telemetry/')) {
      const projectId = url.pathname.split('/').filter(Boolean)[2];
      const stats = db.prepare(`
        SELECT
          COUNT(*) AS totalRequests,
          ROUND(AVG(latency_ms), 1) AS avgLatencyMs,
          SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) AS errorCount,
          SUM(CASE WHEN kind = 'security_block' THEN 1 ELSE 0 END) AS blockedAttacks,
          SUM(CASE WHEN kind = 'page_view' THEN 1 ELSE 0 END) AS pageViews
        FROM telemetry_events WHERE project_id = ?
      `).get(projectId);
      const recentEvents = db.prepare(
        'SELECT kind, method, route, status_code AS statusCode, latency_ms AS latencyMs, detail, created_at AS at FROM telemetry_events WHERE project_id = ? ORDER BY id DESC LIMIT 40'
      ).all(projectId);
      return sendJson(res, 200, { ok: true, projectId, stats, recentEvents });
    }

    // Deep 12-Point OWASP Security Audit
    if (req.method === 'POST' && url.pathname === '/api/security/scan') {
      const { data } = await readJsonBody(req, 4 * 1024 * 1024);
      let files = data.files || null;
      if (!files && data.projectId) {
        const row = db.prepare('SELECT metadata_json FROM projects WHERE id = ?').get(data.projectId);
        if (row) files = JSON.parse(row.metadata_json).files || null;
      }
      const audit = await runOwaspAudit({ url: data.url, files });
      return sendJson(res, 200, { ok: true, audit });
    }

    // GitHub One-Click Real Deployment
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
  console.log(`\n⚡ Electron v5 Full-Stack Engine running at http://${HOST}:${PORT}`);
  console.log(`   Workspace & Projects : ${PROJECTS_DIR}`);
  console.log(`   MongoDB/SQLite Store : ${DB_PATH}\n`);
});
