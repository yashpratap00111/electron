# Electron v5 — Master Technical Blueprint & User Manual

**Created by Yash Pratap**  
**Platform Type:** Full-Stack AI Web Application Builder, MongoDB Runtime, OWASP Security Engine & Multi-Cloud Deployment Control Plane

---

## 1. Vision & Problem Statement

Most AI website builders only generate fragile, static frontend HTML/CSS mockups—leaving users with **no backend server, no real database, no user authentication, and zero application security**.

**Electron v5** solves this end-to-end inside a single unified platform:
- **Prompt → Complete Full-Stack Application:** Generates responsive frontend UI + Node.js REST API server + MongoDB collections + PBKDF2/JWT authentication + deployment pipelines (`Dockerfile`, Azure config, GitHub Actions).
- **Security by Default:** Protects both Electron itself (PBKDF2 + AES-256-GCM encrypted vault) and every generated website (12-point OWASP shield, CSP/HSTS headers, rate limiting, NoSQL/XSS payload sanitization).
- **Dual-Mode Execution:** Runs seamlessly on a **Windows/macOS/Linux PC** (native disk storage + Node.js SQLite/MongoDB server on port `4747`) **and** directly in any **Web Browser** on GitHub Pages (Virtual Express runtime + IndexedDB MongoDB + File System Access API).
- **Autonomous AI Engineering (Obsidian v5):** Doesn't just chat or queue requests—actively builds apps, inspects code, patches bugs with automatic rollback snapshots, runs security audits, and deploys to GitHub.

---

## 2. Complete Technology Stack (Kya-Kya Use Hua Hai)

| Layer | Technologies & APIs Used | Implementation Files | Purpose |
| :--- | :--- | :--- | :--- |
| **UI & Bento Design System** | HTML5, CSS3 Custom Properties, Bento Grid Layout, Light/Dark Theme Engine, Stroke SVGs, `Plus Jakarta Sans` | `index.html`, `logo.js` | Modern SaaS dashboard, split-pane Studio IDE, MongoDB Explorer, Security Center & Obsidian console |
| **Cryptographic Vault** | Web Crypto API (`crypto.subtle`): `PBKDF2-SHA256` (120,000 iterations, 16-byte random salt) + `AES-256-GCM` (12-byte random IV) | `builder.js` | Owner authentication, brute-force lockout, and local encryption of GitHub, MongoDB, Azure, AWS & AI tokens |
| **Local PC Backend Server** | Node.js Built-ins: `node:http`, `node:https`, `node:fs`, `node:path`, `node:child_process`, `node:os` | `server.js`, `start-electron.cmd` | Hosts Electron on `http://127.0.0.1:4747`, writes projects to PC disk (`workspace/projects/`), and runs `/live/<app-id>/` servers |
| **Hybrid MongoDB Engine** | Node.js `node:sqlite` (`DatabaseSync` in `WAL` mode) + Dynamic `mongodb` Atlas Driver + Browser `IndexedDB` (`ElectronMongoDB_v5`) | `server.js`, `builder.js` | MongoDB-compatible document collections (`find`, `insertOne`, `updateOne`, `deleteOne`, `$eq`, `$gt`, `$in`, `$regex`, `$or`), ACID backups & Atlas cloud sync |
| **Generated App Auth & Security** | Node `node:crypto` `pbkdf2Sync` (`SHA-512`, 120,000 iter), `timingSafeEqual`, `HMAC-SHA256` JWT, `HttpOnly; SameSite=Strict` cookies | `server.js`, `builder.js` | Real user signup, login, role-based access (`admin`/`member`), sliding-window IP rate limiter (90 req/min) & NoSQL/XSS sanitizer |
| **In-Browser Virtual Server** | Browser `iframe` `srcdoc` Injection + `window.fetch` Interceptor + `window.postMessage` RPC Bridge + File System Access API | `builder.js` | Allows full-stack `/api/auth/*` and `/api/db/*` routes to run 100% live inside the browser even without a Node server |
| **Obsidian v5 AI Brain** | Multi-Provider LLM Router (Gemini, Groq, OpenRouter, OpenAI + Kilo AI Gateway, Pollinations, LLM7) + Deterministic Compiler | `obsidian.js`, `builder.js` | 5 specialist personas, live runtime telemetry injection, `[[TOOL:...]]` autonomous execution, code patching & offline resilience |
| **Cloud & CI/CD Connectors** | GitHub REST API v3 + `gh` CLI, MongoDB Atlas URI, Azure Static Web Apps (`staticwebapp.config.json` + `az` CLI), AWS (`Dockerfile` + `aws` CLI) | `server.js`, `builder.js` | One-click repository creation, multi-file git commits, automatic GitHub Pages activation & portable cloud bundles |

---

## 3. How Electron Works (Architecture & Internal Flow)

### 3.1 Dual-Mode System Flow
1. **Owner Vault & Cryptographic Lock (`Vault` in `builder.js`):**
   - Derives a non-exportable **256-bit AES-GCM `CryptoKey`** in memory using **120,000 rounds of PBKDF2-SHA256** + 16-byte random salt.
   - Protects against brute-force attempts (30-second cooldown after 5 failed tries) and encrypts every saved cloud credential with a unique 12-byte IV.
2. **Full-Stack Website Compilation (`buildFullStackWebsite` in `builder.js`):**
   - Uses an AI Principal Architect prompt (with a guaranteed offline Deterministic Full-Stack Compiler fallback) to compile `index.html`, `styles.css`, `app.js`, `server.js`, `schema.json`, `Dockerfile`, `.env.example`, `staticwebapp.config.json`, and `.github/workflows/deploy.yml`.
3. **Live Backend & MongoDB Execution (`server.js`):**
   - Immediately serves every generated project at `http://127.0.0.1:4747/live/<project-id>/` with working `/api/health`, `/api/auth/register`, `/api/auth/login`, `/api/auth/me`, and `/api/db/<collection>` endpoints.
   - Blocks `/api/db/users` dumps (`HTTP 403`) and sanitizes NoSQL `$-operators` and `<script>` XSS payloads (`HTTP 400`), recording every event into real telemetry.
4. **12-Point OWASP Security Scanner & Auto-Hardener:**
   - Audits TLS/HTTPS, `CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, leaked secrets, `eval()` sinks, DOM XSS escaping, NoSQL sanitizers, IP rate limiting, and PBKDF2/JWT auth—with one-click auto-patching.
5. **Obsidian v5 Autonomous Agent (`obsidian.js`):**
   - Injects live workspace telemetry into a multi-layer engineering system prompt and executes real `[[TOOL:...]]` actions (`build_app`, `fix_project`, `security_audit`, `check_sites`, `deploy_github`, `rollback_project`, `summary_pdf`).

---

## 4. Project File Map

- `index.html` — Bento SaaS UI shell (Light & Dark themes), 7 tabs, Studio code editor, live preview & UI controller
- `builder.js` — AES-256-GCM Vault, Engine Bridge, IndexedDB MongoDB, Full-Stack Compiler, Virtual Express Runtime, OWASP Hardener & GitHub Deployer
- `obsidian.js` — Obsidian v5 Multi-Layer Prompting Engine, 5 Specialist Modes, Tool Executor & Autonomous Code Patcher
- `server.js` — Local PC Node.js server (`http://127.0.0.1:4747`), SQLite WAL MongoDB store + Atlas connector, live app host & HTTP header scanner
- `logo.js` — Embedded brand avatar asset
- `start-electron.cmd` — One-click Windows launcher
- `package.json` — Node.js manifest (`node >= 22.5.0`, zero external dependencies required)
- `workspace/` — Auto-created runtime folder (`workspace/projects/` for generated apps; `workspace/data/electron.db` for MongoDB collections)

---

## 5. Normal User Guide — Step-by-Step Setup & Full Website Build

### Phase A: Starting Electron (1 Minute)
- **Option 1 — Local PC Mode (Recommended):** Install **Node.js v22.5+** from https://nodejs.org, open the `electron` folder, and double-click **`start-electron.cmd`** (opens `http://127.0.0.1:4747`).
- **Option 2 — Web Browser Mode:** Open `https://yashpratap00111.github.io/electron/` in Chrome/Edge (and optionally click **Mount PC Folder** to sync files to your PC).

### Phase B: First-Time Setup (2 Minutes)
1. **Set Owner Password:** Enter a password (4+ chars) on the sign-in screen and click **Initialize Encrypted Vault & Enter**.
2. **Connect Optional Accounts (`Accounts` Tab):**
   - **GitHub:** Auto-detected if `gh` CLI is logged in, or paste a GitHub Personal Access Token (`repo` scope).
   - **MongoDB:** Built-in Local MongoDB Store works automatically, or paste a `mongodb+srv://...` MongoDB Atlas URI for cloud DB.
   - **AI Brain Accelerator (Optional):** Add a free Google Gemini or Groq API key for instant unlimited builds.

### Phase C: Building, Securing & Publishing a Full-Stack Website (7 Steps)
1. **Prompt Your App (`Build & Studio` Tab):** Enter what you want in plain English/Hinglish (e.g., *"Build a clinic appointment booking website with patient login, doctor selector, booking date, and MongoDB bookings collection"*) and click **⚡ Build Full-Stack Website**.
2. **Test Live Auth & Database:** In the right-hand Live Preview, click **Sign in / Register** to create an admin account, then submit the form to add/search/delete real MongoDB records.
3. **Inspect Database (`MongoDB` Tab):** View live JSON documents across collections, insert custom records, or click **Backup JSON**.
4. **Modify or Fix Bugs with AI (`Obsidian AI` Tab):** Ask Obsidian in natural language (e.g., *"active project ka theme blue karo aur security harden karo"*). Obsidian creates a rollback snapshot, patches the code, and reloads your app.
5. **Run OWASP Security Check (`Security` Tab):** Click **Run Deep Scan** to verify your `0–100` OWASP score (`A+`), or click **⚡ Auto-Fix All Vulnerabilities** to patch any issues automatically.
6. **Deploy Live:** Click **🚀 Deploy to GitHub** in **Build & Studio** to publish a live GitHub repo + GitHub Pages site, or click **Download Bundle** (or open `workspace/projects/<app-id>/`) to deploy the Node.js + MongoDB server (`Dockerfile` / `server.js` / `staticwebapp.config.json`) to Azure, AWS, Render, or Railway.
7. **Monitor & Export PDF Reports:** Click **Check Live ↻** on **Overview** for uptime/latency checks, and click **PDF** on any row to print a client-ready Architecture & Security Summary PDF.
