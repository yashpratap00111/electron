# Electron v5 — Full-Stack AI Web Platform

**Made by Yash Pratap** — Build, secure, preview, and deploy complete full-stack web applications (Frontend + Node.js API + MongoDB + OWASP Security) from a single prompt, operated by **Obsidian v5**, an autonomous tool-calling AI engineer and bug fixer.

## Live Hosted Control Plane
https://yashpratap00111.github.io/electron/

## Dual-Mode Architecture (Cloud Web + Local PC Engine)

1. **Local PC Full-Stack Engine (`node server.js` / `start-electron.cmd`):**
   - Runs natively on Windows/macOS/Linux (Node.js 22+, zero mandatory `npm install` packages).
   - **Real PC Disk Storage:** Writes complete multi-file projects (`index.html`, `styles.css`, `app.js`, `server.js`, `schema.json`, `Dockerfile`, `staticwebapp.config.json`, `.github/workflows/deploy.yml`) directly to `workspace/projects/<app-id>/`.
   - **MongoDB Document Engine + MongoDB Atlas Connector:** Built-in MongoDB-compatible document collections persisted in SQLite WAL (`workspace/data/electron.db`) with seamless live connection to **MongoDB Atlas (`mongodb+srv://...`)**.
   - **Live Full-Stack Hosting (`/live/<app-id>/`):** Hosts every generated app with PBKDF2-SHA512 + HMAC-SHA256 JWT authentication, MongoDB CRUD REST endpoints, sliding-window IP rate limiting, NoSQL/XSS payload sanitization, and OWASP headers (`CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).
   - **12-Point OWASP Security Scanner & Auto-Hardener:** Real server-side HTTP/TLS header audit + static code secret/XSS/NoSQLi analysis + one-click vulnerability patching.
   - **Cloud & CLI Connectors:** Auto-detects `gh` (GitHub), `az` (Azure), and `aws` (AWS) CLIs + AES-256-GCM Encrypted Browser Vault.

2. **Browser Standalone Mode (GitHub Pages):**
   - Runs anywhere in the browser using an **In-Browser Virtual Express + IndexedDB MongoDB Runtime**, Chrome/Edge **File System Access API (`Mount PC Folder`)**, and direct **GitHub REST API** repo creation & Pages deployment.

## Quick Start (Local PC Engine)
```bash
node server.js
# Or double-click start-electron.cmd on Windows (opens http://127.0.0.1:4747)
```
