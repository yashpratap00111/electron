# Electron

AI automation app by **Yash Pratap** — builds websites from a prompt, deploys them
(GitHub Pages by default, Azure/AWS for backend + database), and manages traffic,
errors, monitoring, security and configuration in one dashboard. Changes happen
through **Obsidian**, the prompt chatbot.

## Live app
https://yashpratap00111.github.io/electron/

## How updates work
This repo is the live app. Every push to `main` updates the hosted Electron
automatically via GitHub Pages — no reinstall needed on any device.

## Sign-in
Owner-only. First visit sets the owner password (stored hashed in the browser);
after that it is sign-in only. There is no create-account option.
Workspace data lives in browser storage with JSON export/import to move devices.

Made by Yash Pratap
