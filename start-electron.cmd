@echo off
title Electron Full-Stack Engine — Made by Yash Pratap
cd /d "%~dp0"
echo Starting Electron Local PC Full-Stack Engine on http://127.0.0.1:4747 ...
start "" "http://127.0.0.1:4747"
node server.js
pause
