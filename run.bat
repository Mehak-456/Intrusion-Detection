@echo off
title RNIDS - Real-Time Network Intrusion Detection System
cd /d "%~dp0"
powershell -ExecutionPolicy Bypass -File "%~dp0run.ps1"
pause
