@echo off
rem Double-click to scan your network. The dashboard opens in your browser when done.
cd /d "%~dp0"
python lan_scanner.py %*
pause
