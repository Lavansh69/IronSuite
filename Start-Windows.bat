@echo off
setlocal
cd /d "%~dp0" || exit /b 1
java IronSuite.java %*
if errorlevel 1 (
  echo Check that a desktop JDK 17 or newer is on PATH.
  pause
  exit /b 1
)
