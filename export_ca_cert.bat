@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "PATH=%CD%\tools\jdk-17.0.2\bin;%PATH%"
java -cp "target\ironsuite-2.1.0.jar" com.ironsuite.ExportCA
pause
