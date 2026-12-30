@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if exist "tools\jdk-17.0.2\bin\java.exe" set "JAVA_HOME=%CD%\tools\jdk-17.0.2"
set "PATH=%JAVA_HOME%\bin;%CD%\tools\apache-maven-3.9.6\bin;%PATH%"
if not exist "target\ironsuite-2.1.0.jar" (
  call mvn package -DskipTests
  if errorlevel 1 exit /b 1
)
java -Xmx2g -jar "target\ironsuite-2.1.0.jar" %*
exit /b %errorlevel%
