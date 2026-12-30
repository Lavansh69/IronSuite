param([string]$JdkHome=$env:JAVA_HOME)
$ErrorActionPreference='Stop'
Set-Location -LiteralPath $PSScriptRoot
if (!$JdkHome -and (Test-Path 'tools\jdk-17.0.2')) {$JdkHome="$PWD\tools\jdk-17.0.2"}
$packager=Join-Path $JdkHome 'bin\jpackage.exe'
if (!(Test-Path $packager)) {throw 'Set JAVA_HOME to a Windows x64 JDK 17 installation.'}
$version='2.1.0'
$name="ironsuite-$version.jar"
if (!(Test-Path "target\$name")) {throw 'Build the JAR first with mvn clean package -DskipTests.'}
$stage=New-Item -ItemType Directory -Path "$env:TEMP\win-$([Guid]::NewGuid().ToString('N').Substring(0,8))"
$inputDir=New-Item -ItemType Directory -Path "$stage\input"
Copy-Item "target\$name" $inputDir
& $packager --type app-image --name IronSuite --app-version $version --dest "$stage\out" --input "$inputDir" --main-jar $name --main-class com.ironsuite.IronSuiteApp --icon "$PWD\branding\IronSuite.ico" --java-options '-Xmx2g' --add-modules 'java.se,jdk.crypto.ec,jdk.unsupported,jdk.charsets,jdk.localedata,jdk.zipfs,jdk.security.auth,jdk.naming.dns,jdk.net'
if ($LASTEXITCODE) {throw 'jpackage failed'}
Copy-Item 'Create Desktop Shortcut.vbs','WINDOWS.txt' "$stage\out\IronSuite"
$dist=New-Item -ItemType Directory -Force -Path 'dist'
$zip="$dist\IronSuite-$version-Windows-x64.zip"
& tar.exe -a -cf "$zip" -C "$stage\out" IronSuite
if ($LASTEXITCODE) {throw 'Zip failed'}
(Get-FileHash $zip).Hash + "  " + [IO.Path]::GetFileName($zip) | Set-Content "$zip.sha256" -Encoding ascii
Write-Output "Extract the ZIP to run IronSuite.exe"
Write-Output "Release archive: $zip"
