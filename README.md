<p align="center"><img src="src/main/resources/IronSuite.png" width="112" alt="IronSuite shield"></p>

# IronSuite 2.1.0

A **Windows x64** and **Kali Linux amd64** desktop workspace for HTTP debugging, local web security testing, and reporting — built with Java 17, Swing/FlatLaf, Netty, and BouncyCastle.

> Only test systems, applications, and traffic you have explicit authorization to test.

---

## Downloads

All prebuilt packages and their SHA-256 checksums are included directly in this repository:

| Platform | File | Size | Notes |
| --- | --- | --- | --- |
| Windows x64 (Installer ZIP) | [`dist/IronSuite-2.1.0-Windows-x64.zip`](dist/IronSuite-2.1.0-Windows-x64.zip) | 85.82 MiB | Bundled Java runtime + `IronSuite.exe` + shortcut helper ([`.sha256`](dist/IronSuite-2.1.0-Windows-x64.zip.sha256)) |
| Windows x64 (Executable) | [`dist/IronSuite/IronSuite.exe`](dist/IronSuite/IronSuite.exe) | 508 KB | Use the full ZIP above so `app/` and `runtime/` stay beside the EXE |
| Kali Linux amd64 (`.deb`) | [`dist/ironsuite_2.1.0-1_amd64.deb`](dist/ironsuite_2.1.0-1_amd64.deb) | 54.93 MiB | Application menu integration (`ironsuite`) ([`.sha256`](dist/ironsuite_2.1.0-1_amd64.deb.sha256)) |
| Linux x64 (Portable) | [`dist/IronSuite-2.1.0-Linux-x64.tar.gz`](dist/IronSuite-2.1.0-Linux-x64.tar.gz) | 54.93 MiB | Extract to your home directory and run `./run.sh` ([`.sha256`](dist/IronSuite-2.1.0-Linux-x64.tar.gz.sha256)) |
| Cross-Platform Shaded JAR | [`target/ironsuite-2.1.0.jar`](target/ironsuite-2.1.0.jar) | 57.36 MiB | Requires Java 17+ (`java -jar target/ironsuite-2.1.0.jar`) |

### Verify Checksums

**Linux:**
```sh
cd dist
sha256sum -c ironsuite_2.1.0-1_amd64.deb.sha256
sha256sum -c IronSuite-2.1.0-Linux-x64.tar.gz.sha256
```

**Windows (PowerShell):**
```powershell
Get-FileHash .\dist\IronSuite-2.1.0-Windows-x64.zip -Algorithm SHA256
Get-Content .\dist\IronSuite-2.1.0-Windows-x64.zip.sha256
```

---

## Install & Run

### Kali Linux amd64

**Debian package (recommended):**
```sh
sudo apt update
sudo apt install ./dist/ironsuite_2.1.0-1_amd64.deb
ironsuite --check
```
Open **IronSuite** from the application menu or run `ironsuite` as your normal user. To uninstall: `sudo apt remove ironsuite`.

**Portable archive:**
```sh
sudo apt install default-jre
tar -xzf dist/IronSuite-2.1.0-Linux-x64.tar.gz
cd IronSuite
./run.sh --check
./run.sh
```
Linux requires a graphical **Java 17+** runtime and X11 or XWayland. `--check` verifies Java and the JAR path without launching the GUI.

### Windows x64

1. Download [`dist/IronSuite-2.1.0-Windows-x64.zip`](dist/IronSuite-2.1.0-Windows-x64.zip).
2. Right-click the ZIP, choose **Extract All**, and select a permanent folder.
3. Double-click **`IronSuite.exe`**. The matching Java runtime is bundled — keep the `app/` and `runtime/` folders beside the executable.
4. For a desktop icon, double-click **`Create Desktop Shortcut.vbs`** in the extracted folder (or right-click `IronSuite.exe` → **Show more options** → **Send to** → **Desktop (create shortcut)**).

### Run from the JAR

```sh
java -jar target/ironsuite-2.1.0.jar
```

The default HTTP proxy listener starts on **`127.0.0.1:8080`**. Launchers do not alter OS proxy settings or install trusted certificates automatically.

---

## Workspace Modules

The desktop application includes the following UI panels under `src/main/java/com/ironsuite/ui/panels/` and supporting engines under `src/main/java/com/ironsuite/core/`:

- **Core & Proxy:** Dashboard, Proxy (HTTP/HTTPS interception), WebSocket, Site Map, Scope, Logger, Organizer, Settings
- **Discovery & Analysis:** Crawler, Parameter Discovery, API Testing/Import (OpenAPI YAML/JSON & Postman), Tech Fingerprinting, Scanner (active & passive checks), Sequencer
- **Manual Testing Tools:** Repeater, Intruder, Decoder, Comparer, JWT Analyzer, GraphQL Analyzer, Request Smuggling, Race Condition, Engagement Tools (CSRF & Clickjacking PoC generators)
- **OOB, Extensions & Reporting:** Collaborator (HTTP/DNS OOB server), Extender (extension loader & trust store), AI Security Assistant, Report Generator (CVSS v3.1, CWE database, HTML/PDF reports)

For a historical read-only audit snapshot of the earlier codebase, see [`IRONSUITE_AUDIT.md`](IRONSUITE_AUDIT.md).

---

## Repository Structure

```text
IronSuite/
├── src/                    # Java source code, resources (payloads, fingerprints, scan rules), and tests
├── dist/                   # Prebuilt Windows ZIP/EXE, Kali .deb, Linux .tar.gz, and SHA-256 files
├── target/
│   └── ironsuite-2.1.0.jar # Compiled shaded JAR
├── branding/               # Application icons (.ico, .png)
├── packaging/              # Linux .desktop entry
├── IronSuite-Public/       # Standalone offline text/hex comparer edition
├── pom.xml                 # Maven build configuration (Java 17)
├── package-windows.ps1     # Windows x64 jpackage + ZIP builder
├── package-linux.py        # Kali .deb and Linux .tar.gz builder
├── run.bat / run.sh        # Platform launcher scripts
├── launch_debug.bat        # Windows debug launcher
├── export_ca_cert.bat      # Local CA certificate export helper
├── IronSuite.vbs           # Windows silent launcher
├── Create Desktop Shortcut.vbs
├── PngToIco.java           # Icon conversion utility
├── WINDOWS.txt / KALI.txt  # Platform usage notes
└── IRONSUITE_AUDIT.md      # Codebase audit map
```

### Standalone Offline Edition

[`IronSuite-Public/`](IronSuite-Public/) contains the standalone offline edition (side-by-side text/hex comparer, notes, and report export) that runs directly from `IronSuite.java` with JDK 17+ and no network features.

---

## Build & Package

Requires **JDK 17+** and **Maven** with `JAVA_HOME` configured:

```powershell
# Compile and build the shaded JAR
mvn clean package -DskipTests

# Build the Windows x64 ZIP and .sha256 in dist/
.\package-windows.ps1

# Build the Kali Linux .deb and Linux portable .tar.gz (Python 3.10+, stdlib only)
python package-linux.py
```

On Linux, run `python3 package-linux.py` after building the shaded JAR.

---

## Privacy & Security

- Local profile data, databases, logs, and CA certificates are stored outside the repository under:
  - **Windows:** `%USERPROFILE%\.ironsuite`
  - **Linux:** `~/.ironsuite`
- Each OS maintains its own profile, database, and CA certificate. Do not share private keys or open a live database from both operating systems simultaneously.
- `.gitignore` excludes CA certificates/keys (`*.crt`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`), `.env` files, databases (`*.irondb*`, `*.sqlite*`, `*.db`), logs (`*.log`), shortcuts (`*.lnk`), local backups, and IDE folders.
- Never commit private keys, API tokens, captured proxy traffic, or personal logs to a public repository.
