<p align="center"><img src="src/main/resources/IronSuite.png" width="112" alt="IronSuite shield"></p>

# IronSuite

A Windows x64 and Kali Linux amd64 desktop workspace for HTTP debugging, local testing and reporting.

## Install on Kali Linux amd64

Download the Debian package from Releases. In the download folder run

~~~sh
sudo apt update
sudo apt install ./ironsuite_2.1.0-1_amd64.deb
ironsuite --check
~~~

Open **IronSuite** from the application menu or run **ironsuite** in a terminal as your regular user. To uninstall, run **sudo apt remove ironsuite**.

For a portable installation choose the Linux archive instead. Extract it inside your home directory and run

~~~sh
sudo apt install default-jre
tar -xzf IronSuite-2.1.0-Linux-x64.tar.gz
cd IronSuite
./run.sh --check
./run.sh
~~~

Linux requires a graphical Java 17+ runtime and X11 or XWayland. The launcher check verifies Java and the JAR path. It does not open the GUI. The Windows ZIP bundles Java.

Each OS uses its own user profile, database and certificate. Do not share private keys or open a live database from both operating systems.

## Run on Windows x64

1. Open **Releases** and download the Windows x64 ZIP attached to the release.
2. Use **Extract All** and choose a permanent folder.
3. Double-click **IronSuite.exe**. The matching Java runtime is included. Keep the app and runtime folders beside the executable.
4. For a desktop icon, double-click **Create Desktop Shortcut.vbs** in the extracted folder. Alternatively, right-click the EXE and choose **Show more options > Send to > Desktop (create shortcut)**.

The listener starts on 127.0.0.1 port 8080 by default. The launcher does not change the Windows proxy or install certificates. Local history and certificates stay in the current user's .ironsuite folder. Only test systems you have permission to test.

## Build a Windows release

Use a maintained Windows x64 JDK 17 and Maven with JAVA_HOME set to the JDK folder. From the project folder, run the following commands in PowerShell.

~~~powershell
mvn clean package -DskipTests
.\package-windows.ps1
~~~

The packaging script includes only the application JAR, runtime, icon, instructions and shortcut helper. Attach the ZIP and matching .sha256 from dist to a GitHub Release. GitHub's automatic source archive does not include the executable. Check dependency licenses and notices before public distribution.

## Build Linux packages on Windows or Linux

After building the shaded JAR, run **python3 package-linux.py** on Linux or **python package-linux.py** on Windows with Python 3.10 or newer. No third-party Python packages are required. Upload the .deb and .tar.gz with their SHA-256 files from dist to the same release as the Windows ZIP. Review the maintainer contact and licensing before publishing.
