<p align="center"><img src="IronSuite.png" width="108" alt="IronSuite shield"></p>

# IronSuite · Offline edition

Compare two pieces of text, explain the changes in your own notes, and save a plain-text report. The same Java source runs on Windows and Kali Linux.

This repository contains a standalone edition adapted from IronSuite's desktop comparer. It includes the comparison workspace, session notes and report export. The full network testing suite and its installers are outside this edition.

## Quick start

1. On this repository page, select **Code → Download ZIP** and extract the entire ZIP.
2. Install a desktop **JDK 17 or newer** for your operating system. A JDK includes the compiler needed to run the Java source file.
3. Choose the instructions below. Keep the launcher, Java source and logo in the same directory.

### Windows

Install a Windows x64 JDK such as [Eclipse Temurin](https://adoptium.net/temurin/releases/) and make sure Java is on PATH. Open a new terminal and run `java -version` to check. Double-click **Start-Windows.bat** in the extracted folder.

To create a shortcut, right-click the launcher and choose **Show more options → Send to → Desktop (create shortcut)**. Keep the original folder in place.

### Kali Linux

Open a terminal in the extracted folder from a graphical desktop session. Install the desktop JDK if needed.

```sh
sudo apt update
sudo apt install default-jdk
java -version
sh Start-Linux.sh
```

Run IronSuite as your normal user. To launch the script directly, run `chmod +x Start-Linux.sh` once and then `./Start-Linux.sh`.

## Compare your first two texts

Paste this into **Original** and **Revised** respectively.

| Original | Revised |
| --- | --- |
| Project Iris | Project Iris |
| Status draft | Status ready |

1. Choose **Lines** and click **Compare**. The unchanged project name stays unmarked. The old status starts with `[-]` and its replacement starts with `[+]`.
2. Select **16-byte hex** and click **Compare** to inspect UTF-8 representations. Each row starts with a hexadecimal offset. This mode converts the pasted text to UTF-8, so it cannot recover the original encoding of a file.
3. Open **Notes** and enter a reason for the change. Switching tabs keeps notes in memory.
4. Select **Save report**, choose a folder and confirm the filename. IronSuite recalculates the comparison and saves it with the notes as UTF-8 text.

Rows are compared by position. Inserting a line can mark subsequent rows as changed. The workspace does not automatically save inputs or reopen a previous session.

## Privacy

The application runs locally. It does not require a login, network connection, proxy configuration or certificate. Reports include unchanged lines, changed text and notes. Review the entire report before sharing it. See [SECURITY.md](SECURITY.md).

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Java command missing | Install the desktop JDK and reopen your terminal. |
| No compiler or unsupported source | Check that both `java -version` and `javac -version` report 17 or newer. |
| No window on Linux | Open a terminal in a graphical desktop session with X11 or XWayland. |
| Missing file or icon | Extract all files together and launch from the extracted directory. |
| The output looks stale | Click **Compare** after editing the inputs or changing the mode. |

For a terminal-only check, run `java IronSuite.java --check` in the project folder. It validates the comparison logic without opening a window. The Java check has run on Windows. Native Kali desktop testing is pending.
