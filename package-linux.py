"""Build Debian and portable x64 Linux packages from the shaded JAR, on any OS."""
import gzip
import hashlib
import io
from pathlib import Path
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
VERSION = "2.1.0"
JAR = ROOT / "target" / f"ironsuite-{VERSION}.jar"


def tar_gz(files):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, compresslevel=3) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            directories = set()
            for name, (data, mode) in files.items():
                parts = name.split("/")
                for n in range(1, len(parts)):
                    folder = "/".join(parts[:n])
                    if folder not in directories:
                        entry = tarfile.TarInfo("./" + folder)
                        entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                        tar.addfile(entry)
                        directories.add(folder)
                entry = tarfile.TarInfo("./" + name)
                entry.size, entry.mode = len(data), mode
                tar.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def deb(control, payload):
    out = io.BytesIO()
    out.write(b"!<arch>\n")
    for name, data in [("debian-binary", b"2.0\n"), ("control.tar.gz", control),
                       ("data.tar.gz", payload)]:
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}" + chr(96) + "\n"
        assert len(header) == 60
        out.write(header.encode("ascii"))
        out.write(data)
        if len(data) % 2:
            out.write(b"\n")
    return out.getvalue()


def save(name, data):
    path = DIST / name
    path.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    (DIST / (name + ".sha256")).write_bytes(f"{digest}  {name}\n".encode("ascii"))
    print(path, len(data))


def main():
    DIST.mkdir(exist_ok=True)
    with zipfile.ZipFile(JAR) as archive:
        for item in ["IronSuite.png", "com/ironsuite/IronSuiteApp.class",
                     "org/sqlite/native/Linux/x86_64/libsqlitejdbc.so"]:
            archive.getinfo(item)
        logo = archive.read("IronSuite.png")
    launcher = (ROOT / "run.sh").read_text(encoding="utf-8").encode()
    desktop = (ROOT / "packaging/ironsuite.desktop").read_text(encoding="utf-8").encode()
    jar = JAR.read_bytes()
    notes = (ROOT / "KALI.txt").read_text(encoding="utf-8").encode()
    files = {
        "usr/bin/ironsuite": (launcher, 0o755),
        "usr/share/ironsuite/ironsuite.jar": (jar, 0o644),
        "usr/share/applications/ironsuite.desktop": (desktop, 0o644),
        "usr/share/pixmaps/ironsuite.png": (logo, 0o644),
        "usr/share/doc/ironsuite/README": (notes, 0o644),
    }
    total = sum((len(blob) + 1023) // 1024 for blob, _ in files.values())
    control = f"""Package: ironsuite
Version: {VERSION}-1
Architecture: amd64
Section: utils
Priority: optional
Maintainer: IronSuite Project <maintainer@ironsuite.invalid>
Installed-Size: {total}
Depends: default-jre (>= 2:1.17) | java17-runtime
Description: IronSuite desktop workspace
 Graphical workspace for HTTP debugging and local test reports.
""".encode()
    indexes = "".join(hashlib.md5(data, usedforsecurity=False).hexdigest() + "  " + name + "\n"
                      for name, (data, _) in files.items()).encode()
    metadata = tar_gz({"control": (control, 0o644), "md5sums": (indexes, 0o644)})
    save(f"ironsuite_{VERSION}-1_amd64.deb", deb(metadata, tar_gz(files)))
    save(f"IronSuite-{VERSION}-Linux-x64.tar.gz", tar_gz({
        "IronSuite/run.sh": (launcher, 0o755),
        "IronSuite/ironsuite.jar": (jar, 0o644),
        "IronSuite/IronSuite.png": (logo, 0o644),
        "IronSuite/KALI.txt": (notes, 0o644),
    }))


if __name__ == "__main__":
    main()

