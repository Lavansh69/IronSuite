#!/bin/sh
set -eu
umask 077
fail() {
    printf '%s\n' "IronSuite: $*" >&2
    if [ -n "${DISPLAY:-}" ] && command -v zenity >/dev/null 2>&1; then
        zenity --error --title=IronSuite --text="$*" || :
    fi
    exit 1
}
base=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd)
jar="$base/target/ironsuite-2.1.0.jar"
if [ "$base" = /usr/bin ]; then
    jar=/usr/share/ironsuite/ironsuite.jar
elif [ -f "$base/ironsuite.jar" ]; then
    jar="$base/ironsuite.jar"
fi
java_cmd=java
if [ -n "${JAVA_HOME:-}" ]; then java_cmd="$JAVA_HOME/bin/java"; fi
command -v "$java_cmd" >/dev/null 2>&1 || fail "Install a desktop Java runtime with sudo apt install default-jre or check JAVA_HOME."
version=$("$java_cmd" -XshowSettings:properties -version 2>&1 | awk '$1 == "java.specification.version" {print $3; exit}')
case "$version" in ''|*[!0-9]*) fail "Java 17 or newer is required." ;; esac
[ "$version" -ge 17 ] || fail "Java 17 or newer is required. Found $version."
if [ ! -f "$jar" ] && [ -f "$base/pom.xml" ]; then
    command -v mvn >/dev/null 2>&1 || fail "Building from source needs Maven and a JDK. For a prebuilt app use the release archive."
    (cd "$base" && mvn package -DskipTests) || fail "Maven build failed."
fi
[ -r "$jar" ] || fail "Missing application JAR. Extract the complete archive or reinstall IronSuite."
if [ "${1:-}" = --check ]; then
    "$java_cmd" --list-modules | grep -q '^java.desktop@' || fail "Missing Java desktop module."
    printf 'IronSuite launcher OK. Java %s. JAR %s\n' "$version" "$jar"
    exit 0
fi
[ -n "${DISPLAY:-}" ] || fail "Start IronSuite inside a graphical desktop session with X11 or XWayland."
exec "$java_cmd" -Xmx2g -jar "$jar" "$@"
