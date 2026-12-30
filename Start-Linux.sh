#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
if ! command -v java >/dev/null 2>&1; then
  echo "Install a desktop JDK 17 or newer." >&2
  exit 1
fi
exec java IronSuite.java "$@"
