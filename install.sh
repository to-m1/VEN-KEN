#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
BINDIR="${BINDIR:-$PREFIX/bin}"
MANDIR="$PREFIX/share/man/man1"

if [[ -e "$BINDIR/uninstall" ]] && ! grep -q '^# ven-uninstaller$' "$BINDIR/uninstall"; then
	printf 'Refusing to replace existing command: %s/uninstall\n' "$BINDIR" >&2
	exit 1
fi

install -d "$BINDIR"
install -d "$MANDIR"
install -m 755 "$SCRIPT_DIR/ven" "$BINDIR/ven"
install -m 755 "$SCRIPT_DIR/ven.py" "$BINDIR/ven.py"
install -m 755 "$SCRIPT_DIR/ken" "$BINDIR/ken"
install -m 755 "$SCRIPT_DIR/kenconsole" "$BINDIR/kenconsole"
install -m 644 "$SCRIPT_DIR/ken.py" "$BINDIR/ken.py"
install -m 644 "$SCRIPT_DIR/KEN_VERSION" "$BINDIR/KEN_VERSION"
install -m 644 "$SCRIPT_DIR/VERSION" "$BINDIR/VERSION"
install -m 755 "$SCRIPT_DIR/uninstall" "$BINDIR/uninstall"
install -m 644 "$SCRIPT_DIR/man/ken.1" "$MANDIR/ken.1"
install -m 644 "$SCRIPT_DIR/man/ven.1" "$MANDIR/ven.1"

if command -v mandb >/dev/null 2>&1; then
	mandb -q "$PREFIX/share/man" || true
fi

printf 'Installed ven and KEN to %s\n' "$BINDIR"
printf 'Run: ven --help | ken --help | kenconsole\n'
printf 'Manuals: man ven | man ken\n'