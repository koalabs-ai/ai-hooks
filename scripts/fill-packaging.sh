#!/usr/bin/env bash
# Put a published release's version and sha256 values into packaging/ (Homebrew, AUR, Nix).
# Usage: scripts/fill-packaging.sh 0.3.0      (the release must already be on GitHub)
set -euo pipefail
cd "$(dirname "$0")/.."
V="${1:?usage: scripts/fill-packaging.sh VERSION}"
case "$V" in *[!0-9.]*) echo "bad version: $V" >&2; exit 1 ;; esac
REPO=https://github.com/koalabs-ai/ai-hooks
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "$REPO/releases/download/v$V/checksums.txt" -o "$tmp/checksums.txt"
curl -fsSL "$REPO/archive/v$V.tar.gz" -o "$tmp/src.tar.gz"
python3 -I - "$V" "$tmp" <<'EOF'
import hashlib, re, sys
v, tmp = sys.argv[1:]
sums = {name: h for h, name in (l.split() for l in open(f"{tmp}/checksums.txt"))}


def edit(path, pairs):
    s = open(path).read()
    for pattern, new in pairs:
        s, n = re.subn(pattern, lambda m: m.group(1) + new + m.group(2), s)
        if n == 0:
            sys.exit(f"{path}: nothing matches {pattern}")
    open(path, "w").write(s)


edit("packaging/homebrew/ai-hooks.rb", [(r'(version ")[^"]+(")', v), (r"(filled for v)[\d.]+( )", v)] + [
    (rf'(_{p}\.tar\.gz"\n\s+sha256 ")[0-9a-f]{{64}}(")', sums[f"ai-hooks_{v}_{p}.tar.gz"])
    for p in ("darwin_arm64", "darwin_amd64", "linux_arm64", "linux_amd64")])
src = hashlib.sha256(open(f"{tmp}/src.tar.gz", "rb").read()).hexdigest()
edit("packaging/aur/PKGBUILD", [(r"(pkgver=)[\d.]+()", v), (r"(sha256sums=\(')[0-9a-f]{64}(')", src)])
edit("packaging/nix/flake.nix", [(r'(version = ")[^"]+(")', v), (r'(main\.version=)[\d.]+()', v)])
print(f"packaging/ now points at {v}")
EOF
