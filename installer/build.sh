#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Builds dist/install-tdcpc-web-<version>.sh: the installer with the app packed in (one file).
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(python3 -c "import re;print(re.search(r\"__version__ = '([^']+)'\", open('tdcpc/__init__.py').read()).group(1))")
OUT="dist/install-tdcpc-web-$VERSION.sh"
mkdir -p dist
sed "s/@VERSION@/$VERSION/g" installer/install-head.sh > "$OUT"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime='2026-12-07 00:00Z' \
    --exclude='__pycache__' --exclude='*.pyc' \
    -cz Dockerfile docker-compose.yml requirements.txt LICENSE tdcpc | base64 -w 76 >> "$OUT"
chmod 755 "$OUT"
echo "$OUT ($(du -h "$OUT" | cut -f1))"
