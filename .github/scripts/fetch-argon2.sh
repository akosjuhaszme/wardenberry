#!/bin/bash
# Fetches the Argon2 reference code (CC0 or Apache-2.0) at a pinned tag into
# app/3rdparty/argon2 and bundles its license. Safe to run more than once.
set -euo pipefail
TAG=20190702
DIR=app/3rdparty/argon2
if [ ! -f "$DIR/src/argon2.c" ]; then
  rm -rf "$DIR"
  git clone --quiet --depth 1 --branch "$TAG" https://github.com/P-H-C/phc-winner-argon2.git "$DIR"
fi
mkdir -p app/assets/licenses
cp "$DIR/LICENSE" app/assets/licenses/argon2-LICENSE.txt
