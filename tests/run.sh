#!/bin/bash
# Host tests for the plain C++ core. Needs no phone and no server.
set -euo pipefail
cd "$(dirname "$0")/.."
bash .github/scripts/fetch-mbedtls.sh >/dev/null
bash .github/scripts/fetch-argon2.sh >/dev/null
M=app/3rdparty/mbedtls
A=app/3rdparty/argon2
mkdir -p build/tests
sources=$(ls $M/library/*.c $A/src/{argon2,core,encoding,ref,thread}.c $A/src/blake2/blake2b.c)
export M A
printf '%s\n' $sources | xargs -P "$(nproc)" -I{} bash -c '
    o=build/tests/$(basename "$1" .c).o
    [ -f "$o" ] || cc -std=gnu99 -O2 -I$M/include -I$M/library -I$A/include -c "$1" -o "$o"' _ {}
objs=$(for c in $sources; do echo "build/tests/$(basename "$c" .c).o"; done)
c++ -std=c++11 -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover -Iapp/src -I$M/include -I$A/include \
    tests/core_test.cpp app/src/{Json,BwCrypto,BwPin,BwVault,BwApi,PinVault,TlsHttp}.cpp $objs -lpthread -o build/tests/core_test
build/tests/core_test tests/fixture.json

# What a feedback e-mail hides from the log
g++ -std=c++11 -Wall -Wextra -Werror -Wno-format-extra-args tests/test_logscrub.cpp app/src/LogScrub.cpp -o "build/tests/logscrub"
"build/tests/logscrub"
