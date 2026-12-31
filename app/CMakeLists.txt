# SPDX-License-Identifier: MIT
# WardenBerry (unofficial read-only client for Bitwarden vaults).
# Built in CI with ghcr.io/xiazy/blackberry10-toolchain (bb10-build, BB10_CONFIGURATION=Device-CMake).
cmake_minimum_required(VERSION 3.20)
project(wardenberry LANGUAGES C CXX)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/arm/o.le-v7-g")
include(BB10Qt4)

# Mbed TLS (Apache-2.0), fetched by .github/scripts/fetch-mbedtls.sh into 3rdparty/mbedtls (pinned tag).
# BB10's system TLS cannot talk to many current servers; this gives TLS 1.2 + 1.3 and the vault's crypto.
set(MBEDTLS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/mbedtls")
if(NOT EXISTS "${MBEDTLS_DIR}/library/ssl_tls.c")
    message(FATAL_ERROR "Mbed TLS missing: run .github/scripts/fetch-mbedtls.sh")
endif()
file(GLOB MBEDTLS_SOURCES "${MBEDTLS_DIR}/library/*.c")
add_library(mbedtls_bundled STATIC ${MBEDTLS_SOURCES})
target_include_directories(mbedtls_bundled PUBLIC "${MBEDTLS_DIR}/include" PRIVATE "${MBEDTLS_DIR}/library")

# Argon2 reference code (CC0 or Apache-2.0), fetched by .github/scripts/fetch-argon2.sh (pinned tag).
set(ARGON2_DIR "${CMAKE_CURRENT_SOURCE_DIR}/3rdparty/argon2")
if(NOT EXISTS "${ARGON2_DIR}/src/argon2.c")
    message(FATAL_ERROR "Argon2 missing: run .github/scripts/fetch-argon2.sh")
endif()
add_library(argon2_bundled STATIC
    ${ARGON2_DIR}/src/argon2.c ${ARGON2_DIR}/src/core.c ${ARGON2_DIR}/src/encoding.c
    ${ARGON2_DIR}/src/ref.c ${ARGON2_DIR}/src/thread.c ${ARGON2_DIR}/src/blake2/blake2b.c)
target_include_directories(argon2_bundled PUBLIC "${ARGON2_DIR}/include")
# These run for seconds when the vault is unlocked: optimise them in every configuration.
target_compile_options(argon2_bundled PRIVATE -O3)
target_compile_options(mbedtls_bundled PRIVATE -O2)

qt4_wrap_cpp(MOC_SOURCES src/VaultController.h src/Feedback.h)
add_executable(wardenberry src/main.cpp src/VaultController.cpp src/Feedback.cpp src/LogScrub.cpp src/BwApi.cpp src/BwCrypto.cpp src/BwPin.cpp src/BwVault.cpp
    src/Json.cpp src/PinVault.cpp src/TlsHttp.cpp src/Totp.cpp ${MOC_SOURCES})
target_include_directories(wardenberry PRIVATE src)
target_link_libraries(wardenberry PRIVATE mbedtls_bundled argon2_bundled
    bbcascades bbdevice bbplatform bbsystem bb QtDeclarative QtScript QtSvg QtSql QtXmlPatterns QtGui QtNetwork socket QtCore)
