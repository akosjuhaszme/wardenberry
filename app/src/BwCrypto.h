// SPDX-License-Identifier: MIT
// Bitwarden's key derivation and decryption ("encryption V1": AES-256-CBC + HMAC-SHA256, RSA-OAEP).
// Plain C++ on Mbed TLS and the Argon2 reference code.
// Checked in tests/ against the test vectors of Bitwarden's own SDK.
#ifndef BWCRYPTO_H
#define BWCRYPTO_H

#include <string>

namespace bw {

enum KdfType { KdfPbkdf2 = 0, KdfArgon2id = 1 };

struct Kdf {
    int type;
    int iterations;
    int memoryMb;     // Argon2id only
    int parallelism;  // Argon2id only
    Kdf() : type(KdfPbkdf2), iterations(0), memoryMb(0), parallelism(0) {}
};

// "" if the settings are usable, else a text to show. The lower limits keep a hostile
// server from asking for a password hash that is cheap to guess.
std::string checkKdf(const Kdf &kdf);

// A symmetric key: 32 bytes for encryption, 32 for the MAC.
struct SymKey {
    std::string enc, mac;
    bool valid() const { return enc.size() == 32 && mac.size() == 32; }
    void wipe();
    ~SymKey() { wipe(); }
};

std::string base64(const std::string &in);
bool unbase64(const std::string &in, std::string *out);
// Trimmed and lower case (ASCII), the way Bitwarden uses the address as salt.
std::string normalEmail(const std::string &email);

// The 32-byte master key. Slow on purpose; run it on a worker thread. False on failure (e.g. memory).
bool masterKey(const std::string &password, const std::string &salt, const Kdf &kdf, std::string *key);
// What the server gets instead of the password.
std::string serverHash(const std::string &masterKey, const std::string &password);
// Unwraps the account's key. False: wrong password or unsupported format.
bool unwrapUserKey(const std::string &masterKey, const std::string &wrapped, SymKey *userKey);

// "2.iv|data|mac" with a checked MAC. Types without a MAC are refused.
bool decrypt(const std::string &encString, const SymKey &key, std::string *plain);
// The other way round, with a new random IV. "" on failure.
std::string encrypt(const std::string &plain, const SymKey &key);
// SHA-256 as base64: what Bitwarden stores next to a web address to notice tampering.
std::string checksum(const std::string &text);
// Random password with at least one of each kind; no characters that look alike. "" on failure.
std::string generatePassword(size_t length, bool symbols);
// A 64-byte key wrapped with another key (per-item keys).
bool unwrapKey(const std::string &encString, const SymKey &key, SymKey *out);
// An organization's key, wrapped with the account's RSA key (types 3-6). privateKey: PKCS#8 DER.
bool unwrapOrgKey(const std::string &encString, const std::string &privateKey, SymKey *out);

// A separate 32-byte key for the files this app keeps on the phone.
bool localKey(const SymKey &userKey, unsigned char out[32]);

void wipe(std::string *s);

} // namespace bw

#endif
