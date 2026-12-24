// SPDX-License-Identifier: MIT
// One-time codes: HOTP (RFC 4226) and TOTP (RFC 6238). Plain C++ so the host
// tests can check it against the RFC test vectors.
#ifndef TOTP_H
#define TOTP_H

#include <stdint.h>
#include <string>

enum TotpAlgo { TotpSha1 = 0, TotpSha256 = 1, TotpSha512 = 2 };

struct TotpAccount {
    std::string issuer;
    std::string label;
    std::string secret;   // raw key bytes (decoded from base32)
    int digits;           // 6..8
    int period;           // seconds, usually 30
    TotpAlgo algo;
    TotpAccount() : digits(6), period(30), algo(TotpSha1) {}
};

// Base32 (RFC 4648) without padding requirements; spaces, dashes and case are
// ignored. Returns false on an invalid character or an empty result.
bool base32Decode(const std::string &in, std::string *out);
std::string base32Encode(const std::string &in);

// The code for a counter, zero-padded to `digits`.
std::string hotp(const std::string &key, uint64_t counter, int digits, TotpAlgo algo);
// The code at Unix time `now` (seconds).
std::string totp(const TotpAccount &a, int64_t now);

// Parses otpauth://totp/Issuer:label?secret=...&issuer=...&digits=..&period=..&algorithm=..
// Returns "" on success or a short English error text.
std::string parseOtpauth(const std::string &uri, TotpAccount *out);

#endif
