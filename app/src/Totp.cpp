// SPDX-License-Identifier: MIT
#include "Totp.h"

#include <mbedtls/md.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int b32val(char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a';
    if (c >= '2' && c <= '7')
        return c - '2' + 26;
    return -1;
}

bool base32Decode(const std::string &in, std::string *out)
{
    out->clear();
    unsigned int buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < in.size(); ++i) {
        const char c = in[i];
        if (c == ' ' || c == '-' || c == '=' || c == '\t')
            continue;
        const int v = b32val(c);
        if (v < 0) {
            out->clear();
            return false;
        }
        buffer = (buffer << 5) | unsigned(v);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out->push_back(char((buffer >> bits) & 0xff));
        }
    }
    return !out->empty();
}

std::string base32Encode(const std::string &in)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string out;
    unsigned int buffer = 0;
    int bits = 0;
    for (size_t i = 0; i < in.size(); ++i) {
        buffer = (buffer << 8) | (unsigned char)in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(alphabet[(buffer >> bits) & 31]);
        }
    }
    if (bits > 0)
        out.push_back(alphabet[(buffer << (5 - bits)) & 31]);
    return out;
}

std::string hotp(const std::string &key, uint64_t counter, int digits, TotpAlgo algo)
{
    const mbedtls_md_type_t type = algo == TotpSha256 ? MBEDTLS_MD_SHA256
                                 : algo == TotpSha512 ? MBEDTLS_MD_SHA512 : MBEDTLS_MD_SHA1;
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(type);
    if (!info || digits < 6 || digits > 8)
        return std::string();
    unsigned char msg[8];
    for (int i = 7; i >= 0; --i) {
        msg[i] = (unsigned char)(counter & 0xff);
        counter >>= 8;
    }
    unsigned char mac[64];
    if (mbedtls_md_hmac(info, (const unsigned char *)key.data(), key.size(), msg, sizeof msg, mac) != 0)
        return std::string();
    const int len = mbedtls_md_get_size(info);
    const int offset = mac[len - 1] & 0x0f;
    const uint32_t bin = (uint32_t(mac[offset] & 0x7f) << 24) | (uint32_t(mac[offset + 1]) << 16)
                       | (uint32_t(mac[offset + 2]) << 8) | uint32_t(mac[offset + 3]);
    uint32_t mod = 1;
    for (int i = 0; i < digits; ++i)
        mod *= 10;
    char buf[16];
    snprintf(buf, sizeof buf, "%0*u", digits, unsigned(bin % mod));
    // Wipe the MAC from the stack.
    volatile unsigned char *p = mac;
    for (size_t i = 0; i < sizeof mac; ++i)
        p[i] = 0;
    return std::string(buf);
}

std::string totp(const TotpAccount &a, int64_t now)
{
    if (a.period <= 0 || now < 0)
        return std::string();
    return hotp(a.secret, uint64_t(now / a.period), a.digits, a.algo);
}

static std::string urlDecode(const std::string &s)
{
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            char hex[3] = { s[i + 1], s[i + 2], 0 };
            char *end = 0;
            const long v = strtol(hex, &end, 16);
            if (end == hex + 2) {
                out.push_back(char(v));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i] == '+' ? ' ' : s[i]);
    }
    return out;
}

static bool startsWithNoCase(const std::string &s, const char *prefix)
{
    const size_t n = strlen(prefix);
    if (s.size() < n)
        return false;
    for (size_t i = 0; i < n; ++i) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z')
            c = char(c - 'A' + 'a');
        if (c != prefix[i])
            return false;
    }
    return true;
}

std::string parseOtpauth(const std::string &uri, TotpAccount *out)
{
    TotpAccount a;
    if (startsWithNoCase(uri, "otpauth://hotp/"))
        return "Counter-based (HOTP) codes are not supported, only time-based (TOTP).";
    if (!startsWithNoCase(uri, "otpauth://totp/"))
        return "This is not a two-step verification code (otpauth://totp/...).";
    const std::string rest = uri.substr(15);
    const size_t q = rest.find('?');
    std::string label = urlDecode(rest.substr(0, q));
    const size_t colon = label.find(':');
    if (colon != std::string::npos) {
        a.issuer = label.substr(0, colon);
        label = label.substr(colon + 1);
        while (!label.empty() && label[0] == ' ')
            label.erase(0, 1);
    }
    a.label = label;
    bool haveSecret = false;
    if (q != std::string::npos) {
        const std::string query = rest.substr(q + 1);
        size_t start = 0;
        while (start <= query.size()) {
            size_t amp = query.find('&', start);
            if (amp == std::string::npos)
                amp = query.size();
            const std::string pair = query.substr(start, amp - start);
            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                std::string key = pair.substr(0, eq);
                for (size_t i = 0; i < key.size(); ++i)
                    if (key[i] >= 'A' && key[i] <= 'Z')
                        key[i] = char(key[i] - 'A' + 'a');
                const std::string value = urlDecode(pair.substr(eq + 1));
                if (key == "secret") {
                    if (!base32Decode(value, &a.secret))
                        return "The secret key is not valid base32.";
                    haveSecret = true;
                } else if (key == "issuer") {
                    a.issuer = value;
                } else if (key == "digits") {
                    a.digits = atoi(value.c_str());
                } else if (key == "period") {
                    a.period = atoi(value.c_str());
                } else if (key == "algorithm") {
                    if (startsWithNoCase(value, "sha256"))
                        a.algo = TotpSha256;
                    else if (startsWithNoCase(value, "sha512"))
                        a.algo = TotpSha512;
                    else if (startsWithNoCase(value, "sha1"))
                        a.algo = TotpSha1;
                    else
                        return "Unknown algorithm in the code.";
                }
            }
            start = amp + 1;
        }
    }
    if (!haveSecret)
        return "The code has no secret key.";
    if (a.digits < 6 || a.digits > 8)
        return "Only 6, 7 or 8 digit codes are supported.";
    if (a.period < 5 || a.period > 300)
        return "Unsupported code period.";
    *out = a;
    return std::string();
}
