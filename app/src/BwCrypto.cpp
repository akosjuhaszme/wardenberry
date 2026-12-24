// SPDX-License-Identifier: MIT
#include "BwCrypto.h"
#include "PinVault.h"

#include <algorithm>
#include <string.h>
#include <vector>

#include <argon2.h>
#include <mbedtls/aes.h>
#include <mbedtls/base64.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha256.h>

namespace bw {

static const unsigned char *bytes(const std::string &s) { return (const unsigned char *)s.data(); }
static const mbedtls_md_info_t *sha256() { return mbedtls_md_info_from_type(MBEDTLS_MD_SHA256); }

void wipe(std::string *s)
{
    if (!s->empty())
        mbedtls_platform_zeroize(&(*s)[0], s->size());
    s->clear();
}

void SymKey::wipe()
{
    bw::wipe(&enc);
    bw::wipe(&mac);
}

std::string base64(const std::string &in)
{
    size_t len = 0;
    std::vector<unsigned char> buf(in.size() * 4 / 3 + 8);
    if (mbedtls_base64_encode(&buf[0], buf.size(), &len, bytes(in), in.size()) != 0)
        return std::string();
    return std::string((const char *)&buf[0], len);
}

bool unbase64(const std::string &in, std::string *out)
{
    size_t len = 0;
    std::vector<unsigned char> buf(in.size() * 3 / 4 + 4);
    if (in.empty() || mbedtls_base64_decode(&buf[0], buf.size(), &len, bytes(in), in.size()) != 0)
        return false;
    out->assign((const char *)&buf[0], len);
    mbedtls_platform_zeroize(&buf[0], buf.size());
    return true;
}

std::string normalEmail(const std::string &email)
{
    const char *space = " \t\r\n";
    const size_t from = email.find_first_not_of(space);
    if (from == std::string::npos)
        return std::string();
    std::string s = email.substr(from, email.find_last_not_of(space) - from + 1);
    for (size_t i = 0; i < s.size(); ++i)
        if (s[i] >= 'A' && s[i] <= 'Z')
            s[i] = char(s[i] - 'A' + 'a');
    return s;
}

std::string checkKdf(const Kdf &k)
{
    if (k.type == KdfPbkdf2)
        return k.iterations >= 5000 && k.iterations <= 10000000 ? "" : "The server sent unsafe password settings (PBKDF2).";
    if (k.type == KdfArgon2id)
        return k.iterations >= 2 && k.iterations <= 100 && k.memoryMb >= 16 && k.memoryMb <= 1024
                && k.parallelism >= 1 && k.parallelism <= 16
            ? "" : "The server sent unsafe password settings (Argon2id).";
    return "This account uses a password method that this app does not know.";
}

bool masterKey(const std::string &password, const std::string &salt, const Kdf &kdf, std::string *key)
{
    if (!checkKdf(kdf).empty())
        return false;
    unsigned char out[32];
    bool ok;
    if (kdf.type == KdfPbkdf2) {
        ok = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, bytes(password), password.size(), bytes(salt), salt.size(),
                                           (unsigned)kdf.iterations, sizeof out, out) == 0;
    } else {
        unsigned char saltHash[32];
        ok = mbedtls_sha256(bytes(salt), salt.size(), saltHash, 0) == 0
            && argon2id_hash_raw((uint32_t)kdf.iterations, (uint32_t)kdf.memoryMb * 1024, (uint32_t)kdf.parallelism,
                                 password.data(), password.size(), saltHash, sizeof saltHash, out, sizeof out) == ARGON2_OK;
    }
    if (ok)
        key->assign((const char *)out, sizeof out);
    mbedtls_platform_zeroize(out, sizeof out);
    return ok;
}

std::string serverHash(const std::string &master, const std::string &password)
{
    unsigned char out[32];
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, bytes(master), master.size(), bytes(password), password.size(),
                                      1, sizeof out, out) != 0)
        return std::string();
    const std::string hash = base64(std::string((const char *)out, sizeof out));
    mbedtls_platform_zeroize(out, sizeof out);
    return hash;
}

static bool expand(const std::string &key, const char *info, unsigned char out[32])
{
    return mbedtls_hkdf_expand(sha256(), bytes(key), key.size(), (const unsigned char *)info, strlen(info), out, 32) == 0;
}

static bool expandTo(const std::string &key, const char *info, std::string *out)
{
    unsigned char buf[32];
    const bool ok = expand(key, info, buf);
    if (ok)
        out->assign((const char *)buf, sizeof buf);
    mbedtls_platform_zeroize(buf, sizeof buf);
    return ok;
}

// "type.part|part|part" -> type and decoded parts
static bool split(const std::string &s, int *type, std::vector<std::string> *parts)
{
    if (s.size() < 3 || s[0] < '0' || s[0] > '9' || s[1] != '.')
        return false;
    *type = s[0] - '0';
    size_t pos = 2;
    for (;;) {
        const size_t bar = s.find('|', pos);
        std::string part;
        if (!unbase64(s.substr(pos, bar == std::string::npos ? std::string::npos : bar - pos), &part))
            return false;
        parts->push_back(part);
        if (bar == std::string::npos)
            return true;
        pos = bar + 1;
    }
}

static bool aesCbc(const std::string &key, const std::string &iv, const std::string &data, std::string *plain)
{
    if (key.size() != 32 || iv.size() != 16 || data.empty() || data.size() % 16 != 0)
        return false;
    std::vector<unsigned char> out(data.size());
    unsigned char ivCopy[16];
    memcpy(ivCopy, iv.data(), 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool ok = mbedtls_aes_setkey_dec(&aes, bytes(key), 256) == 0
        && mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, data.size(), ivCopy, bytes(data), &out[0]) == 0;
    mbedtls_aes_free(&aes);
    const size_t pad = ok ? out[out.size() - 1] : 0;
    ok = ok && pad >= 1 && pad <= 16;
    for (size_t i = 0; ok && i < pad; ++i)
        ok = out[out.size() - 1 - i] == pad;
    if (ok)
        plain->assign((const char *)&out[0], out.size() - pad);
    mbedtls_platform_zeroize(&out[0], out.size());
    return ok;
}

bool decrypt(const std::string &encString, const SymKey &key, std::string *plain)
{
    int type = 0;
    std::vector<std::string> p;
    if (!key.valid() || !split(encString, &type, &p) || type != 2 || p.size() != 3 || p[2].size() != 32)
        return false;
    const std::string signedPart = p[0] + p[1];
    unsigned char mac[32];
    if (mbedtls_md_hmac(sha256(), bytes(key.mac), key.mac.size(), bytes(signedPart), signedPart.size(), mac) != 0
        || mbedtls_ct_memcmp(mac, p[2].data(), 32) != 0)
        return false;
    return aesCbc(key.enc, p[0], p[1], plain);
}

std::string encrypt(const std::string &plain, const SymKey &key)
{
    unsigned char iv[16], ivCopy[16], mac[32];
    if (!key.valid() || !pinvault::randomBytes(iv, sizeof iv))
        return std::string();
    memcpy(ivCopy, iv, sizeof iv);
    const size_t pad = 16 - plain.size() % 16;
    std::string in = plain + std::string(pad, char(pad));
    std::vector<unsigned char> data(in.size());
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    bool ok = mbedtls_aes_setkey_enc(&aes, bytes(key.enc), 256) == 0
        && mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, in.size(), ivCopy, bytes(in), &data[0]) == 0;
    mbedtls_aes_free(&aes);
    wipe(&in);
    const std::string ivText((const char *)iv, sizeof iv), dataText((const char *)&data[0], data.size());
    const std::string signedPart = ivText + dataText;
    ok = ok && mbedtls_md_hmac(sha256(), bytes(key.mac), key.mac.size(), bytes(signedPart), signedPart.size(), mac) == 0;
    if (!ok)
        return std::string();
    const std::string out = "2." + base64(ivText) + "|" + base64(dataText) + "|" + base64(std::string((const char *)mac, sizeof mac));
    // Read it back: a value that cannot be opened again must never reach the server.
    std::string check;
    ok = decrypt(out, key, &check) && check == plain;
    wipe(&check);
    return ok ? out : std::string();
}

std::string checksum(const std::string &text)
{
    unsigned char hash[32];
    if (mbedtls_sha256(bytes(text), text.size(), hash, 0) != 0)
        return std::string();
    return base64(std::string((const char *)hash, sizeof hash));
}

static bool randomBelow(size_t n, size_t *out)
{
    unsigned char b;
    do {
        if (!pinvault::randomBytes(&b, 1))
            return false;
    } while (b >= 256 - 256 % n); // no bias
    *out = b % n;
    return true;
}

std::string generatePassword(size_t length, bool symbols)
{
    static const char *const kinds[] = { "abcdefghijkmnopqrstuvwxyz", "ABCDEFGHJKLMNPQRSTUVWXYZ", "23456789", "!@#$%^&*" };
    const size_t kindCount = symbols ? 4 : 3;
    if (length < kindCount)
        return std::string();
    std::string all, out;
    size_t n = 0;
    for (size_t i = 0; i < kindCount; ++i) {
        all += kinds[i];
        if (!randomBelow(strlen(kinds[i]), &n))
            return std::string();
        out += kinds[i][n];
    }
    while (out.size() < length) {
        if (!randomBelow(all.size(), &n))
            return std::string();
        out += all[n];
    }
    for (size_t i = out.size() - 1; i > 0; --i) {
        if (!randomBelow(i + 1, &n))
            return std::string();
        std::swap(out[i], out[n]);
    }
    return out;
}

static bool toKey(std::string *raw, SymKey *out)
{
    const bool ok = raw->size() == 64;
    if (ok) {
        out->enc = raw->substr(0, 32);
        out->mac = raw->substr(32);
    }
    wipe(raw);
    return ok;
}

bool unwrapKey(const std::string &encString, const SymKey &key, SymKey *out)
{
    std::string raw;
    return decrypt(encString, key, &raw) && toKey(&raw, out);
}

bool unwrapUserKey(const std::string &master, const std::string &wrapped, SymKey *userKey)
{
    if (master.size() != 32)
        return false;
    if (wrapped.compare(0, 2, "0.") == 0) {
        // Very old accounts: the key itself is wrapped without a MAC.
        int type = 0;
        std::vector<std::string> p;
        std::string raw;
        return split(wrapped, &type, &p) && p.size() == 2 && aesCbc(master, p[0], p[1], &raw) && toKey(&raw, userKey);
    }
    SymKey stretched;
    return expandTo(master, "enc", &stretched.enc) && expandTo(master, "mac", &stretched.mac)
        && unwrapKey(wrapped, stretched, userKey);
}

bool unwrapOrgKey(const std::string &encString, const std::string &privateKey, SymKey *out)
{
    int type = 0;
    std::vector<std::string> p;
    if (!split(encString, &type, &p) || type < 3 || type > 6 || p.empty())
        return false;
    const mbedtls_md_type_t md = (type == 3 || type == 5) ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_SHA1;

    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context rng;
    mbedtls_pk_context pk;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&rng);
    mbedtls_pk_init(&pk);
    unsigned char buf[MBEDTLS_MPI_MAX_SIZE];
    size_t len = 0;
    std::string raw;
    if (mbedtls_ctr_drbg_seed(&rng, mbedtls_entropy_func, &entropy, 0, 0) == 0
        && mbedtls_pk_parse_key(&pk, bytes(privateKey), privateKey.size(), 0, 0, mbedtls_ctr_drbg_random, &rng) == 0
        && mbedtls_pk_get_type(&pk) == MBEDTLS_PK_RSA) {
        mbedtls_rsa_context *rsa = mbedtls_pk_rsa(pk);
        if (p[0].size() == mbedtls_rsa_get_len(rsa) && mbedtls_rsa_set_padding(rsa, MBEDTLS_RSA_PKCS_V21, md) == 0
            && mbedtls_rsa_rsaes_oaep_decrypt(rsa, mbedtls_ctr_drbg_random, &rng, 0, 0, &len, bytes(p[0]), buf, sizeof buf) == 0)
            raw.assign((const char *)buf, len);
    }
    mbedtls_platform_zeroize(buf, sizeof buf);
    mbedtls_pk_free(&pk);
    mbedtls_ctr_drbg_free(&rng);
    mbedtls_entropy_free(&entropy);
    return toKey(&raw, out);
}

bool localKey(const SymKey &userKey, unsigned char out[32])
{
    return userKey.valid() && expand(userKey.enc, "wardenberry-local-files", out);
}

} // namespace bw
