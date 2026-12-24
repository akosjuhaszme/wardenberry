// SPDX-License-Identifier: MIT
#include "BwPin.h"
#include "PinVault.h"

namespace bw {

bool pinSeal(const std::string &pin, unsigned iterations, const SymKey &userKey, std::string *file)
{
    if (!userKey.valid())
        return false;
    pinvault::DataKey key;
    std::string head, blob;
    std::string plain = userKey.enc + userKey.mac;
    const bool ok = pinvault::create(pin, iterations, &key, &head) == pinvault::Ok
        && pinvault::seal(key, plain, &blob) == pinvault::Ok;
    wipe(&plain);
    if (ok)
        *file = head + blob;
    return ok;
}

PinResult pinOpen(const std::string &file, const std::string &pin, SymKey *userKey)
{
    if (file.size() != pinvault::KeyFileSize + pinvault::DataOverhead + 64)
        return PinUnusable;
    pinvault::DataKey key;
    const pinvault::Result r = pinvault::unlock(file.substr(0, pinvault::KeyFileSize), pin, &key);
    if (r != pinvault::Ok)
        return r == pinvault::WrongPin ? PinWrong : PinUnusable;
    std::string plain;
    if (pinvault::open(key, file.substr(pinvault::KeyFileSize), &plain) != pinvault::Ok || plain.size() != 64) {
        wipe(&plain);
        return PinUnusable;
    }
    userKey->enc.assign(plain, 0, 32);
    userKey->mac.assign(plain, 32, 32);
    wipe(&plain);
    return PinOk;
}

} // namespace bw
