// SPDX-License-Identifier: MIT
// The account key, kept on the phone behind a PIN: a PinVault key file followed by the sealed key.
#ifndef BWPIN_H
#define BWPIN_H

#include "BwCrypto.h"

namespace bw {

const size_t PinMinLength = 6;

// False on failure (no random numbers, unusable key).
bool pinSeal(const std::string &pin, unsigned iterations, const SymKey &userKey, std::string *file);

enum PinResult { PinOk, PinWrong, PinUnusable };
// Slow on purpose; run it on a worker thread. PinUnusable: a damaged file, no PIN will open it.
PinResult pinOpen(const std::string &file, const std::string &pin, SymKey *userKey);

} // namespace bw

#endif
