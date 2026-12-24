// SPDX-License-Identifier: MIT
// The few server calls this client needs: sign in, renew the session, download the vault, save an item.
// Works with the bitwarden.com / bitwarden.eu clouds and with servers people host themselves.
// Plain C++, blocking: call it from a worker thread.
#ifndef BWAPI_H
#define BWAPI_H

#include "BwCrypto.h"

#include <string>
#include <vector>

namespace bw {

struct Server {
    std::string identity; // "https://host[:port][/path]", no slash at the end
    std::string api;
};

// "bitwarden.com", "bitwarden.eu" or the address of an own server ("https://vault.example.com").
// Returns "" or a text to show. Only https is accepted.
std::string serverFor(const std::string &address, Server *out);

struct Device {
    std::string id;     // random UUID, kept for the life of the installation
    std::string caFile; // PEM roots
};

enum LoginState {
    LoginOk,
    LoginNeedsCode,       // two-step code: see providers
    LoginNeedsDeviceCode, // the server e-mailed a code because this device is new
    LoginFailed           // see error
};

enum Provider { ProviderAuthenticator = 0, ProviderEmail = 1 };

struct LoginResult {
    LoginState state;
    std::string error;
    std::vector<int> providers;
    std::string accessToken, refreshToken;
    std::string wrappedUserKey;
    LoginResult() : state(LoginFailed) {}
    bool offers(int provider) const;
};

struct Reply {
    int status;
    std::string body;
    std::string error; // "" or a text to show
    bool rejected;     // the server refused the session: sign in again
    Reply() : status(0), rejected(false) {}
};

// Password settings and salt of an account. Returns "" or a text to show.
std::string prelogin(const Server &server, const Device &device, const std::string &email, Kdf *kdf, std::string *salt);

// provider < 0: no two-step code. deviceCode: the code e-mailed for a new device.
LoginResult login(const Server &server, const Device &device, const std::string &email, const std::string &passwordHash,
                  int provider, const std::string &code, const std::string &deviceCode);

// Asks the server to e-mail the two-step code.
std::string sendEmailCode(const Server &server, const Device &device, const std::string &email, const std::string &passwordHash);

// New access token (and maybe a new refresh token) in *access / *refresh.
Reply renew(const Server &server, const Device &device, std::string *refresh, std::string *access);

// The whole vault as the server sends it (still encrypted).
Reply sync(const Server &server, const Device &device, const std::string &access);

// Creates an item (id empty) or replaces one. json: from Vault::request().
Reply saveItem(const Server &server, const Device &device, const std::string &access, const std::string &id, const std::string &json);

// Reads the answer of a sign-in request; separate for the tests.
LoginResult readLogin(int status, const std::string &body);

} // namespace bw

#endif
