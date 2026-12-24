// SPDX-License-Identifier: MIT
#include "BwApi.h"
#include "Json.h"
#include "TlsHttp.h"

#include <stdio.h>
#include <stdlib.h>

namespace bw {

// The API only issues sessions to its own list of client ids; "cli" is the one for command-line tools.
static const char *const ClientId = "cli";
static const char *const DeviceType = "25"; // "Linux CLI"
// The server refuses clients without a version. This one says which formats we can read: it is lower
// than 2026.10.1, so accounts on the new "V2" encryption get a clear message instead of a broken vault.
static const char *const ClientVersion = "2025.12.0";
static const int TimeoutMs = 30000;

bool LoginResult::offers(int provider) const
{
    for (size_t i = 0; i < providers.size(); ++i)
        if (providers[i] == provider)
            return true;
    return false;
}

std::string serverFor(const std::string &address, Server *out)
{
    std::string a = address;
    while (!a.empty() && (a[a.size() - 1] == '/' || a[a.size() - 1] == ' '))
        a.erase(a.size() - 1);
    while (!a.empty() && a[0] == ' ')
        a.erase(0, 1);
    if (a.empty())
        return "Enter the address of the server.";
    const size_t scheme = a.find("://");
    if (scheme == std::string::npos)
        a = "https://" + a;
    else if (normalEmail(a.substr(0, scheme)) != "https")
        return "Only https:// servers are supported.";
    else
        a = "https" + a.substr(scheme);
    for (size_t i = 8; i < a.size(); ++i)
        if ((unsigned char)a[i] <= ' ' || a[i] == '@' || a[i] == '?' || a[i] == '#')
            return "This is not a valid server address.";
    const size_t slash = a.find('/', 8);
    const std::string host = normalEmail(a.substr(8, slash == std::string::npos ? std::string::npos : slash - 8));
    if (host.empty() || host[0] == ':' || host[host.size() - 1] == ':')
        return "This is not a valid server address.";
    const char *clouds[] = { "bitwarden.com", "bitwarden.eu" };
    for (int i = 0; i < 2; ++i) {
        const std::string c = clouds[i];
        if (host == c || host == "vault." + c) {
            out->identity = "https://identity." + c;
            out->api = "https://api." + c;
            return "";
        }
    }
    a = "https://" + host + (slash == std::string::npos ? std::string() : a.substr(slash));
    out->identity = a + "/identity";
    out->api = a + "/api";
    return "";
}

static std::string formEncode(const std::string &s)
{
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = (unsigned char)s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
            out += char(c);
        } else {
            char buf[4];
            snprintf(buf, sizeof buf, "%%%02X", c);
            out += buf;
        }
    }
    return out;
}

static void add(std::string *form, const char *name, const std::string &value)
{
    if (!form->empty())
        *form += '&';
    *form += std::string(name) + "=" + formEncode(value);
}

static TlsHttpResult request(const Device &device, const char *method, const std::string &url, const char *contentType,
                             const std::string &body, const std::string &access)
{
    const size_t slash = url.find('/', 8);
    const std::string host = url.substr(8, slash - 8);
    std::vector<std::string> h;
    h.push_back("Accept: application/json");
    h.push_back("User-Agent: WardenBerry");
    h.push_back(std::string("Device-Type: ") + DeviceType);
    h.push_back("Device-Identifier: " + device.id);
    h.push_back(std::string("Bitwarden-Client-Name: ") + ClientId);
    h.push_back(std::string("Bitwarden-Client-Version: ") + ClientVersion);
    if (contentType)
        h.push_back(std::string("Content-Type: ") + contentType);
    if (!access.empty())
        h.push_back("Authorization: Bearer " + access);
    return tlsHttpRequest(method, host, "", url.substr(slash), h, body, device.caFile, "", "", "", TimeoutMs);
}

// The server's own words, if it sent any.
static std::string serverMessage(const Json &j)
{
    std::string s = j.get("ErrorModel").get("Message").str();
    if (s.empty()) {
        // { "message": "The model state is invalid.", "validationErrors": { "field": ["text"] } }
        const Json &v = j.get("ValidationErrors");
        if (v.size() > 0)
            s = v.at(0).at(0).str();
    }
    if (s.empty())
        s = j.get("Message").str();
    if (s.empty())
        s = j.get("error_description").str();
    if (s.empty())
        s = j.get("error").str();
    return s.substr(0, 300);
}

static std::string failure(int status, const std::string &body, const std::string &error)
{
    if (!error.empty())
        return "Could not reach the server: " + error;
    Json j;
    if (j.parse(body)) {
        const std::string s = serverMessage(j);
        if (!s.empty())
            return s;
    }
    if (status == 429)
        return "Too many attempts. Wait a minute, then try again.";
    char buf[64];
    snprintf(buf, sizeof buf, "The server answered with error %d.", status);
    return buf;
}

static std::string failure(const TlsHttpResult &r) { return failure(r.status, r.body, r.error); }

std::string prelogin(const Server &server, const Device &device, const std::string &email, Kdf *kdf, std::string *salt)
{
    const std::string body = "{\"email\":" + Json::quote(email) + "}";
    TlsHttpResult r = request(device, "POST", server.identity + "/accounts/prelogin/password", "application/json", body, "");
    if (r.error.empty() && (r.status == 404 || r.status == 405)) // older servers
        r = request(device, "POST", server.identity + "/accounts/prelogin", "application/json", body, "");
    if (!r.error.empty() || r.status != 200)
        return failure(r);
    Json j;
    if (!j.parse(r.body) || !j.isObject())
        return "The answer does not look like a Bitwarden server. Check the address.";
    const Json &k = j.get("KdfSettings");
    if (k.isObject()) {
        kdf->type = k.get("KdfType").integer(-1);
        kdf->iterations = k.get("Iterations").integer(0);
        kdf->memoryMb = k.get("Memory").integer(0);
        kdf->parallelism = k.get("Parallelism").integer(0);
    } else {
        kdf->type = j.get("Kdf").integer(-1);
        kdf->iterations = j.get("KdfIterations").integer(0);
        kdf->memoryMb = j.get("KdfMemory").integer(0);
        kdf->parallelism = j.get("KdfParallelism").integer(0);
    }
    // Bitwarden's own apps still use the address here, whatever "salt" says.
    *salt = email;
    return checkKdf(*kdf);
}

LoginResult readLogin(int status, const std::string &body)
{
    LoginResult out;
    Json j;
    if (!j.parse(body) || !j.isObject()) {
        out.error = failure(status, "", "");
        return out;
    }
    if (status == 200) {
        out.accessToken = j.get("access_token").str();
        out.refreshToken = j.get("refresh_token").str();
        out.wrappedUserKey = j.get("Key").str();
        if (out.wrappedUserKey.empty())
            out.wrappedUserKey = j.get("UserDecryptionOptions").get("MasterPasswordUnlock").get("MasterKeyEncryptedUserKey").str();
        if (out.accessToken.empty())
            out.error = "The server's answer has no session in it.";
        else if (out.wrappedUserKey.empty())
            out.error = "This account has no master password (single sign-on). It cannot be opened here.";
        else
            out.state = LoginOk;
        return out;
    }
    const Json &two = j.get("TwoFactorProviders2");
    if (two.isObject() && two.size() > 0) {
        for (size_t i = 0; i < two.size(); ++i)
            out.providers.push_back(atoi(two.keyAt(i).c_str()));
        if (out.offers(ProviderAuthenticator) || out.offers(ProviderEmail))
            out.state = LoginNeedsCode;
        else
            out.error = "Two-step login works here with an authenticator app or e-mail, but this account uses only other methods.";
        return out;
    }
    const std::string message = serverMessage(j);
    if (normalEmail(message) == "new device verification required") {
        out.state = LoginNeedsDeviceCode;
        return out;
    }
    out.error = message.empty() ? "The server refused the sign-in." : message;
    return out;
}

LoginResult login(const Server &server, const Device &device, const std::string &email, const std::string &passwordHash,
                  int provider, const std::string &code, const std::string &deviceCode)
{
    std::string form;
    add(&form, "grant_type", "password");
    add(&form, "username", email);
    add(&form, "password", passwordHash);
    add(&form, "scope", "api offline_access");
    add(&form, "client_id", ClientId);
    add(&form, "deviceType", DeviceType);
    add(&form, "deviceIdentifier", device.id);
    add(&form, "deviceName", "WardenBerry (BlackBerry 10)");
    if (provider >= 0) {
        char p[12];
        snprintf(p, sizeof p, "%d", provider);
        add(&form, "twoFactorToken", code);
        add(&form, "twoFactorProvider", p);
        add(&form, "twoFactorRemember", "0");
    }
    if (!deviceCode.empty())
        add(&form, "newDeviceOtp", deviceCode);
    const TlsHttpResult r = request(device, "POST", server.identity + "/connect/token",
                                    "application/x-www-form-urlencoded; charset=utf-8", form, "");
    wipe(&form);
    if (!r.error.empty()) {
        LoginResult out;
        out.error = failure(r);
        return out;
    }
    return readLogin(r.status, r.body);
}

std::string sendEmailCode(const Server &server, const Device &device, const std::string &email, const std::string &passwordHash)
{
    const std::string body = "{\"email\":" + Json::quote(email) + ",\"masterPasswordHash\":" + Json::quote(passwordHash)
        + ",\"deviceIdentifier\":" + Json::quote(device.id) + ",\"authRequestId\":\"\"}";
    const TlsHttpResult r = request(device, "POST", server.api + "/two-factor/send-email-login", "application/json", body, "");
    return r.error.empty() && r.status >= 200 && r.status < 300 ? std::string() : failure(r);
}

static const char *const SessionEnded = "The session has ended. Sign in again to sync.";

Reply renew(const Server &server, const Device &device, std::string *refresh, std::string *access)
{
    std::string form;
    add(&form, "grant_type", "refresh_token");
    add(&form, "client_id", ClientId);
    add(&form, "refresh_token", *refresh);
    const TlsHttpResult r = request(device, "POST", server.identity + "/connect/token",
                                    "application/x-www-form-urlencoded; charset=utf-8", form, "");
    wipe(&form);
    Reply out;
    out.status = r.status;
    Json j;
    if (r.error.empty() && r.status == 200 && j.parse(r.body) && !j.get("access_token").str().empty()) {
        *access = j.get("access_token").str();
        if (!j.get("refresh_token").str().empty())
            *refresh = j.get("refresh_token").str();
        return out;
    }
    out.rejected = r.error.empty() && (r.status == 400 || r.status == 401);
    out.error = out.rejected ? std::string(SessionEnded) : failure(r);
    return out;
}

Reply sync(const Server &server, const Device &device, const std::string &access)
{
    TlsHttpResult r = request(device, "GET", server.api + "/sync?excludeDomains=true", 0, "", access);
    Reply out;
    out.status = r.status;
    if (r.error.empty() && r.status == 200) {
        out.body.swap(r.body);
        return out;
    }
    out.rejected = r.error.empty() && r.status == 401;
    out.error = out.rejected ? std::string(SessionEnded) : failure(r);
    return out;
}

Reply saveItem(const Server &server, const Device &device, const std::string &access, const std::string &id, const std::string &json)
{
    Reply out;
    for (size_t i = 0; i < id.size(); ++i)
        if (!((id[i] >= '0' && id[i] <= '9') || (id[i] >= 'a' && id[i] <= 'z') || (id[i] >= 'A' && id[i] <= 'Z') || id[i] == '-')) {
            out.error = "This item has an unknown kind of id.";
            return out;
        }
    const TlsHttpResult r = request(device, id.empty() ? "POST" : "PUT", server.api + "/ciphers" + (id.empty() ? "" : "/" + id),
                                    "application/json; charset=utf-8", json, access);
    out.status = r.status;
    if (r.error.empty() && r.status == 200)
        return out;
    out.rejected = r.error.empty() && r.status == 401;
    if (out.rejected)
        out.error = SessionEnded;
    else if (!r.error.empty())
        out.error = "The connection broke, so it is not certain that this was saved. Cancel, sync and check before you try again. (" + r.error + ")";
    else
        out.error = "Not saved. " + failure(r);
    return out;
}

} // namespace bw
