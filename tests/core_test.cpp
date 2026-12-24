// SPDX-License-Identifier: MIT
// Host tests for the plain C++ core: JSON, key derivation, decryption, vault reading, sign-in answers.
#include "BwApi.h"
#include "BwCrypto.h"
#include "BwPin.h"
#include "BwVault.h"
#include "Json.h"

#include <fstream>
#include <iostream>
#include <sstream>

static int failures = 0;
#define CHECK(cond) \
    do { if (!(cond)) { std::cerr << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; ++failures; } } while (0)

using namespace bw;

static void testJson()
{
    Json j;
    CHECK(j.parse(" {\"A\": [1, -2.5e1, true, null, \"x\\n\\u0151\\ud83d\\ude00\"], \"b\": {}} "));
    CHECK(j.get("a").size() == 5);
    CHECK(j.get("a").at(1).integer(0) == -25);
    CHECK(j.get("A").at(4).str() == "x\n\xC5\x91\xF0\x9F\x98\x80");
    CHECK(j.get("B").isObject());
    CHECK(j.get("missing").get("deeper").isNull());
    const char *bad[] = { "", "{", "[1,]", "{\"a\"}", "[1] x", "\"abc", "nul", "{\"a\":1,}", "\"\\u12\"", "-", "[1 2]" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i)
        CHECK(!j.parse(bad[i]));
    CHECK(!j.parse(std::string(100000, '[')));
    CHECK(j.parse(Json::quote("a\"\\\n\x01z")) && j.str() == "a\"\\\n\x01z");
}

// Vectors from github.com/bitwarden/sdk-internal, crates/bitwarden-crypto (master_key.rs, kdf.rs).
static void testKeys()
{
    Kdf k;
    std::string key;
    k.type = KdfPbkdf2;
    k.iterations = 100000;
    CHECK(masterKey("asdfasdf", normalEmail(" TEST@bitwarden.com"), k, &key));
    CHECK(serverHash(key, "asdfasdf") == "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=");
    k.type = KdfArgon2id;
    k.iterations = 4;
    k.memoryMb = 32;
    k.parallelism = 2;
    CHECK(masterKey("asdfasdf", "test_salt", k, &key));
    CHECK(serverHash(key, "asdfasdf") == "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=");
    k.memoryMb = 8;
    CHECK(!checkKdf(k).empty() && !masterKey("a", "b", k, &key));
    k = Kdf();
    k.iterations = 4999;
    CHECK(!checkKdf(k).empty());

    // An old account whose key is wrapped without a MAC.
    k.iterations = 600000;
    SymKey user;
    CHECK(masterKey("asdfasdfasdf", "legacy@bitwarden.com", k, &key));
    CHECK(unwrapUserKey(key, "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQW"
                             "mS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI=", &user));
    const unsigned char enc[] = { 12, 95, 151, 203, 37, 4, 236, 67 }, mac[] = { 186, 215, 234, 137, 24, 169, 227, 29 };
    CHECK(user.valid() && user.enc.compare(0, 8, (const char *)enc, 8) == 0 && user.mac.compare(0, 8, (const char *)mac, 8) == 0);
}

static const Field *find(const std::vector<Field> &f, const std::string &label)
{
    for (size_t i = 0; i < f.size(); ++i)
        if (f[i].label == label)
            return &f[i];
    return 0;
}

static const Item *item(const Vault &v, const std::string &id)
{
    for (size_t i = 0; i < v.items().size(); ++i)
        if (v.items()[i].id == id)
            return &v.items()[i];
    return 0;
}

static std::string value(const Vault &v, const std::string &id, const std::string &label)
{
    const Item *i = item(v, id);
    const std::vector<Field> f = i ? v.fields(*i) : std::vector<Field>();
    const Field *x = find(f, label);
    return x ? x->value : "(none)";
}

static void testVault(const char *path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string all = ss.str();
    Json j;
    CHECK(j.parse(all));
    const std::string sync = all.substr(all.find("\"sync\": ") + 8);
    const std::string body = sync.substr(0, sync.rfind('}'));

    Kdf k;
    k.iterations = j.get("iterations").integer(0);
    const std::string password = j.get("password").str(), wrapped = j.get("wrappedUserKey").str();
    std::string key;
    SymKey user;
    CHECK(masterKey(password, j.get("email").str(), k, &key));
    CHECK(serverHash(key, password) == j.get("passwordHash").str());
    CHECK(unwrapUserKey(key, wrapped, &user));
    std::string wrong;
    SymKey none;
    CHECK(masterKey(password + "x", j.get("email").str(), k, &wrong));
    CHECK(!unwrapUserKey(wrong, wrapped, &none) && !none.valid());

    Vault v;
    CHECK(v.open(body, user) == "");
    CHECK(v.items().size() == 7);
    CHECK(v.skipped() == 2); // the newer format and the organization without a key
    CHECK(!item(v, "6"));
    CHECK(v.items()[v.items().size() - 1].id == "1"); // sorted by name; accents after z
    const Item *first = item(v, "1");
    CHECK(first && first->favorite && first->folder == "Bank" && first->subtitle == "akos");
    CHECK(first && matches(*first, "\xC3\xA1RUH\xC3\x81Z shop.example") && matches(*first, "bank") && matches(*first, " "));
    CHECK(first && !matches(*first, "akos nothere"));
    CHECK(value(v, "1", "Password") == "p\xC5\x91ss w\xC3\xB6rd");
    CHECK(value(v, "1", "Notes") == "line 1\nline \"2\"");
    CHECK(value(v, "1", "Hidden") == "v2" && value(v, "1", "Flag") == "Yes" && value(v, "1", "Linked") == "(none)");
    CHECK(first && find(v.fields(*first), "One-time code")->totp && find(v.fields(*first), "Hidden")->secret);
    CHECK(value(v, "2", "Password") == "own-key-password");
    CHECK(item(v, "2") && item(v, "2")->reprompt);
    CHECK(value(v, "3", "User name") == "team");
    CHECK(value(v, "3", "Password") == "" && value(v, "3", "One-time code") == "(none)");
    CHECK(item(v, "4") && item(v, "4")->subtitle == "Visa, *1111");
    CHECK(value(v, "4", "Expires") == "4/2030");
    CHECK(value(v, "5", "Notes") == "secret note");
    CHECK(value(v, "7", "Password") == "data-password");
    CHECK(item(v, "10") && item(v, "10")->subtitle == "\xC3\x81kos Teszt");

    // One changed character must fail the MAC check, not give a wrong text.
    const std::string name = j.get("sync").get("ciphers").at(0).get("name").str();
    std::string plain, broken = name;
    const size_t at = name.find('|') + 3;
    broken[at] = broken[at] == 'A' ? 'B' : 'A';
    CHECK(decrypt(name, user, &plain) && !decrypt(broken, user, &plain));
    CHECK(!decrypt("0.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==", user, &plain));
    CHECK(!decrypt("", user, &plain) && !decrypt("2.", user, &plain) && !decrypt("7.AAAA", user, &plain));
    v.clear();
    CHECK(v.items().empty());
    CHECK(!v.open("{\"error\":1}", user).empty());
}

static void testApi()
{
    Server s;
    CHECK(serverFor("bitwarden.eu", &s) == "" && s.identity == "https://identity.bitwarden.eu" && s.api == "https://api.bitwarden.eu");
    CHECK(serverFor("https://vault.bitwarden.com/", &s) == "" && s.api == "https://api.bitwarden.com");
    CHECK(serverFor(" Vault.Example.com:8443/Bw/ ", &s) == "" && s.identity == "https://vault.example.com:8443/Bw/identity");
    CHECK(serverFor("http://example.com", &s) != "" && serverFor("", &s) != "" && serverFor("https://", &s) != "");
    CHECK(serverFor("https://a@b.com", &s) != "" && serverFor("a b", &s) != "");

    LoginResult r = readLogin(200, "{\"access_token\":\"a\",\"refresh_token\":\"r\",\"Key\":\"2.x\"}");
    CHECK(r.state == LoginOk && r.accessToken == "a" && r.refreshToken == "r" && r.wrappedUserKey == "2.x");
    r = readLogin(200, "{\"access_token\":\"a\",\"UserDecryptionOptions\":{\"MasterPasswordUnlock\":{\"MasterKeyEncryptedUserKey\":\"2.y\"}}}");
    CHECK(r.state == LoginOk && r.wrappedUserKey == "2.y");
    r = readLogin(400, "{\"error\":\"invalid_grant\",\"error_description\":\"Two factor required.\",\"TwoFactorProviders\":[\"0\",\"1\"],"
                       "\"TwoFactorProviders2\":{\"0\":null,\"1\":{\"Email\":\"t***@example.com\"}}}");
    CHECK(r.state == LoginNeedsCode && r.offers(ProviderAuthenticator) && r.offers(ProviderEmail));
    r = readLogin(400, "{\"error\":\"invalid_grant\",\"TwoFactorProviders2\":{\"7\":{}}}");
    CHECK(r.state == LoginFailed && !r.error.empty());
    r = readLogin(400, "{\"error\":\"device_error\",\"error_description\":\"New device verification required\","
                       "\"ErrorModel\":{\"Message\":\"new device verification required\",\"Object\":\"error\"}}");
    CHECK(r.state == LoginNeedsDeviceCode);
    r = readLogin(400, "{\"error\":\"invalid_grant\",\"ErrorModel\":{\"Message\":\"Username or password is incorrect. Try again.\"}}");
    CHECK(r.state == LoginFailed && r.error == "Username or password is incorrect. Try again.");
    r = readLogin(502, "<html>");
    CHECK(r.state == LoginFailed && r.error == "The server answered with error 502.");
}

static void testPin()
{
    SymKey key, out;
    key.enc = std::string(32, 'e');
    key.mac = std::string(31, 'm') + '\0';
    std::string file;
    CHECK(pinSeal("123456", 1000, key, &file));
    CHECK(file.find(std::string(8, 'e')) == std::string::npos);
    CHECK(pinOpen(file, "123457", &out) == PinWrong && !out.valid());
    CHECK(pinOpen(file, "123456", &out) == PinOk && out.enc == key.enc && out.mac == key.mac);
    std::string damaged = file;
    damaged[damaged.size() - 1] ^= 1;
    CHECK(pinOpen(damaged, "123456", &out) == PinUnusable);
    CHECK(pinOpen(file.substr(0, 50), "123456", &out) == PinUnusable && pinOpen("", "123456", &out) == PinUnusable);
    CHECK(!pinSeal("123456", 1000, SymKey(), &file));
}

int main(int argc, char **argv)
{
    testJson();
    testKeys();
    testVault(argc > 1 ? argv[1] : "tests/fixture.json");
    testApi();
    testPin();
    std::cout << (failures ? "FAILED\n" : "core tests ok\n");
    return failures ? 1 : 0;
}
