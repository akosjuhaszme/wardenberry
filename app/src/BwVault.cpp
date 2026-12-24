// SPDX-License-Identifier: MIT
#include "BwVault.h"

#include <algorithm>

namespace bw {

std::string lowerText(const std::string &s)
{
    std::string out = s;
    for (size_t i = 0; i < out.size(); ++i) {
        const unsigned char c = (unsigned char)out[i];
        const unsigned char next = i + 1 < out.size() ? (unsigned char)out[i + 1] : 0;
        if (c >= 'A' && c <= 'Z')
            out[i] = char(c + 32);
        else if (c == 0xC3 && next >= 0x80 && next <= 0x9E && next != 0x97)
            out[++i] = char(next + 0x20); // U+00C0..U+00DE
        else if (c == 0xC5 && (next == 0x90 || next == 0xB0))
            out[++i] = char(next + 1); // the Hungarian double acute O and U
    }
    return out;
}

bool matches(const Item &item, const std::string &query)
{
    const std::string q = lowerText(query);
    size_t pos = 0;
    while (pos < q.size()) {
        size_t end = q.find(' ', pos);
        if (end == std::string::npos)
            end = q.size();
        if (end > pos && item.search.find(q.substr(pos, end - pos)) == std::string::npos)
            return false;
        pos = end + 1;
    }
    return true;
}

void Vault::clear()
{
    m_json.clear();
    m_userKey.wipe();
    m_orgKeys.clear(); // SymKey wipes itself
    for (size_t i = 0; i < m_items.size(); ++i) {
        wipe(&m_items[i].name);
        wipe(&m_items[i].subtitle);
        wipe(&m_items[i].search);
    }
    m_items.clear();
    m_skipped = 0;
}

bool Vault::itemKey(const Json &cipher, SymKey *key) const
{
    const std::string org = cipher.get("OrganizationId").str();
    const SymKey *outer = org.empty() ? &m_userKey : 0;
    for (size_t i = 0; !outer && i < m_orgKeys.size(); ++i)
        if (m_orgKeys[i].first == org)
            outer = &m_orgKeys[i].second;
    if (!outer)
        return false;
    const std::string own = cipher.get("Key").str();
    if (!own.empty())
        return unwrapKey(own, *outer, key);
    key->enc = outer->enc;
    key->mac = outer->mac;
    return true;
}

static std::string text(const Json &value, const SymKey &key)
{
    std::string out;
    const std::string enc = value.str();
    if (!enc.empty())
        decrypt(enc, key, &out);
    return out;
}

// Where an item's own fields are: a typed object on today's servers ("login", "card", ...), or the
// "data" text that is meant to replace it.
struct Source {
    Json data;
    const Json *common; // name, notes, fields
    const Json *typed;
};

static bool findSource(const Json &cipher, int type, Source *s)
{
    static const char *const names[] = { "", "Login", "SecureNote", "Card", "Identity", "SshKey" };
    s->common = &cipher;
    s->typed = &cipher.get(names[type]);
    if (!cipher.get("Name").str().empty() && (s->typed->isObject() || type == ItemNote))
        return true;
    if (!s->data.parse(cipher.get("Data").str()) || !s->data.get("format_version").isNull())
        return false;
    s->common = &s->data;
    s->typed = &s->data;
    return true;
}

static std::string cardSubtitle(const Json &card, const SymKey &key)
{
    std::string s = text(card.get("Brand"), key);
    std::string number = text(card.get("Number"), key);
    if (number.size() >= 4) {
        if (!s.empty())
            s += ", ";
        s += "*" + number.substr(number.size() - 4);
    }
    wipe(&number);
    return s;
}

static std::string join(const std::string &a, const std::string &b)
{
    return a.empty() ? b : b.empty() ? a : a + " " + b;
}

static bool byName(const Item &a, const Item &b)
{
    const std::string x = lowerText(a.name), y = lowerText(b.name);
    return x != y ? x < y : a.subtitle < b.subtitle;
}

std::string Vault::open(const std::string &syncBody, const SymKey &userKey)
{
    clear();
    if (!m_json.parse(syncBody) || !m_json.get("Ciphers").isArray()) {
        m_json.clear();
        return "The downloaded vault cannot be read.";
    }
    m_userKey.enc = userKey.enc;
    m_userKey.mac = userKey.mac;

    const Json &profile = m_json.get("Profile");
    std::string privateKey;
    const std::string wrappedPrivate = profile.get("PrivateKey").str();
    const Json &orgs = profile.get("Organizations");
    if (orgs.size() > 0 && !wrappedPrivate.empty() && decrypt(wrappedPrivate, m_userKey, &privateKey)) {
        for (size_t i = 0; i < orgs.size(); ++i) {
            std::pair<std::string, SymKey> entry;
            entry.first = orgs.at(i).get("Id").str();
            if (unwrapOrgKey(orgs.at(i).get("Key").str(), privateKey, &entry.second))
                m_orgKeys.push_back(entry);
        }
    }
    wipe(&privateKey);

    std::vector<std::pair<std::string, std::string> > folders;
    const Json &f = m_json.get("Folders");
    for (size_t i = 0; i < f.size(); ++i)
        folders.push_back(std::make_pair(f.at(i).get("Id").str(), text(f.at(i).get("Name"), m_userKey)));

    const Json &ciphers = m_json.get("Ciphers");
    for (size_t i = 0; i < ciphers.size(); ++i) {
        const Json &c = ciphers.at(i);
        if (!c.get("DeletedDate").isNull())
            continue; // in the trash
        Item item;
        item.index = i;
        item.id = c.get("Id").str();
        item.type = c.get("Type").integer(0);
        SymKey key;
        Source s;
        if (item.type < ItemLogin || item.type > ItemSshKey || !itemKey(c, &key) || !findSource(c, item.type, &s)
            || !decrypt(s.common->get("Name").str(), key, &item.name)) {
            ++m_skipped;
            continue;
        }
        item.favorite = c.get("Favorite").boolean(false);
        item.reprompt = c.get("Reprompt").integer(0) != 0;
        const std::string folderId = c.get("FolderId").str();
        for (size_t k = 0; !folderId.empty() && k < folders.size(); ++k)
            if (folders[k].first == folderId)
                item.folder = folders[k].second;
        std::string more;
        if (item.type == ItemLogin) {
            item.subtitle = text(s.typed->get("Username"), key);
            const Json &uris = s.typed->get("Uris");
            for (size_t k = 0; k < uris.size(); ++k)
                more += " " + text(uris.at(k).get("Uri"), key);
        } else if (item.type == ItemCard) {
            item.subtitle = cardSubtitle(*s.typed, key);
        } else if (item.type == ItemIdentity) {
            item.subtitle = join(text(s.typed->get("FirstName"), key), text(s.typed->get("LastName"), key));
        }
        item.search = lowerText(item.name + " " + item.subtitle + " " + item.folder + more);
        m_items.push_back(item);
    }
    std::sort(m_items.begin(), m_items.end(), byName);
    return "";
}

static void put(std::vector<Field> *out, const std::string &label, const std::string &value, bool secret)
{
    if (value.empty())
        return;
    Field f;
    f.label = label;
    f.value = value;
    f.secret = secret;
    out->push_back(f);
}

std::vector<Field> Vault::fields(const Item &item) const
{
    std::vector<Field> out;
    const Json &c = m_json.get("Ciphers").at(item.index);
    SymKey key;
    Source s;
    if (c.get("Id").str() != item.id || !itemKey(c, &key) || !findSource(c, item.type, &s))
        return out;
    const Json &t = *s.typed;
    const bool mayView = c.get("ViewPassword").boolean(true);

    if (item.type == ItemLogin) {
        put(&out, "User name", text(t.get("Username"), key), false);
        const size_t before = out.size();
        put(&out, "Password", text(t.get("Password"), key), true);
        if (!mayView && out.size() > before) {
            wipe(&out.back().value);
            out.back().withheld = true;
        }
        const std::string totp = text(t.get("Totp"), key);
        if (!totp.empty() && mayView) {
            put(&out, "One-time code", totp, true);
            out.back().totp = true;
        }
        const Json &uris = t.get("Uris");
        for (size_t i = 0; i < uris.size(); ++i) {
            const size_t n = out.size();
            put(&out, "Web address", text(uris.at(i).get("Uri"), key), false);
            if (out.size() > n)
                out.back().link = true;
        }
    } else if (item.type == ItemCard) {
        put(&out, "Name on card", text(t.get("CardholderName"), key), false);
        put(&out, "Brand", text(t.get("Brand"), key), false);
        put(&out, "Number", text(t.get("Number"), key), true);
        const std::string month = text(t.get("ExpMonth"), key), year = text(t.get("ExpYear"), key);
        put(&out, "Expires", month.empty() || year.empty() ? month + year : month + "/" + year, false);
        put(&out, "Security code", text(t.get("Code"), key), true);
    } else if (item.type == ItemIdentity) {
        static const struct { const char *key, *label; bool secret; } rows[] = {
            { "Title", "Title", false }, { "FirstName", "First name", false }, { "MiddleName", "Middle name", false },
            { "LastName", "Last name", false }, { "Username", "User name", false }, { "Company", "Company", false },
            { "Ssn", "Social security number", true }, { "PassportNumber", "Passport number", true },
            { "LicenseNumber", "Licence number", true }, { "Email", "E-mail", false }, { "Phone", "Phone", false },
            { "Address1", "Address", false }, { "Address2", "Address 2", false }, { "Address3", "Address 3", false },
            { "City", "City", false }, { "State", "State", false }, { "PostalCode", "Postal code", false },
            { "Country", "Country", false }
        };
        for (size_t i = 0; i < sizeof rows / sizeof rows[0]; ++i)
            put(&out, rows[i].label, text(t.get(rows[i].key), key), rows[i].secret);
    } else if (item.type == ItemSshKey) {
        put(&out, "Public key", text(t.get("PublicKey"), key), false);
        put(&out, "Fingerprint", text(t.get("KeyFingerprint"), key), false);
        if (mayView)
            put(&out, "Private key", text(t.get("PrivateKey"), key), true);
    }

    const Json &custom = s.common->get("Fields");
    for (size_t i = 0; i < custom.size(); ++i) {
        const int type = custom.at(i).get("Type").integer(0);
        if (type == 3 || (type == 1 && !mayView))
            continue; // linked fields only point at the ones above
        const std::string label = text(custom.at(i).get("Name"), key);
        std::string value = text(custom.at(i).get("Value"), key);
        if (type == 2)
            value = value == "true" ? "Yes" : "No";
        put(&out, label.empty() ? "Field" : label, value, type == 1);
    }
    put(&out, "Notes", text(s.common->get("Notes"), key), false);
    put(&out, "Folder", item.folder, false);
    return out;
}

} // namespace bw
