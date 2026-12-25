// SPDX-License-Identifier: MIT
// An unlocked vault: the downloaded (encrypted) data plus the account's key. Names and user names are
// decrypted for the list; everything else only when an item is opened. Plain C++.
// Changes are never made here: request() builds what the server is asked to save, and the next
// download brings the result.
#ifndef BWVAULT_H
#define BWVAULT_H

#include "BwCrypto.h"
#include "Json.h"

#include <string>
#include <utility>
#include <vector>

namespace bw {

enum ItemType { ItemLogin = 1, ItemNote = 2, ItemCard = 3, ItemIdentity = 4, ItemSshKey = 5 };

struct Item {
    std::string id;
    int type;
    std::string name;
    std::string subtitle; // user name, card brand and last digits, ...
    std::string search;   // lower-case text to search in: name, user name, web addresses, folder
    std::string folder;
    bool favorite;
    bool reprompt;        // ask for the master password before showing it
    size_t index;         // position in the server's list
    Item() : type(0), favorite(false), reprompt(false), index(0) {}
};

struct Field {
    std::string label;
    std::string value;
    bool secret;     // shown as dots until asked for
    bool totp;       // value is a one-time code key: show the code, not the key
    bool link;       // web address
    bool withheld;   // the organization does not let this user see it
    Field() : secret(false), totp(false), link(false), withheld(false) {}
};

// What the edit page works on: a login or a note, new or existing.
struct Draft {
    std::string id;       // empty for a new item
    std::string revision; // the version it was made from
    int type;
    bool favorite;
    std::string name, username, password, totp, uri, notes; // uri: the first web address
    Draft() : type(ItemLogin), favorite(false) {}
    ~Draft() { wipe(); }
    void wipe();
};

class Vault
{
public:
    Vault() : m_skipped(0) {}
    ~Vault() { clear(); }

    // Returns "" or a text to show.
    std::string open(const std::string &syncBody, const SymKey &userKey);
    void clear();

    const std::vector<Item> &items() const { return m_items; } // sorted by name
    // Items this app could not read (newer format, or a damaged entry).
    int skipped() const { return m_skipped; }

    // All fields of an item, decrypted now.
    std::vector<Field> fields(const Item &item) const;

    // Logins and notes in the classic format, if the user may see and change them.
    bool draft(const Item &item, Draft *out) const;
    // The JSON for the server. Everything the draft does not touch goes back exactly as it came.
    // now: ISO 8601 time. Returns "" or a text to show.
    std::string request(const Draft &draft, const std::string &now, std::string *json) const;

private:
    Vault(const Vault &);
    Vault &operator=(const Vault &);

    bool itemKey(const Json &cipher, SymKey *key) const;

    Json m_json;
    SymKey m_userKey;
    std::vector<std::pair<std::string, SymKey> > m_orgKeys;
    std::vector<Item> m_items;
    int m_skipped;
};

// Lower case for searching: ASCII and the accented Latin letters.
std::string lowerText(const std::string &utf8);

// True if every word of the query is in the item's search text.
bool matches(const Item &item, const std::string &query);

// What to search for when a web page is shared with the app: the site's name without
// subdomains ("https://accounts.shop.co.uk/x" gives "shop.co.uk"), or "" if there is no address.
std::string siteOf(const std::string &sharedText);

} // namespace bw

#endif
