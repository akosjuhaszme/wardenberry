// SPDX-License-Identifier: MIT
// Small JSON parser that can write back what it read. Plain C++ (no Qt, no exceptions), so the same code runs in the host tests.
#ifndef JSON_H
#define JSON_H

#include <string>
#include <utility>
#include <vector>

class Json
{
public:
    enum Type { Null, Bool, Number, String, Array, Object };

    Json() : m_type(Null), m_bool(false), m_number(0) {}
    ~Json() { clear(); }

    // Replaces the content. Returns false (and becomes null) on invalid JSON.
    bool parse(const std::string &text);
    void clear(); // also overwrites the strings

    Type type() const { return m_type; }
    bool isNull() const { return m_type == Null; }
    bool isObject() const { return m_type == Object; }
    bool isArray() const { return m_type == Array; }

    // Array items or object values.
    size_t size() const { return m_items.size(); }
    const Json &at(size_t i) const;
    const std::string &keyAt(size_t i) const { return m_keys[i]; }
    // Object member, ignoring upper/lower case (servers differ); a null value if absent.
    const Json &get(const char *key) const;

    // Values, or the fallback if the type does not fit.
    std::string str() const { return m_type == String ? m_string : std::string(); }
    int integer(int fallback) const;
    bool boolean(bool fallback) const { return m_type == Bool ? m_bool : fallback; }

    // As JSON text again, nothing left out.
    std::string write() const;
    // An object as JSON text with some members replaced or added: name -> JSON text. "" leaves the member out.
    typedef std::vector<std::pair<std::string, std::string> > Changes;
    std::string writeWith(const Changes &changes) const;

    // Text -> JSON string literal, with the quotes.
    static std::string quote(const std::string &s);

private:
    Json(const Json &);
    Json &operator=(const Json &);

    struct Reader {
        const char *p, *end;
        int depth;
    };
    bool read(Reader *r);
    static void skipSpace(Reader *r);
    static bool readString(Reader *r, std::string *out);

    Type m_type;
    bool m_bool;
    double m_number;
    std::string m_string;
    std::vector<std::string> m_keys;
    std::vector<Json *> m_items;
};

#endif
