// SPDX-License-Identifier: MIT
#include "Json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const Json &nullJson()
{
    // Never destroyed: the BB10 toolchain has no __dso_handle for a static destructor.
    static const Json *const null = new Json;
    return *null;
}

static char lower(char c) { return c >= 'A' && c <= 'Z' ? char(c - 'A' + 'a') : c; }

static bool sameKey(const std::string &a, const char *b)
{
    const size_t n = strlen(b);
    if (a.size() != n)
        return false;
    for (size_t i = 0; i < n; ++i)
        if (lower(a[i]) != lower(b[i]))
            return false;
    return true;
}

void Json::clear()
{
    for (size_t i = 0; i < m_items.size(); ++i)
        delete m_items[i];
    m_items.clear();
    m_keys.clear();
    volatile char *p = m_string.empty() ? 0 : &m_string[0];
    for (size_t i = 0; i < m_string.size(); ++i)
        p[i] = 0;
    m_string.clear();
    m_type = Null;
}

const Json &Json::at(size_t i) const
{
    return i < m_items.size() ? *m_items[i] : nullJson();
}

const Json &Json::get(const char *key) const
{
    if (m_type == Object)
        for (size_t i = 0; i < m_keys.size(); ++i)
            if (sameKey(m_keys[i], key))
                return *m_items[i];
    return nullJson();
}

int Json::integer(int fallback) const
{
    return m_type == Number && m_number > -2147483648.0 && m_number < 2147483647.0 ? int(m_number) : fallback;
}

void Json::skipSpace(Reader *r)
{
    while (r->p < r->end && (*r->p == ' ' || *r->p == '\n' || *r->p == '\r' || *r->p == '\t'))
        ++r->p;
}

static bool readHex4(const char *p, unsigned *out)
{
    unsigned v = 0;
    for (int i = 0; i < 4; ++i) {
        const char c = lower(p[i]);
        if (c >= '0' && c <= '9')
            v = v * 16 + unsigned(c - '0');
        else if (c >= 'a' && c <= 'f')
            v = v * 16 + unsigned(c - 'a' + 10);
        else
            return false;
    }
    *out = v;
    return true;
}

static void appendUtf8(unsigned c, std::string *out)
{
    if (c < 0x80) {
        *out += char(c);
    } else if (c < 0x800) {
        *out += char(0xC0 | (c >> 6));
        *out += char(0x80 | (c & 0x3F));
    } else if (c < 0x10000) {
        *out += char(0xE0 | (c >> 12));
        *out += char(0x80 | ((c >> 6) & 0x3F));
        *out += char(0x80 | (c & 0x3F));
    } else {
        *out += char(0xF0 | (c >> 18));
        *out += char(0x80 | ((c >> 12) & 0x3F));
        *out += char(0x80 | ((c >> 6) & 0x3F));
        *out += char(0x80 | (c & 0x3F));
    }
}

bool Json::readString(Reader *r, std::string *out)
{
    if (r->p >= r->end || *r->p != '"')
        return false;
    ++r->p;
    while (r->p < r->end) {
        const char *start = r->p;
        while (r->p < r->end && *r->p != '"' && *r->p != '\\')
            ++r->p;
        out->append(start, size_t(r->p - start));
        if (r->p >= r->end)
            return false;
        if (*r->p++ == '"')
            return true;
        if (r->p >= r->end)
            return false;
        const char c = *r->p++;
        switch (c) {
        case 'n': *out += '\n'; break;
        case 't': *out += '\t'; break;
        case 'r': *out += '\r'; break;
        case 'b': *out += '\b'; break;
        case 'f': *out += '\f'; break;
        case '"': case '\\': case '/': *out += c; break;
        case 'u': {
            unsigned u = 0, low = 0;
            if (r->end - r->p < 4 || !readHex4(r->p, &u))
                return false;
            r->p += 4;
            if (u >= 0xD800 && u < 0xDC00 && r->end - r->p >= 6 && r->p[0] == '\\' && r->p[1] == 'u'
                && readHex4(r->p + 2, &low) && low >= 0xDC00 && low < 0xE000) {
                u = 0x10000 + ((u - 0xD800) << 10) + (low - 0xDC00);
                r->p += 6;
            } else if (u >= 0xD800 && u < 0xE000) {
                u = 0xFFFD; // half of a pair
            }
            appendUtf8(u, out);
            break;
        }
        default: return false;
        }
    }
    return false;
}

static bool take(const char **p, const char *end, const char *word)
{
    const size_t n = strlen(word);
    if (size_t(end - *p) < n || memcmp(*p, word, n) != 0)
        return false;
    *p += n;
    return true;
}

bool Json::read(Reader *r)
{
    skipSpace(r);
    if (r->p >= r->end)
        return false;
    const char c = *r->p;
    if (c == '"') {
        m_type = String;
        return readString(r, &m_string);
    }
    if (c == '{' || c == '[') {
        const bool object = c == '{';
        const char close = object ? '}' : ']';
        m_type = object ? Object : Array;
        if (++r->depth > 64)
            return false;
        ++r->p;
        skipSpace(r);
        if (r->p < r->end && *r->p == close) {
            ++r->p;
            --r->depth;
            return true;
        }
        for (;;) {
            if (object) {
                std::string key;
                skipSpace(r);
                if (!readString(r, &key))
                    return false;
                skipSpace(r);
                if (r->p >= r->end || *r->p++ != ':')
                    return false;
                m_keys.push_back(key);
            }
            Json *item = new Json;
            m_items.push_back(item);
            if (!item->read(r))
                return false;
            skipSpace(r);
            if (r->p >= r->end)
                return false;
            const char next = *r->p++;
            if (next == close) {
                --r->depth;
                return true;
            }
            if (next != ',')
                return false;
        }
    }
    if (take(&r->p, r->end, "null")) {
        m_type = Null;
        return true;
    }
    if (take(&r->p, r->end, "true")) {
        m_type = Bool;
        m_bool = true;
        return true;
    }
    if (take(&r->p, r->end, "false")) {
        m_type = Bool;
        m_bool = false;
        return true;
    }
    const char *start = r->p;
    while (r->p < r->end && ((*r->p >= '0' && *r->p <= '9') || strchr("+-.eE", *r->p)) && *r->p)
        ++r->p;
    if (r->p == start)
        return false;
    const std::string number(start, size_t(r->p - start));
    char *stop = 0;
    m_number = strtod(number.c_str(), &stop);
    m_type = Number;
    return stop && *stop == 0;
}

bool Json::parse(const std::string &text)
{
    clear();
    Reader r;
    r.p = text.data();
    r.end = r.p + text.size();
    r.depth = 0;
    bool ok = read(&r);
    if (ok) {
        skipSpace(&r);
        ok = r.p == r.end;
    }
    if (!ok)
        clear();
    return ok;
}

std::string Json::write() const
{
    switch (m_type) {
    case Null: return "null";
    case Bool: return m_bool ? "true" : "false";
    case String: return quote(m_string);
    case Object: return writeWith(Changes());
    case Number: {
        char buf[40];
        snprintf(buf, sizeof buf, "%.17g", m_number);
        return buf;
    }
    case Array: break;
    }
    std::string out = "[";
    for (size_t i = 0; i < m_items.size(); ++i)
        out += (i ? "," : "") + m_items[i]->write();
    return out + "]";
}

std::string Json::writeWith(const Changes &changes) const
{
    std::string out;
    for (size_t i = 0; m_type == Object && i < m_keys.size(); ++i) {
        bool changed = false;
        for (size_t k = 0; k < changes.size(); ++k)
            changed = changed || sameKey(m_keys[i], changes[k].first.c_str());
        if (!changed)
            out += "," + quote(m_keys[i]) + ":" + m_items[i]->write();
    }
    for (size_t k = 0; k < changes.size(); ++k)
        if (!changes[k].second.empty())
            out += "," + quote(changes[k].first) + ":" + changes[k].second;
    return "{" + (out.empty() ? out : out.substr(1)) + "}";
}

std::string Json::quote(const std::string &s)
{
    std::string out = "\"";
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            out += '\\';
            out += char(c);
        } else if (c < 0x20) {
            char buf[8];
            snprintf(buf, sizeof buf, "\\u%04x", c);
            out += buf;
        } else {
            out += char(c);
        }
    }
    return out + "\"";
}
