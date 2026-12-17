// SPDX-License-Identifier: Apache-2.0
#include "rpc_json.h"
#include <string.h>

// Bounded, in-place decoder. Reject duplicate keys (including escape aliases),
// embedded NULs, malformed Unicode and trailing values before dispatching a frame.
typedef struct { char *p; json_t *next, *end; } parser_t;

const json_t *field(const json_t *obj, const char *name)
{
    if (!is(obj, '{')) return NULL;
    for (const json_t *k = obj + 1; k < obj + obj->width; k += 1 + k[1].width) {
        if (!strcmp(k->text, name)) return k + 1;
    }
    return NULL;
}

static bool digit(char c) { return c >= '0' && c <= '9'; }

bool number(const json_t *v, uint64_t *n)
{
    if (!is(v, '#')) return false;
    uint64_t x = 0;
    for (unsigned i = 0; i < v->length; ++i) {
        unsigned d = (unsigned)(v->text[i] - '0');
        if (d > 9 || x > (UINT64_MAX - d) / 10) return false;
        x = x * 10 + d;
    }
    *n = x;
    return true;
}

static bool hex4(char **p, unsigned *out)
{
    unsigned x = 0;
    for (int i = 0; i < 4; ++i) {
        unsigned char c = **p;
        if (digit(c)) x = x * 16 + c - '0';
        else if ((c | 32) >= 'a' && (c | 32) <= 'f') x = x * 16 + (c | 32) - 'a' + 10;
        else return false;
        ++*p;
    }
    *out = x;
    return true;
}

static bool unicode(char **p, char **out)
{
    unsigned x;
    if (!hex4(p, &x) || !x) return false;
    if (x >= 0xd800 && x <= 0xdfff) {
        if (x >= 0xdc00 || strncmp(*p, "\\u", 2)) return false;
        *p += 2;
        unsigned low;
        if (!hex4(p, &low) || low < 0xdc00 || low > 0xdfff) return false;
        x = 0x10000 + ((x - 0xd800) << 10) + low - 0xdc00;
    }
    if (x < 128) {
        *(*out)++ = (char)x;
        return true;
    }
    unsigned n = x < 0x800 ? 1 : x < 0x10000 ? 2 : 3;
    *(*out)++ = (char)((n == 1 ? 0xc0 : n == 2 ? 0xe0 : 0xf0) | (x >> (6*n)));
    while (n) *(*out)++ = (char)(0x80 | ((x >> (6 * --n)) & 63));
    return true;
}

static bool quoted(parser_t *a, json_t *v)
{
    char *p = a->p + 1, *out = p;
    v->text = p;
    while (*p != '"') {
        unsigned char c = *p++;
        if (c < 0x20) return false;
        if (c == '\\') {
            if (*p == 'u') {
                ++p;
                if (!unicode(&p, &out)) return false;
            } else {
                const char *escapes = "\"\\/bfnrt";
                const char *escape = *p ? strchr(escapes, *p++) : NULL;
                if (!escape) return false;
                *out++ = "\"\\/\b\f\n\r\t"[escape - escapes];
            }
        } else {
            *out++ = (char)c;
            if (c < 128) continue;
            unsigned char second = *p;
            if (c < 0xc2 || c > 0xf4 || (c == 0xe0 && second < 0xa0) || (c == 0xed && second >= 0xa0) ||
                (c == 0xf0 && second < 0x90) || (c == 0xf4 && second >= 0x90)) return false;
            for (int n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3; n; --n) {
                if ((*p & 0xc0) != 0x80) return false;
                *out++ = *p++;
            }
        }
    }
    a->p = p + 1;
    *out = 0;
    if (out - v->text > UINT16_MAX) return false;
    v->length = (uint16_t)(out - v->text);
    return true;
}

static bool numeric(parser_t *a, json_t *v)
{
    char *p = a->p;
    if (*p == '-') ++p;
    if (!digit(*p)) return false;
    if (*p == '0') ++p;
    else while (digit(*p)) ++p;
    if (*p == '.') {
        if (!digit(*++p)) return false;
        while (digit(*p)) ++p;
    }
    if (*p == 'e' || *p == 'E') {
        ++p;
        if (*p == '+' || *p == '-') ++p;
        if (!digit(*p)) return false;
        while (digit(*p)) ++p;
    }
    if (p - a->p > UINT16_MAX) return false;
    v->kind = '#';
    v->length = (uint16_t)(p - a->p);
    a->p = p;
    return true;
}

static char peek(parser_t *a)
{
    a->p += strspn(a->p, " \t\r");
    return *a->p;
}

static bool parse(parser_t *a, unsigned depth, const char *name)
{
    if (!depth || a->next == a->end) return false;
    char kind = peek(a);
    json_t *v = a->next++;
    *v = (json_t){.text=a->p, .width=1, .kind=kind};
    if (kind == '"') return quoted(a, v);
    if (kind != '{' && kind != '[') {
        const char *word = kind == 'n' ? "null" : kind == 't' ? "true" : kind == 'f' ? "false" : NULL;
        if (!word) return numeric(a, v);
        if (strncmp(a->p, word, strlen(word))) return false;
        a->p += strlen(word);
        return true;
    }
    char close = kind == '[' ? ']' : '}';
    ++a->p;
    if (peek(a) != close) {
        unsigned members = 0;
        // Model catalogs contain nested maps keyed by every offered model.
        // Retain the ordinary envelope, depth, token and duplicate checks.
        unsigned limit = name && (!strcmp(name, "capabilities") || !strcmp(name, "pricing")) ? 512 : 128;
        for (;;) {
            const char *member = NULL;
            if (kind == '{') {
                json_t *key = a->next;
                if (++members > limit || peek(a) != '"' || !parse(a, depth-1, NULL) || field(v, key->text) || peek(a) != ':')
                    return false;
                member = key->text;
                ++a->p;
            }
            if (!parse(a, depth-1, member)) return false;
            v->width = (uint16_t)(a->next - v);
            if (peek(a) == close) break;
            if (*a->p != ',') return false;
            ++a->p;
        }
    }
    ++a->p;
    return true;
}

bool json_parse_line(char *line, json_t *tokens, size_t capacity)
{
    if (!capacity || capacity > UINT16_MAX) return false;
    parser_t a = {line, tokens, tokens + capacity};
    return parse(&a, 12, NULL) && !peek(&a) && tokens->kind == '{';
}
