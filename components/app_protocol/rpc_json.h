// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Values borrow the line. Each subtree occupies consecutive slots, keys included.
typedef struct {
    const char *text;
    uint16_t width, length;
    char kind;
} json_t;

bool json_parse_line(char *line, json_t *tokens, size_t capacity);
const json_t *field(const json_t *object, const char *name);
bool number(const json_t *v, uint64_t *n);
static inline bool is(const json_t *v, char kind) { return v && v->kind == kind; }
static inline const char *string(const json_t *v) { return is(v, '"') ? v->text : NULL; }
#define EACH_VALUE(it, array) for (const json_t *it = (array) + 1; it < (array) + (array)->width; it += it->width)
