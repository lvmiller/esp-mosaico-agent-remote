// SPDX-License-Identifier: Apache-2.0
#include "hermes_catalog.h"
#include <stdlib.h>
#include <string.h>

#define PAGE_ROWS 200U
#define ROWS_PER_BLOCK 16U
#define MAX_ROWS 512U
#define MAX_CURSORS 128U
#define MAX_CURSOR_BYTES 1024U

typedef enum { NEED_LIVE, STORED, STORED_DONE, VISIBLE, VISIBLE_DONE, FAILED } phase_t;

typedef struct {
    hermes_row_t row;
    char *alias;
    bool suppressed, seen_visible;
} entry_t;

struct hermes_catalog {
    entry_t *blocks[MAX_ROWS / ROWS_PER_BLOCK];
    char *cursors[MAX_CURSORS];
    uint16_t display[MAX_ROWS];
    size_t count, displayed, cursor_count;
    phase_t phase;
    bool capped;
};

typedef struct {
    const json_t *id, *session_id, *title;
    bool running, hidden, hidden_known, archived, archived_known;
} wire_row_t;

static void wipe(void *data, size_t size)
{
    volatile unsigned char *p = data;
    while (size--) *p++ = 0;
}

static void free_string(char *text)
{
    if (!text) return;
    wipe(text, strlen(text));
    free(text);
}

static char *copy_string(const json_t *v)
{
    size_t bytes = (size_t)v->length + 1;
    char *copy = malloc(bytes);
    if (copy) memcpy(copy, v->text, bytes);
    return copy;
}

static entry_t *entry(const hermes_catalog_t *cat, size_t index)
{
    return &cat->blocks[index / ROWS_PER_BLOCK][index % ROWS_PER_BLOCK];
}

static entry_t *exact(const hermes_catalog_t *cat, const char *id)
{
    for (size_t i = 0; i < cat->count; ++i) {
        entry_t *e = entry(cat, i);
        if (!strcmp(e->row.id, id)) return e;
    }
    return NULL;
}

static void clear_cursors(hermes_catalog_t *cat)
{
    while (cat->cursor_count) {
        size_t i = --cat->cursor_count;
        free_string(cat->cursors[i]);
        cat->cursors[i] = NULL;
    }
}

static bool fail(hermes_catalog_t *cat)
{
    clear_cursors(cat);
    cat->phase = FAILED;
    return false;
}

hermes_catalog_t *hermes_catalog_new(void)
{
    return calloc(1, sizeof(hermes_catalog_t));
}

void hermes_catalog_free(hermes_catalog_t *cat)
{
    if (!cat) return;
    clear_cursors(cat);
    for (size_t i = 0; i < cat->count; ++i) free_string(entry(cat, i)->alias);
    for (size_t i = 0; i < MAX_ROWS / ROWS_PER_BLOCK && cat->blocks[i]; ++i) {
        wipe(cat->blocks[i], ROWS_PER_BLOCK * sizeof(entry_t));
        free(cat->blocks[i]);
    }
    wipe(cat, sizeof(*cat));
    free(cat);
}

hermes_catalog_t *hermes_search_new(void)
{
    hermes_catalog_t *cat = hermes_catalog_new();
    if (cat) cat->phase = STORED;
    return cat;
}

static bool text_ok(const json_t *v, size_t min, size_t max)
{
    if (!is(v, '"') || v->length < min || v->length > max) return false;
    // The shared decoder already checked Unicode and embedded NUL. Reject decoded controls too.
    const unsigned char *s = (const unsigned char *)v->text;
    for (size_t i = 0; i < v->length; ++i) {
        if (s[i] < 0x20 || s[i] == 0x7f ||
            (s[i] == 0xc2 && s[i + 1] >= 0x80 && s[i + 1] <= 0x9f)) return false;
    }
    return true;
}

static bool optional_bool(const json_t *obj, const char *name, bool *known, bool *value)
{
    const json_t *v = field(obj, name);
    *known = v && !is(v, 'n');
    *value = is(v, 't');
    return !*known || *value || is(v, 'f');
}

static bool read_row(const json_t *obj, bool stored, wire_row_t *row)
{
    row->id = field(obj, "id");
    row->session_id = field(obj, "session_id");
    row->title = field(obj, "title");
    const json_t *resolved = field(obj, "resolved_id"), *running = field(obj, "running");
    if (!text_ok(row->id, 1, sizeof(((hermes_row_t *)0)->id) - 1) ||
        !text_ok(row->session_id, 1, sizeof(((hermes_row_t *)0)->id) - 1) ||
        !text_ok(row->title, 0, UINT16_MAX) ||
        (resolved && !is(resolved, 'n') &&
         (!is(resolved, '"') || strcmp(resolved->text, row->session_id->text))) ||
        (!stored && strcmp(row->id->text, row->session_id->text)) ||
        (!is(running, 't') && !is(running, 'f'))) return false;
    row->running = is(running, 't');
    return optional_bool(obj, "hidden", &row->hidden_known, &row->hidden) &&
           optional_bool(obj, "archived", &row->archived_known, &row->archived);
}

static bool read_page(const json_t *result, bool stored, const json_t **rows, const json_t **next)
{
    const char *scope = string(field(result, "scope"));
    *rows = field(result, "sessions");
    *next = field(result, "next_cursor");
    return scope && !strcmp(scope, stored ? "stored" : "live") && is(*rows, '[') &&
           (stored ? (is(*next, 'n') || text_ok(*next, 1, MAX_CURSOR_BYTES)) : (!*next || is(*next, 'n')));
}

static bool take_cursor(hermes_catalog_t *cat, const json_t *next)
{
    if (!is(next, '"')) return true;
    if (cat->cursor_count == MAX_CURSORS) return false;
    for (size_t i = 0; i < cat->cursor_count; ++i) {
        if (!strcmp(cat->cursors[i], next->text)) return false;
    }
    char *copy = copy_string(next);
    if (!copy) return false;
    cat->cursors[cat->cursor_count++] = copy;
    return true;
}

static bool reserve(hermes_catalog_t *cat, size_t count)
{
    for (size_t i = cat->count / ROWS_PER_BLOCK; i * ROWS_PER_BLOCK < count; ++i) {
        if (!cat->blocks[i]) {
            cat->blocks[i] = calloc(ROWS_PER_BLOCK, sizeof(entry_t));
            if (!cat->blocks[i]) return false;
        }
    }
    return true;
}

static bool add_row(hermes_catalog_t *cat, const wire_row_t *wire, bool stored)
{
    entry_t *e = exact(cat, wire->id->text);
    bool aliased = stored && strcmp(wire->id->text, wire->session_id->text);
    char *alias = e ? e->alias : NULL;
    if (aliased && (!alias || strcmp(alias, wire->session_id->text))) {
        alias = copy_string(wire->session_id);
        if (!alias) return false;
    } else if (!aliased) {
        alias = NULL;
    }
    if (!e) {
        e = entry(cat, cat->count);
        cat->display[cat->displayed++] = (uint16_t)cat->count++;
        memcpy(e->row.id, wire->id->text, (size_t)wire->id->length + 1);
    } else if (e->alias != alias) {
        free_string(e->alias);
    }
    e->alias = alias;
    hermes_row_t *row = &e->row;
    if (!stored || !row->live) row->running = wire->running;
    if (stored) row->stored = true;
    else row->live = true;
    if (wire->hidden_known) {
        row->hidden = wire->hidden;
        row->hidden_known = true;
    }
    if (wire->archived_known) {
        row->archived = wire->archived;
        row->archived_known = true;
    }
    size_t len = wire->title->length;
    row->title_truncated = len >= sizeof(row->title);
    if (row->title_truncated) {
        len = sizeof(row->title) - 1;
        while (((unsigned char)wire->title->text[len] & 0xc0) == 0x80) --len;
    }
    memcpy(row->title, wire->title->text, len);
    row->title[len] = '\0';
    return true;
}

static void reconcile_aliases(hermes_catalog_t *cat)
{
    size_t aliases = 0;
    for (size_t i = 0; i < cat->count; ++i) {
        if (entry(cat, i)->alias) ++aliases;
    }
    if (!aliases) return;

    // Legacy picker rows can pair a public id with a physical session_id/resolved_id.
    // Never coalesce different stored public IDs. A single alias can only explain a live-only
    // row, and only after the full history scan has ruled out conflicting claims and exact IDs.
    for (size_t i = 0; i < cat->count; ++i) {
        entry_t *live = entry(cat, i), *owner = NULL;
        if (!live->row.live || live->row.stored) continue;
        for (size_t j = 0; j < cat->count; ++j) {
            entry_t *candidate = entry(cat, j);
            if (!candidate->alias || strcmp(candidate->alias, live->row.id)) continue;
            if (owner) {
                owner = NULL;
                break;
            }
            owner = candidate;
        }
        if (owner && !owner->row.live) {
            owner->row.live = true;
            owner->row.running = live->row.running;
            live->suppressed = true;
        }
    }
    cat->displayed = 0;
    for (size_t i = 0; i < cat->count; ++i) {
        entry_t *e = entry(cat, i);
        free_string(e->alias);
        e->alias = NULL;
        if (!e->suppressed) cat->display[cat->displayed++] = (uint16_t)i;
    }
}

bool hermes_catalog_page(hermes_catalog_t *cat, const json_t *result, bool stored)
{
    if (!cat) return false;
    const json_t *rows, *next;
    if (cat->phase != (stored ? STORED : NEED_LIVE) || !read_page(result, stored, &rows, &next)) return fail(cat);
    size_t size = 0, needed = cat->count;
    wire_row_t wire;
    EACH_VALUE(v, rows) {
        if (++size > PAGE_ROWS || !read_row(v, stored, &wire)) return fail(cat);
        for (const json_t *prior = rows + 1; prior < v; prior += prior->width) {
            if (!strcmp(string(field(prior, "id")), wire.id->text)) return fail(cat);
        }
        if (!exact(cat, wire.id->text) && ++needed > MAX_ROWS) return fail(cat);
    }
    if (!take_cursor(cat, next) || !reserve(cat, needed)) return fail(cat);
    EACH_VALUE(v, rows) {
        if (!read_row(v, stored, &wire) || !add_row(cat, &wire, stored)) return fail(cat);
    }
    if (!stored) {
        cat->capped = size == PAGE_ROWS;
        cat->phase = STORED;
    } else if (is(next, 'n')) {
        clear_cursors(cat);
        reconcile_aliases(cat);
        cat->phase = STORED_DONE;
    }
    return true;
}

bool hermes_catalog_visible_page(hermes_catalog_t *cat, const json_t *result)
{
    if (!cat) return false;
    const json_t *rows, *next;
    if ((cat->phase != STORED_DONE && cat->phase != VISIBLE) || !read_page(result, true, &rows, &next)) return fail(cat);
    size_t size = 0;
    wire_row_t wire;
    EACH_VALUE(v, rows) {
        if (++size > PAGE_ROWS || !read_row(v, true, &wire) || wire.hidden || wire.archived) return fail(cat);
    }
    if (!take_cursor(cat, next)) return fail(cat);
    EACH_VALUE(v, rows) {
        entry_t *e = exact(cat, string(field(v, "id")));
        if (!e || e->suppressed) continue;
        e->seen_visible = true;
        e->row.hidden = false;
        e->row.hidden_known = true;
    }
    cat->phase = VISIBLE;
    if (is(next, 'n')) {
        clear_cursors(cat);
        for (size_t i = 0; i < cat->count; ++i) {
            entry_t *e = entry(cat, i);
            if (e->row.stored && !e->seen_visible) {
                e->row.hidden = true;
                e->row.hidden_known = true;
            }
        }
        cat->phase = VISIBLE_DONE;
    }
    return true;
}

const char *hermes_catalog_cursor(const hermes_catalog_t *cat)
{
    return cat && cat->cursor_count ? cat->cursors[cat->cursor_count - 1] : NULL;
}

bool hermes_catalog_failed(const hermes_catalog_t *cat) { return !cat || cat->phase == FAILED; }
bool hermes_catalog_capped(const hermes_catalog_t *cat) { return cat && cat->capped; }
size_t hermes_catalog_count(const hermes_catalog_t *cat) { return cat ? cat->displayed : 0; }

const hermes_row_t *hermes_catalog_row(const hermes_catalog_t *cat, size_t index)
{
    return cat && index < cat->displayed ? &entry(cat, cat->display[index])->row : NULL;
}

const hermes_row_t *hermes_catalog_find(const hermes_catalog_t *cat, const char *stable_id)
{
    const entry_t *e = cat && stable_id ? exact(cat, stable_id) : NULL;
    return e && !e->suppressed ? &e->row : NULL;
}

bool hermes_catalog_matches(const hermes_row_t *row, hermes_filter_t filter)
{
    if (!row) return false;
    switch (filter) {
    case HERMES_FILTER_ALL: return true;
    case HERMES_FILTER_VISIBLE: return row->hidden_known && !row->hidden && !row->archived;
    case HERMES_FILTER_HIDDEN: return row->hidden_known && row->hidden;
    case HERMES_FILTER_ARCHIVED: return row->archived_known && row->archived;
    case HERMES_FILTER_UNARCHIVED: return row->archived_known && !row->archived;
    }
    return false;
}

bool hermes_catalog_info(hermes_catalog_t *cat, const char *stable_id, const json_t *result)
{
    if (!cat || !stable_id || cat->phase == FAILED || !is(result, '{')) return false;
    entry_t *e = exact(cat, stable_id);
    bool hidden, hidden_known, archived, archived_known;
    if (!e || e->suppressed || !optional_bool(result, "hidden", &hidden_known, &hidden) ||
        !optional_bool(result, "archived", &archived_known, &archived)) return false;
    if (hidden_known) {
        e->row.hidden = hidden;
        e->row.hidden_known = true;
    }
    if (archived_known) {
        e->row.archived = archived;
        e->row.archived_known = true;
    }
    return true;
}
