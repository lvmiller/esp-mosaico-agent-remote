// SPDX-License-Identifier: Apache-2.0
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hermes_catalog.h"

static bool page(hermes_catalog_t *cat, const char *json, bool stored, bool visible)
{
    size_t len = strlen(json) + 1;
    char *line = malloc(len);
    json_t *tokens = malloc(len * sizeof(*tokens));
    assert(line && tokens);
    memcpy(line, json, len);
    assert(json_parse_line(line, tokens, len));
    bool ok = visible ? hermes_catalog_visible_page(cat, tokens) : hermes_catalog_page(cat, tokens, stored);
    free(tokens);
    free(line);
    return ok;
}

static bool info(hermes_catalog_t *cat, const char *id, char *line)
{
    json_t tokens[32];
    assert(json_parse_line(line, tokens, sizeof(tokens) / sizeof(*tokens)));
    return hermes_catalog_info(cat, id, tokens);
}

#define LIVE_OPEN "{\"scope\":\"live\",\"sessions\":["
#define STORED_OPEN "{\"scope\":\"stored\",\"sessions\":["
#define LIVE_END "]}"
#define STORED_END "],\"next_cursor\":null}"
#define CURSOR(c) "],\"next_cursor\":\"" c "\"}"
#define ITEMS(id, sid, title) "\"id\":\"" id "\",\"session_id\":\"" sid "\",\"title\":\"" title "\"," \
                             "\"source\":\"cli\",\"started_at\":123.5,\"message_count\":7"
#define LIVE_ROW(id, title) "{" ITEMS(id, id, title) ",\"running\":true}"
#define STORE_ROW(id, sid, title) "{" ITEMS(id, sid, title) ",\"resolved_id\":\"" sid "\",\"running\":false}"

static hermes_catalog_t *catalog(void)
{
    hermes_catalog_t *cat = hermes_catalog_new();
    assert(cat);
    return cat;
}

static void compacted_history_keeps_the_public_id(void)
{
    hermes_catalog_t *cat = catalog(), *other = catalog();
    assert(page(cat, LIVE_OPEN LIVE_ROW("tip", "Same title") LIVE_END, false, false));
    assert(page(cat, STORED_OPEN STORE_ROW("root", "tip", "Same title") CURSOR("first"), true, false));
    assert(!strcmp(hermes_catalog_cursor(cat), "first"));
    assert(page(cat, STORED_OPEN STORE_ROW("root", "tip", "Same title") ","
                                   STORE_ROW("different", "different", "Same title") STORED_END, true, false));
    assert(hermes_catalog_count(cat) == 2);
    const hermes_row_t *root = hermes_catalog_find(cat, "root");
    assert(root && !strcmp(root->id, "root") && root->live && root->stored && root->running);
    assert(!strcmp(root->title, "Same title"));
    assert(!hermes_catalog_find(cat, "tip"));
    const hermes_row_t *history = hermes_catalog_find(cat, "different");
    assert(history && history->stored && !history->live);
    assert(!hermes_catalog_cursor(cat));
    assert(page(other, LIVE_OPEN LIVE_ROW("root", "Same title") LIVE_END, false, false));
    assert(!hermes_catalog_find(other, "root")->stored);
    hermes_catalog_free(other);
    hermes_catalog_free(cat);
}

static void aliases_cannot_claim_distinct_public_rows(void)
{
    hermes_catalog_t *cat = catalog();
    assert(page(cat, LIVE_OPEN LIVE_ROW("exact", "exact live") "," LIVE_ROW("shared", "unresolved live")
                         LIVE_END, false, false));
    assert(page(cat, STORED_OPEN STORE_ROW("rootA", "exact", "other") ","
                                    STORE_ROW("rootB", "shared", "ambiguous") CURSOR("second"), true, false));
    assert(page(cat, STORED_OPEN STORE_ROW("exact", "exact", "exact stored") ","
                                    STORE_ROW("rootC", "shared", "ambiguous") STORED_END, true, false));
    const hermes_row_t *exact = hermes_catalog_find(cat, "exact");
    const hermes_row_t *shared = hermes_catalog_find(cat, "shared");
    assert(exact && exact->live && exact->stored && exact->running);
    assert(shared && shared->live && !shared->stored && shared->running);
    assert(!hermes_catalog_find(cat, "rootA")->live);
    assert(!hermes_catalog_find(cat, "rootB")->live);
    assert(!hermes_catalog_find(cat, "rootC")->live);
    assert(hermes_catalog_count(cat) == 5);
    assert(hermes_catalog_row(cat, 5) == NULL);
    hermes_catalog_free(cat);
}

static void visibility_scan_distinguishes_unknown_hidden_and_archived(void)
{
    hermes_catalog_t *cat = catalog();
    assert(page(cat, LIVE_OPEN LIVE_ROW("live-only", "still live") LIVE_END, false, false));
    assert(page(cat, STORED_OPEN STORE_ROW("visible", "physical", "shown") ","
                                    STORE_ROW("missing", "missing", "not in standard picker") CURSOR("first"), true, false));
    assert(page(cat, STORED_OPEN STORE_ROW("archive", "archive", "old") STORED_END, true, false));
    const hermes_row_t *live = hermes_catalog_find(cat, "live-only");
    const hermes_row_t *visible = hermes_catalog_find(cat, "visible");
    const hermes_row_t *missing = hermes_catalog_find(cat, "missing");
    const hermes_row_t *archive = hermes_catalog_find(cat, "archive");
    assert(live && visible && missing && archive);
    assert(hermes_catalog_matches(visible, HERMES_FILTER_ALL));
    assert(!hermes_catalog_matches(visible, HERMES_FILTER_HIDDEN));
    assert(!hermes_catalog_matches(visible, HERMES_FILTER_ARCHIVED));
    assert(!hermes_catalog_matches(visible, HERMES_FILTER_VISIBLE));
    assert(!visible->hidden_known && !visible->archived_known);
    assert(page(cat, STORED_OPEN STORE_ROW("visible", "new-tip", "renamed") CURSOR("first"), true, true));
    assert(!strcmp(hermes_catalog_cursor(cat), "first"));
    assert(visible->hidden_known && !visible->hidden);
    assert(hermes_catalog_matches(visible, HERMES_FILTER_VISIBLE));
    assert(!missing->hidden_known);
    assert(page(cat, STORED_OPEN STORED_END, true, true));
    assert(missing->hidden_known && missing->hidden);
    assert(hermes_catalog_matches(missing, HERMES_FILTER_HIDDEN));
    assert(!live->hidden_known && !hermes_catalog_matches(live, HERMES_FILTER_HIDDEN));
    assert(!hermes_catalog_cursor(cat));
    char metadata[] = "{\"archived\":true,\"profile_id\":\"mine\",\"desktop_protocol\":\"hermes-gateway-v1\"}";
    assert(info(cat, "archive", metadata));
    assert(archive->archived_known && archive->archived);
    assert(hermes_catalog_matches(archive, HERMES_FILTER_ARCHIVED));
    assert(!hermes_catalog_matches(archive, HERMES_FILTER_VISIBLE));
    char untrusted[] = "{\"archived\":\"true\"}";
    assert(!info(cat, "visible", untrusted));
    assert(!visible->archived_known);
    char unrelated[] = "{\"archived\":true}";
    assert(!info(cat, "new-tip", unrelated));
    hermes_catalog_free(cat);
}

static void cursor_cycles_and_bad_pages_do_not_hide_unseen_rows(void)
{
    hermes_catalog_t *cat = catalog();
    assert(page(cat, LIVE_OPEN LIVE_END, false, false));
    assert(page(cat, STORED_OPEN STORE_ROW("unseen", "unseen", "keep") STORED_END, true, false));
    assert(page(cat, STORED_OPEN CURSOR("A"), true, true));
    assert(page(cat, STORED_OPEN CURSOR("B"), true, true));
    assert(!page(cat, STORED_OPEN CURSOR("A"), true, true));
    assert(hermes_catalog_failed(cat));
    assert(!hermes_catalog_find(cat, "unseen")->hidden_known);
    assert(!page(cat, STORED_OPEN STORED_END, true, true));
    hermes_catalog_free(cat);

    cat = catalog();
    assert(page(cat, LIVE_OPEN LIVE_END, false, false));
    assert(page(cat, STORED_OPEN CURSOR("again"), true, false));
    assert(!page(cat, STORED_OPEN CURSOR("again"), true, false));
    assert(hermes_catalog_failed(cat));
    hermes_catalog_free(cat);
}

static void rejects_malformed_results_without_committing_a_row(void)
{
    const char *bad[] = {
        "{\"scope\":\"stored\",\"sessions\":[]}",
        "{\"scope\":\"live\",\"sessions\":[],\"next_cursor\":null}",
        "{\"scope\":\"stored\",\"sessions\":{},\"next_cursor\":null}",
        STORED_OPEN CURSOR(""),
        STORED_OPEN CURSOR("bad\\u000a"),
        STORED_OPEN STORE_ROW("valid", "valid", "first row") ",42" STORED_END,
        STORED_OPEN STORE_ROW("bad\\u001b", "s", "unsafe") STORED_END,
        STORED_OPEN "{" ITEMS("id", "s", "bad") ",\"resolved_id\":\"other\",\"running\":false}" STORED_END,
        STORED_OPEN "{" ITEMS("id", "id", "bad") ",\"running\":1}" STORED_END,
        STORED_OPEN "{" ITEMS("id", "id", "bad") ",\"running\":false,\"archived\":{}}" STORED_END,
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) {
        hermes_catalog_t *cat = catalog();
        assert(page(cat, LIVE_OPEN LIVE_ROW("kept", "live") LIVE_END, false, false));
        assert(!page(cat, bad[i], true, false));
        assert(hermes_catalog_failed(cat));
        assert(hermes_catalog_count(cat) == 1 && hermes_catalog_find(cat, "kept"));
        assert(!hermes_catalog_find(cat, "valid"));
        hermes_catalog_free(cat);
    }
    hermes_catalog_t *cat = catalog();
    assert(!page(cat, STORED_OPEN STORED_END, true, false));
    hermes_catalog_free(cat);
}

static bool generated_page(hermes_catalog_t *cat, bool stored, unsigned start, unsigned count, const char *end)
{
    size_t capacity = 64 + 136 * count;
    char *line = malloc(capacity);
    assert(line);
    size_t pos = (size_t)snprintf(line, capacity, "%s", stored ? STORED_OPEN : LIVE_OPEN);
    for (unsigned i = start; i < start + count; ++i) {
        int n = snprintf(line + pos, capacity - pos,
                         "%s{\"id\":\"row-%u\",\"session_id\":\"row-%u\",\"title\":\"same\","
                         "\"running\":false,\"source\":\"cli\",\"started_at\":null,\"message_count\":0}",
                         i == start ? "" : ",", i, i);
        assert(n >= 0 && (size_t)n < capacity - pos);
        pos += (size_t)n;
    }
    assert(strlen(end) < capacity - pos);
    memcpy(line + pos, end, strlen(end) + 1);
    bool ok = page(cat, line, stored, false);
    free(line);
    return ok;
}

static void live_limit_is_a_cap_not_proof_of_completion(void)
{
    hermes_catalog_t *cat = catalog();
    assert(generated_page(cat, false, 0, 200, LIVE_END));
    assert(hermes_catalog_capped(cat));
    assert(generated_page(cat, true, 200, 200, CURSOR("second")));
    assert(generated_page(cat, true, 400, 100, CURSOR("third")));
    assert(hermes_catalog_find(cat, "row-499"));
    for (unsigned id = 500; id < 1024; id += 16) {
        char end[64], first[24];
        snprintf(end, sizeof(end), "],\"next_cursor\":\"page-%u\"}", id);
        if (generated_page(cat, true, id, 16, end)) continue;
        snprintf(first, sizeof(first), "row-%u", id);
        assert(!hermes_catalog_find(cat, first));
        break;
    }
    assert(hermes_catalog_failed(cat));
    assert(hermes_catalog_find(cat, "row-499"));
    hermes_catalog_free(cat);

    cat = catalog();
    assert(generated_page(cat, false, 0, 199, LIVE_END));
    assert(!hermes_catalog_capped(cat));
    hermes_catalog_free(cat);
}

static void display_title_truncation_preserves_utf8(void)
{
    hermes_catalog_t *cat = catalog();
    char prefix[256], frame[512];
    memset(prefix, 'x', sizeof(prefix) - 1);
    prefix[sizeof(prefix) - 1] = '\0';
    int n = snprintf(frame, sizeof(frame), LIVE_OPEN LIVE_ROW("unicode", "%s\xc3\xa9") LIVE_END, prefix);
    assert(n > 0 && (size_t)n < sizeof(frame));
    assert(page(cat, frame, false, false));
    const hermes_row_t *row = hermes_catalog_find(cat, "unicode");
    assert(row && row->title_truncated && !strcmp(row->title, prefix));
    hermes_catalog_free(cat);
}

int main(void)
{
    compacted_history_keeps_the_public_id();
    aliases_cannot_claim_distinct_public_rows();
    visibility_scan_distinguishes_unknown_hidden_and_archived();
    cursor_cycles_and_bad_pages_do_not_hide_unseen_rows();
    rejects_malformed_results_without_committing_a_row();
    live_limit_is_a_cap_not_proof_of_completion();
    display_title_truncation_preserves_utf8();
    return 0;
}
