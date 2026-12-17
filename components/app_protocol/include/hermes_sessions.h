// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdbool.h>
#include <stddef.h>

typedef struct hermes_catalog hermes_catalog_t;

typedef struct {
    char id[257]; // Public picker ID; use this for resume, never session_id/resolved_id from the list.
    char title[257];
    bool live, stored, running, title_truncated;
    bool hidden, hidden_known; // Omitted from the standard picker when established by a visibility scan.
    bool archived, archived_known;
} hermes_row_t;

typedef enum {
    HERMES_FILTER_ALL,
    HERMES_FILTER_VISIBLE,
    HERMES_FILTER_HIDDEN,
    HERMES_FILTER_ARCHIVED,
    HERMES_FILTER_UNARCHIVED,
} hermes_filter_t;

// One catalog per profile and query. Listing does not establish control or resumability.
hermes_catalog_t *hermes_catalog_new(void);
void hermes_catalog_free(hermes_catalog_t *catalog);

// Borrowed until the next page call or free. NULL when there is no active continuation;
// always check the page return or failed() before treating it as exhaustion.
const char *hermes_catalog_cursor(const hermes_catalog_t *catalog);
bool hermes_catalog_failed(const hermes_catalog_t *catalog);
bool hermes_catalog_capped(const hermes_catalog_t *catalog);

size_t hermes_catalog_count(const hermes_catalog_t *catalog);
const hermes_row_t *hermes_catalog_row(const hermes_catalog_t *catalog, size_t index);
// Exact displayed public ID only, never a lookup by alias, title or position.
const hermes_row_t *hermes_catalog_find(const hermes_catalog_t *catalog, const char *stable_id);
bool hermes_catalog_matches(const hermes_row_t *row, hermes_filter_t filter);

