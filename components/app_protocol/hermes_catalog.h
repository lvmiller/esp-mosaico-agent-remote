// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "hermes_sessions.h"
#include "rpc_json.h"

// Search is stored-only. Regular scans start with a single live page.
hermes_catalog_t *hermes_search_new(void);
bool hermes_catalog_page(hermes_catalog_t *catalog, const json_t *result, bool stored);
bool hermes_catalog_visible_page(hermes_catalog_t *catalog, const json_t *result);
bool hermes_catalog_info(hermes_catalog_t *catalog, const char *stable_id, const json_t *result);
