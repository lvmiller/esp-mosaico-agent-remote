// SPDX-License-Identifier: Apache-2.0
#include "app_vault.h"
#include "vault_kdf.h"
#ifdef AGENT_REMOTE_MICROLINK
#include "vault_vpn.h"
#endif

#include <arpa/inet.h>
#include <psa/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

enum { KEY = 32, TAG = 16, NONCE = 12 };
static const uint8_t format[] = {'A', 'R', 'V', 1};

typedef struct {
    uint8_t version[sizeof(format)];
    uint8_t salt[16];
    uint8_t nonce[NONCE];
    uint8_t wrapped_key[KEY + TAG];
} envelope_t;

typedef struct {
    uint8_t bank;
    uint8_t nonce[NONCE];
} selector_t;

// Written atomically while both banks are absent, before staging the first
// empty snapshot. Only this state permits retrying an interrupted creation.
static const selector_t creating = {.bank = UINT8_MAX, .nonce = "ARV-init-v1"};

typedef struct {
    app_vault_host_t host; // Port is stored in network byte order.
    char private_key[512]; // Empty means absent.
} record_t;

// One AEAD binds every slot ID (array position), endpoint, pin and identity.
// No index, host name, or key is visible outside the encrypted snapshot.
typedef struct {
    envelope_t envelope;
    selector_t selector;
    uint8_t sealed[APP_VAULT_CAPACITY * sizeof(record_t) + TAG];
} snapshot_t;

typedef struct {
    snapshot_t disk;
    record_t rows[APP_VAULT_CAPACITY];
} work_t;

_Static_assert(sizeof(record_t) == 752 && sizeof(snapshot_t) == 6125, "vault v1 layout changed");

struct app_vault {
    app_vault_store_t store;
    psa_key_id_t key;
#ifdef AGENT_REMOTE_MICROLINK
    uint64_t version[APP_VAULT_CAPACITY];
#endif
};

static void wipe(void *data, size_t size)
{
    volatile uint8_t *p = data;
    while (size--) *p++ = 0;
}

static void release(work_t *work)
{
    wipe(work->rows, sizeof(work->rows));
    free(work);
}

static bool import_aes(const uint8_t raw[KEY], psa_key_id_t *key)
{
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attrs, KEY * 8);
    psa_set_key_algorithm(&attrs, PSA_ALG_GCM);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_status_t rc = psa_import_key(&attrs, raw, KEY, key);
    psa_reset_key_attributes(&attrs);
    return rc == PSA_SUCCESS;
}

static bool derive(const envelope_t *env, const char *pass, size_t len, psa_key_id_t *key)
{
    uint8_t raw[KEY];
    bool ok = vault_derive_v1((const uint8_t *)pass, len, env->salt, raw) && import_aes(raw, key);
    wipe(raw, sizeof(raw));
    return ok;
}

static app_vault_result_t decrypt_result(psa_status_t status, size_t actual, size_t expected)
{
    if (status == PSA_ERROR_INVALID_SIGNATURE) return APP_VAULT_AUTH;
    return status == PSA_SUCCESS && actual == expected ? APP_VAULT_OK : APP_VAULT_CRYPTO;
}

#ifdef AGENT_REMOTE_MICROLINK
uint64_t app_vault_slot_version(const app_vault_t *vault, unsigned slot)
{
    return vault->version[slot];
}

// Separate AEAD domain under the random data key, not the passphrase key.
// A v1 SSH snapshot can neither supply nor overwrite this fixed-size record.
static const uint8_t vpn_domain[] = {'A', 'R', 'V', '-', 'V', 'P', 'N', 1};
typedef struct {
    uint8_t present;
    vpn_keys_t keys;
} vpn_record_t;

typedef struct {
    uint8_t nonce[NONCE];
    uint8_t sealed[sizeof(vpn_record_t) + TAG];
} vpn_blob_t;

_Static_assert(sizeof(vpn_blob_t) == 125, "VPN identity layout changed");

static app_vault_result_t vpn_decrypt(app_vault_t *v, const vpn_blob_t *blob, vpn_record_t *record)
{
    size_t n = 0;
    psa_status_t status = psa_aead_decrypt(v->key, PSA_ALG_GCM, blob->nonce, NONCE,
                                           vpn_domain, sizeof(vpn_domain), blob->sealed, sizeof(blob->sealed),
                                           (uint8_t *)record, sizeof(*record), &n);
    app_vault_result_t rc = decrypt_result(status, n, sizeof(*record));
    if (rc == APP_VAULT_OK && record->present > 1) return APP_VAULT_AUTH;
    return rc;
}

app_vault_result_t app_vault_vpn_save(app_vault_t *v, const vpn_keys_t *keys)
{
    if (!v) return APP_VAULT_INVALID;
    vpn_record_t record = {.present = keys != NULL};
    if (keys) record.keys = *keys;
    vpn_blob_t blob, readback;
    size_t n = 0;
    bool ok = psa_generate_random(blob.nonce, NONCE) == PSA_SUCCESS &&
              psa_aead_encrypt(v->key, PSA_ALG_GCM, blob.nonce, NONCE, vpn_domain, sizeof(vpn_domain),
                               (const uint8_t *)&record, sizeof(record), blob.sealed, sizeof(blob.sealed),
                               &n) == PSA_SUCCESS && n == sizeof(blob.sealed);
    wipe(&record, sizeof(record));
    if (!ok) return APP_VAULT_CRYPTO;
    app_vault_result_t rc = v->store.save(APP_VAULT_VPN, &blob, sizeof(blob));
    if (rc != APP_VAULT_OK) return rc;
    rc = v->store.load(APP_VAULT_VPN, &readback, sizeof(readback));
    if (rc != APP_VAULT_OK || memcmp(&blob, &readback, sizeof(blob))) return APP_VAULT_IO;
    rc = vpn_decrypt(v, &readback, &record);
    wipe(&record, sizeof(record));
    return rc;
}

app_vault_result_t app_vault_vpn_take(app_vault_t *v, bool enroll, vpn_keys_t *out)
{
    if (!out) return APP_VAULT_INVALID;
    wipe(out, sizeof(*out));
    if (!v) return APP_VAULT_INVALID;
    vpn_blob_t blob;
    vpn_record_t record = {0};
    app_vault_result_t rc = v->store.load(APP_VAULT_VPN, &blob, sizeof(blob));
    if (rc == APP_VAULT_OK) {
        rc = vpn_decrypt(v, &blob, &record);
        if (rc != APP_VAULT_OK) goto done;
    } else if (rc != APP_VAULT_MISSING) {
        goto done;
    }

    if (record.present) {
        // Leave no resumable identity behind if power fails or a later
        // revocation arrives when storage is already full.
        rc = enroll ? APP_VAULT_EXISTS : app_vault_vpn_save(v, NULL);
    } else if (enroll) {
        if (psa_generate_random((uint8_t *)&record.keys, sizeof(record.keys)) != PSA_SUCCESS) {
            rc = APP_VAULT_CRYPTO;
            goto done;
        }
        for (unsigned i = 0; i < 3; ++i) {
            uint8_t *key = record.keys.private_key[i];
            key[0] &= 248;
            key[31] = (key[31] & 127) | 64;
        }
        rc = APP_VAULT_OK;
    } else {
        rc = APP_VAULT_MISSING;
    }
    if (rc == APP_VAULT_OK) *out = record.keys;
done:
    wipe(&record, sizeof(record));
    return rc;
}
#endif

static app_vault_result_t vault_key(app_vault_t *v, envelope_t *env, bool create,
                                    const char *pass, size_t len)
{
    if (create) {
        memcpy(env->version, format, sizeof(format));
        if (psa_generate_random(env->salt, sizeof(env->salt)) != PSA_SUCCESS ||
            psa_generate_random(env->nonce, NONCE) != PSA_SUCCESS) return APP_VAULT_CRYPTO;
    }
    psa_key_id_t wrap = PSA_KEY_ID_NULL;
    if (!derive(env, pass, len, &wrap)) return APP_VAULT_CRYPTO;

    uint8_t raw[KEY];
    const uint8_t *aad = (const uint8_t *)env;
    size_t aad_len = offsetof(envelope_t, wrapped_key);
    size_t n = 0;
    app_vault_result_t rc = APP_VAULT_CRYPTO;
    if (create) {
        if (psa_generate_random(raw, KEY) != PSA_SUCCESS ||
            psa_aead_encrypt(wrap, PSA_ALG_GCM, env->nonce, NONCE, aad, aad_len, raw, KEY,
                             env->wrapped_key, sizeof(env->wrapped_key), &n) != PSA_SUCCESS ||
            n != sizeof(env->wrapped_key)) goto done;
    } else {
        psa_status_t status = psa_aead_decrypt(wrap, PSA_ALG_GCM, env->nonce, NONCE, aad, aad_len,
                                               env->wrapped_key, sizeof(env->wrapped_key), raw, KEY, &n);
        rc = decrypt_result(status, n, KEY);
        if (rc != APP_VAULT_OK) goto done;
    }
    rc = import_aes(raw, &v->key) ? APP_VAULT_OK : APP_VAULT_CRYPTO;
done:
    wipe(raw, sizeof(raw));
    psa_destroy_key(wrap);
    return rc;
}

static app_vault_result_t load_snapshot(app_vault_t *v, snapshot_t *disk, const selector_t *selected)
{
    if (selected->bank > APP_VAULT_B) return APP_VAULT_AUTH;
    app_vault_result_t rc = v->store.load(selected->bank, disk, sizeof(*disk));
    if (rc != APP_VAULT_OK) return rc == APP_VAULT_MISSING ? APP_VAULT_AUTH : rc;
    if (memcmp(&disk->selector, selected, sizeof(*selected)) ||
        memcmp(disk->envelope.version, format, sizeof(format))) return APP_VAULT_AUTH;
    return APP_VAULT_OK;
}

static app_vault_result_t decrypt(app_vault_t *v, work_t *w)
{
    snapshot_t *s = &w->disk;
    size_t n = 0;
    psa_status_t rc = psa_aead_decrypt(v->key, PSA_ALG_GCM, s->selector.nonce, NONCE,
                                       (const uint8_t *)s, offsetof(snapshot_t, sealed),
                                       s->sealed, sizeof(s->sealed), (uint8_t *)w->rows, sizeof(w->rows), &n);
    return decrypt_result(rc, n, sizeof(w->rows));
}

static app_vault_result_t commit(app_vault_t *v, work_t *w)
{
    snapshot_t *s = &w->disk;
    s->selector.bank ^= 1;
    size_t n;
    if (psa_generate_random(s->selector.nonce, NONCE) != PSA_SUCCESS ||
        psa_aead_encrypt(v->key, PSA_ALG_GCM, s->selector.nonce, NONCE,
                         (const uint8_t *)s, offsetof(snapshot_t, sealed),
                         (const uint8_t *)w->rows, sizeof(w->rows), s->sealed, sizeof(s->sealed), &n) != PSA_SUCCESS ||
        n != sizeof(s->sealed)) return APP_VAULT_CRYPTO;
    wipe(w->rows, sizeof(w->rows));

    // Keep the old bank selected until the staged bytes have been read back
    // and authenticated. Never fall back to a superseded key on corruption.
    selector_t next = s->selector;
    app_vault_result_t rc = v->store.save(next.bank, s, sizeof(*s));
    if (rc == APP_VAULT_OK) rc = load_snapshot(v, s, &next);
    if (rc == APP_VAULT_OK) rc = decrypt(v, w);
    if (rc == APP_VAULT_OK) rc = v->store.save(APP_VAULT_CURRENT, &next, sizeof(next));
    return rc;
}

void app_vault_close(app_vault_t **vault)
{
    if (vault && *vault) {
        psa_destroy_key((*vault)->key);
        free(*vault);
        *vault = NULL;
    }
}

app_vault_result_t app_vault_open(app_vault_t **out, app_vault_store_t store, bool create,
                                  char *passphrase, size_t size)
{
    app_vault_result_t rc = APP_VAULT_INVALID;
    app_vault_t *v = NULL;
    work_t *w = NULL;
    selector_t selected;
    if (!out || *out || !store.load || !store.save || !passphrase || size < 12 || size > 128) goto done;
    rc = store.load(APP_VAULT_CURRENT, &selected, sizeof(selected));
    bool interrupted = rc == APP_VAULT_OK && !memcmp(&selected, &creating, sizeof(creating));
    if (interrupted) rc = APP_VAULT_MISSING;
    if (create && rc == APP_VAULT_OK) {
        rc = APP_VAULT_EXISTS;
        goto done;
    }
    if (rc != (create ? APP_VAULT_MISSING : APP_VAULT_OK)) goto done;
    rc = APP_VAULT_CRYPTO;
    if (psa_crypto_init() != PSA_SUCCESS) goto done;
    v = calloc(1, sizeof(*v));
    w = calloc(1, sizeof(*w));
    if (!v || !w) goto done;
    v->store = store;
    if (create) {
        // A missing selector alone does not prove this store is empty. On a
        // creation retry only B (the first staged empty bank) may be present.
        int last = interrupted ? APP_VAULT_A : APP_VAULT_B;
        for (int bank = APP_VAULT_A; bank <= last; ++bank) {
            rc = store.load(bank, &w->disk, sizeof(w->disk));
            if (rc == APP_VAULT_OK) rc = APP_VAULT_EXISTS;
            if (rc != APP_VAULT_MISSING) goto done;
        }
        if (!interrupted) {
            rc = store.save(APP_VAULT_CURRENT, &creating, sizeof(creating));
            if (rc != APP_VAULT_OK) goto done;
        }
        w->disk.selector.bank = APP_VAULT_A;
    } else {
        rc = load_snapshot(v, &w->disk, &selected);
        if (rc != APP_VAULT_OK) goto done;
    }
    rc = vault_key(v, &w->disk.envelope, create, passphrase, size);
    if (rc == APP_VAULT_OK) rc = create ? commit(v, w) : decrypt(v, w);
    if (rc == APP_VAULT_OK) {
        *out = v;
        v = NULL;
    }
done:
    if (passphrase) wipe(passphrase, size);
    if (w) release(w);
    app_vault_close(&v);
    return rc;
}

static app_vault_result_t load_rows(app_vault_t *v, work_t **out)
{
    selector_t selected;
    app_vault_result_t rc = v->store.load(APP_VAULT_CURRENT, &selected, sizeof(selected));
    if (rc != APP_VAULT_OK) return rc == APP_VAULT_MISSING ? APP_VAULT_AUTH : rc;
    work_t *w = malloc(sizeof(*w));
    if (!w) return APP_VAULT_CRYPTO;
    rc = load_snapshot(v, &w->disk, &selected);
    if (rc == APP_VAULT_OK) rc = decrypt(v, w);
    if (rc == APP_VAULT_OK) *out = w;
    else release(w);
    return rc;
}

app_vault_result_t app_vault_read(app_vault_t *v, unsigned slot, app_vault_reader_t read, void *context)
{
    if (!v || slot >= APP_VAULT_CAPACITY || !read) return APP_VAULT_INVALID;
    work_t *w;
    app_vault_result_t rc = load_rows(v, &w);
    if (rc != APP_VAULT_OK) return rc;
    record_t *row = &w->rows[slot];
    if (row->private_key[0]) {
        row->host.port = ntohs(row->host.port);
        // Older lwIP accepted noncanonical IP literals (including octal).
        // Preserve their original numeric destination only in the read copy.
        struct in_addr legacy;
        if (!app_vault_address_valid(row->host.address) && inet_aton(row->host.address, &legacy))
            inet_ntop(AF_INET, &legacy, row->host.address, sizeof(row->host.address));
        read(context, &row->host, row->private_key);
    } else {
        rc = APP_VAULT_MISSING;
    }
    release(w);
    return rc;
}

bool app_vault_address_valid(const char *address)
{
    const size_t cap=sizeof(((app_vault_host_t *)0)->address);
    if (!address || !*address || strnlen(address,cap)==cap) return false;
    uint8_t ip[4];
    if (inet_pton(AF_INET, address, ip) == 1) {
        char canonical[INET_ADDRSTRLEN];
        // lwIP accepts legacy octal, hexadecimal and shortened IPv4 notation.
        return ip[0] > 0 && ip[0] < 224 && inet_ntop(AF_INET, ip, canonical, sizeof(canonical)) &&
               !strcmp(canonical, address);
    }
    bool numeric_address = true;
    for (const char *label = address;;) {
        const char *p = label;
        bool digits = true;
        bool hex = p[0] == '0' && (p[1] == 'x' || p[1] == 'X');
        while (*p && *p != '.') {
            unsigned char c = *p;
            bool digit = c >= '0' && c <= '9';
            bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            if (!digit && !letter && c != '-') return false;
            digits &= digit;
            if (p-label >= 2) hex &= digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            ++p;
        }
        if (p == label || *label == '-' || p[-1] == '-') return false;
        numeric_address &= digits || hex;
        if (!*p) return !digits && !numeric_address;
        label = p + 1;
    }
}

static bool valid_host(const app_vault_host_t *host)
{
    uint8_t ip[16];
    return host && host->port && host->user[0] && host->public_key[0] &&
        memchr(host->address, 0, sizeof(host->address)) && memchr(host->user, 0, sizeof(host->user)) &&
        memchr(host->public_key, 0, sizeof(host->public_key)) &&
        (app_vault_address_valid(host->address) || inet_pton(AF_INET6, host->address, ip) == 1);
}

app_vault_result_t app_vault_put(app_vault_t *v, unsigned slot, const app_vault_host_t *host,
                                 const char *private_key)
{
    const size_t cap = sizeof(((record_t *)0)->private_key);
    if (!v || slot >= APP_VAULT_CAPACITY || !valid_host(host) || !private_key ||
        !*private_key || strnlen(private_key, cap) == cap) return APP_VAULT_INVALID;
    work_t *w;
    app_vault_result_t rc = load_rows(v, &w);
    if (rc != APP_VAULT_OK) return rc;
    record_t *row = &w->rows[slot];
    wipe(row, sizeof(*row));
    row->host = *host;
    row->host.port = htons(host->port);
    memcpy(row->private_key, private_key, strlen(private_key) + 1);
#ifdef AGENT_REMOTE_MICROLINK
    ++v->version[slot];
#endif
    rc = commit(v, w);
    release(w);
    return rc;
}

app_vault_result_t app_vault_forget(app_vault_t *v, unsigned slot)
{
    if (!v || slot >= APP_VAULT_CAPACITY) return APP_VAULT_INVALID;
    work_t *w;
    app_vault_result_t rc = load_rows(v, &w);
    if (rc != APP_VAULT_OK) return rc;
    if (!w->rows[slot].private_key[0]) rc = APP_VAULT_MISSING;
    else {
        wipe(&w->rows[slot], sizeof(record_t));
#ifdef AGENT_REMOTE_MICROLINK
        ++v->version[slot];
#endif
        rc = commit(v, w);
    }
    release(w);
    return rc;
}
