// SPDX-License-Identifier: Apache-2.0
#include "desk_scan.h"
#include "app_ssh.h"
#include "vault_storage.h"
#include <assert.h>
#include <stdio.h>

#define PIN "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define CORE_ID "0123456789abcdef0123456789abcdef"
#define HOST "abcdefghijklmnopqrstuvwxyza123456789012.local"
#define CODE "MOSAICO1|" HOST "|65535|abcdefghijklmnopqrst|" PIN "|" CORE_ID
static bool active, unavailable;
static const char *next;
static bool begin(void) { assert(!active); active=!unavailable; return active; }
static void cancel(void) { active=false; next=NULL; }
static app_scan_result_t poll(char *out)
{
    assert(active);
    if (!next) return APP_SCAN_WAIT;
    assert(strlen(next)<=APP_SCAN_MAX);
    strcpy(out,next);
    cancel();
    return APP_SCAN_FOUND;
}
static const desk_scanner_t camera={begin,poll,cancel};
static const desk_network_t network={0};
static desk_t *d;
static uint64_t now=1;
static const panel_t *panel(void) { return desk_panel(d); }
static void send_key(panel_key_t key,unsigned value,const char *text)
{
    panel_input_t in={.key=key,.epoch=panel()->epoch,.token=panel()->token,.value=value};
    if (text) strcpy(in.text,text);
    desk_step(d,++now,&in);
}
#define select_row(i) send_key(PANEL_SELECT,i,NULL)
#define tap(k) send_key(PANEL_##k,0,NULL)
#define type(s) send_key(PANEL_TEXT,0,s)
static void hosts(void) { send_key(PANEL_TAB,REMOTE_HOSTS,NULL); }
static void scan(const char *code)
{
    unsigned i=0;
    while (i<3 && strcmp(panel()->rows[i].title,"Scan QR")) i++;
    assert(i<3);
    select_row(i);
    if (unavailable) return;
    assert(active && panel()->kind==PANEL_SCAN);
    next=code;
    desk_step(d,++now,NULL);
}
static void check_record(void *ctx,const app_vault_host_t *host,const char *key)
{
    (void)ctx;
    assert(!strcmp(host->address,HOST) && host->port==65535 && host->pin[31]==0xef);
    assert(!strcmp(panel()->body,host->public_key) && !strstr(panel()->body,key));
}
int main(void)
{
    assert(app_ssh_init());
    app_vault_t *vault=NULL;
    char pass[]="disposable test credential";
    assert(app_vault_open(&vault,test_store(),true,pass,strlen(pass))==APP_VAULT_OK);
    d=desk_new(vault,&network,1,now);assert(d);desk_set_scanner(d,&camera);
    hosts();select_row(0);type("OFFICE-PC");assert(!strcmp(panel()->subject,"SSH username"));tap(BACK);
    select_row(0);type("192.0.2.194");type("lab");type("");type(PIN);
    assert(panel()->kind==PANEL_REVIEW && strstr(panel()->body,"lab@192.0.2.194:22"));tap(BACK);
    const char *bad[]={"https://example.com", "MOSAICO2|mac|22|lab|" PIN "|", "MOSAICO1|mac|22|lab|" PIN,
        "MOSAICO1|bad..name|22|lab|" PIN "|", "MOSAICO1|mac|0|lab|" PIN "|", "MOSAICO1|mac|65536|lab|" PIN "|",
        "MOSAICO1|mac|22|bad;id|" PIN "|", "MOSAICO1|mac|22|lab|abcd|", "MOSAICO1|mac|22|lab|" PIN "|bad",
        "MOSAICO1|mac|22|lab|" PIN "||", CODE "|cmd"};
    for (unsigned i=0;i<sizeof(bad)/sizeof(*bad);i++) {
        scan(bad[i]);assert(!active && panel()->kind==PANEL_RESULT && !*panel()->primary);tap(BACK);
    }
    unavailable=true;scan(NULL);assert(panel()->kind==PANEL_RESULT);tap(BACK);unavailable=false;
    scan(NULL);next=CODE;tap(BACK);assert(!active && panel()->kind==PANEL_LIST);
    scan(NULL);next=CODE;now+=45000;desk_step(d,now,NULL);assert(!active && panel()->kind==PANEL_RESULT);tap(BACK);
    scan(NULL);desk_idle(d);assert(!active && !panel());assert(desk_resume(d,vault,2,++now));hosts();
    scan(CODE);assert(panel()->kind==PANEL_REVIEW && strstr(panel()->body,CORE_ID) && strstr(panel()->body,PIN));
    panel_input_t stale={.key=PANEL_PRIMARY,.epoch=panel()->epoch,.token=panel()->token};
    tap(BACK);scan(CODE);desk_step(d,++now,&stale);
    assert(panel()->kind==PANEL_REVIEW && app_vault_read(vault,0,check_record,NULL)==APP_VAULT_MISSING);
    tap(PRIMARY);assert(strstr(panel()->body,"ssh-ed25519 "));tap(PRIMARY);
    assert(panel()->kind==PANEL_QR && app_vault_read(vault,0,check_record,NULL)==APP_VAULT_OK);
    tap(BACK);tap(BACK);tap(PRIMARY);tap(PRIMARY);
    assert(panel()->kind==PANEL_INPUT && !strcmp(panel()->body,CORE_ID));type(CORE_ID);
    assert(strstr(panel()->body,"abcdefghijklmnopqrst@" HOST ":65535") && strstr(panel()->body,CORE_ID));
    desk_idle(d);assert(desk_resume(d,vault,3,++now));hosts();select_row(0);tap(PRIMARY);tap(PRIMARY);
    assert(panel()->kind==PANEL_INPUT && !*panel()->body);
    hosts();scan("MOSAICO1|" HOST "|65535|abcdefghijklmnopqrst|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|" CORE_ID);
    assert(panel()->kind==PANEL_RESULT && strstr(panel()->body,"pin changed"));tap(BACK);
    scan("MOSAICO1|" HOST "|65535|other|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|");
    assert(panel()->kind==PANEL_RESULT && strstr(panel()->body,"pin changed"));tap(BACK);
    select_row(1);type("abcdefghijklmnopqrstuvwxyza123456789012");type("other");type("65535");
    type("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert(panel()->kind==PANEL_RESULT && strstr(panel()->body,"pin changed"));tap(BACK);
    hosts();scan(CODE);assert(!strcmp(panel()->primary,"Use Core ID"));tap(PRIMARY);
    tap(PRIMARY);tap(PRIMARY);assert(!strcmp(panel()->body,CORE_ID));
    hosts();scan("MOSAICO1|office|22|tester|" PIN "|");assert(panel()->kind==PANEL_REVIEW);
    desk_free(d);app_vault_close(&vault);
    puts("Pairing: manual, scan review, cancellation, timeout, lock, key QR and rescan passed");
}
