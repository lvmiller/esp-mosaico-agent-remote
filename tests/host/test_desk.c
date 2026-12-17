// SPDX-License-Identifier: Apache-2.0
#include "desk_internal.h"
#include "app_ssh.h"
#include "vault_storage.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "desk:%d: %s\n", __LINE__, #c); exit(1); } } while (0)
static desk_t *desk;
static unsigned starts, stops;
static bool allowed;
static bool start(void) { ++starts; return true; }
static bool stop(void) { ++stops; return true; }
static desk_net_t local(const char *ip) { return allowed && !strcmp(ip,"127.0.0.1") ? DESK_LOCAL : DESK_DENIED; }
static bool cancelled, resolving, hold, renew_during_lookup;
static uint32_t lookups, generation = 1;
static bool permitted(void) { return !cancelled; }
static uint32_t net_generation(void) { return generation; }
static desk_net_t resolve(const char *name,uint32_t *request,char ip[16])
{
    CHECK(!strcmp(name,"Desk-Test.LOCAL"));
    if (!*request) {
        CHECK(!resolving);
        resolving=true;
        *request=++lookups;
    }
    CHECK(resolving && *request==lookups);
    if (hold) return DESK_WAIT;
    if (renew_during_lookup) ++generation;
    resolving=false;
    *request=0;
    strcpy(ip,"127.0.0.1");
    return DESK_LOCAL;
}
static void cancel_resolve(uint32_t request)
{
    CHECK(resolving && request==lookups);
    resolving=false;
}
static const desk_network_t network = {
    .start=start,.local=local,.stop=stop,.permitted=permitted,
    .resolve=resolve,.cancel_resolve=cancel_resolve,.generation=net_generation,
};
static uint64_t now(void)
{
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static const panel_t *screen(void) { return desk_panel(desk); }
static void press(panel_key_t key, unsigned value, const char *text)
{
    panel_input_t in = {.key=key,.value=value,.token=screen()->token,.epoch=screen()->epoch};
    if (text) { CHECK(strlen(text)<=REMOTE_TEXT); strcpy(in.text,text); }
    desk_step(desk,now(),&in);
    CHECK(screen()->token!=in.token);
}
#define tap(key) press(PANEL_##key,0,NULL)
#define select_row(i) press(PANEL_SELECT,i,NULL)
#define tab(t) press(PANEL_TAB,REMOTE_##t,NULL)
#define type(s) press(PANEL_TEXT,0,s)
static void advance(void)
{
    nanosleep(&(struct timespec){.tv_nsec=1000000},NULL);
    desk_step(desk,now(),NULL);
}
static void wait_for(const char *data, const char *word)
{
    uint64_t end=now()+4500;
    while (!strstr(data,word) && now()<end) advance();
    if (!strstr(data,word)) {
        fprintf(stderr,"desk: timed out waiting for %s on %s\n",word,screen()->heading);
        exit(1);
    }
}
// Substitute the physical microphone only. The route, tickets, upload, parser,
// source adapters, review and lock run against the real desk and SSH client.
static mic_signal_t gesture;
static unsigned recordings, wipes;
static bool denied;
static uint8_t clip[32044];
static mic_signal_t signal_now(void) { return gesture; }
static bool record(mic_signal_t (*signal)(void))
{
    CHECK(signal()==MIC_HOLD && recordings==wipes);
    if (denied) return false;
    ++recordings;
    memcpy(clip,"RIFF\x24\x7d\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0"
           "\x80\x3e\0\0\0\x7d\0\0\x02\0\x10\0data\0\x7d\0\0",44);
    return true;
}
static mic_status_t sample(const uint8_t **wav,size_t *bytes)
{
    CHECK(recordings==wipes+1);
    if (gesture==MIC_HOLD) return MIC_CAPTURING;
    if (gesture==MIC_CANCEL) return MIC_CANCELLED;
    *wav=clip; *bytes=sizeof(clip);
    return MIC_READY;
}
static void reset_mic(void)
{
    CHECK(recordings==wipes+1);
    remote_clear(clip,sizeof(clip));
    ++wipes;
}
static const mic_port_t microphone={record,sample,reset_mic};

static void arm(const char *draft)
{
    press(PANEL_DICTATE,0,draft);
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,"cloud") &&
          strstr(screen()->body,"tester@Desk-Test.LOCAL") && strstr(screen()->body,"default") &&
          strstr(screen()->body,"Build report") && recordings==wipes);
    tap(PRIMARY);
    CHECK(screen()->hold && recordings==wipes);
    gesture=MIC_HOLD;
    tap(HOLD);
}
static void release_clip(void)
{
    CHECK(screen()->recording_since && recordings==wipes+1);
    gesture=MIC_RELEASE;
    wait_for(screen()->secondary,"Transcribe");
    CHECK(!*screen()->primary && recordings==wipes+1);
}
static void dictate(void)
{
    tap(PRIMARY);
    CHECK(screen()->kind==PANEL_INPUT && *screen()->reply);
    denied=true;
    arm("Still typed");
    CHECK(screen()->kind==PANEL_INPUT && !strcmp(screen()->body,"Still typed") && !recordings);
    denied=false;
    arm("Stay local");
    gesture=MIC_CANCEL;
    advance();
    CHECK(screen()->kind==PANEL_INPUT && !strcmp(screen()->body,"Stay local") && recordings==wipes);
    arm("Do not send");
    release_clip();
    panel_input_t stale={.epoch=screen()->epoch,.token=screen()->token,.key=PANEL_SECONDARY};
    tap(BACK);
    CHECK(screen()->kind==PANEL_INPUT && recordings==wipes);
    desk_step(desk,now(),&stale);
    CHECK(screen()->kind==PANEL_INPUT && !strcmp(screen()->body,"Do not send"));

    // A live profile cannot inherit consent for a different slot or connection.
    arm("Bound");
    release_clip();
    CHECK(desk->voice.slot==0 && !desk->hosts[1].links[HERMES]);
    desk->voice.slot=1;
    tap(SECONDARY);
    CHECK(screen()->kind==PANEL_INPUT && !strcmp(screen()->body,"Bound") && recordings==wipes);
    arm("Replaced");
    release_clip();
    ++desk->voice.connection;
    tap(SECONDARY);
    CHECK(screen()->kind==PANEL_INPUT && !strcmp(screen()->body,"Replaced") && recordings==wipes);
    arm("Expired");
    release_clip();
    desk->voice.deadline=now();
    tap(SECONDARY);
    CHECK(screen()->kind==PANEL_INPUT && !strcmp(screen()->body,"Expired") && recordings==wipes);

    arm("Typed");
    release_clip();
    tap(SECONDARY);
    wait_for(screen()->body,"Typed Approve once");
    CHECK(screen()->kind==PANEL_INPUT && recordings==wipes && !*screen()->primary);
    type("Edited: Approve once");
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,"Edited: Approve once") &&
          strstr(screen()->body,"Build report") && !strcmp(screen()->primary,"Send reply"));
    tap(BACK);
    arm("Erase on lock");
    release_clip();
    tap(SECONDARY);
    CHECK(screen()->kind==PANEL_WAIT && recordings==wipes+1);
}
static void show_key(void *ctx, const app_vault_host_t *host, const char *private_key)
{
    (void)ctx;
    CHECK(!storage_contains(private_key) && !strstr(screen()->body,private_key));
    CHECK(strstr(screen()->body,host->public_key));
    puts(host->public_key);
    fflush(stdout);
}
static void verify_gone(void *ctx, const app_vault_host_t *h, const char *key)
{
    (void)ctx; (void)h; (void)key; CHECK(false);
}

// The two real scratch Cores both own "sample / t1". Neither the terminal
// name nor its local address is sufficient to route a reviewed reply.
static void review_reply(unsigned row,const char *label,const char *core)
{
    select_row(row);
    wait_for(screen()->primary,"Reply");
    CHECK(strstr(screen()->body,"scratch-output") && strstr(screen()->destination,label));
    tap(PRIMARY);
    CHECK(screen()->kind==PANEL_INPUT);
    type("check reply");
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,label) &&
          strstr(screen()->body,core) && strstr(screen()->body,"check reply"));
}

static void two_hosts(char **peers)
{
    app_vault_t *vault=NULL;
    char pass[]="synthetic two-host vault";
    CHECK(app_vault_open(&vault,test_store(),true,pass,strlen(pass))==APP_VAULT_OK);
    desk=desk_new(vault,&network,1,now());
    CHECK(desk);
    char labels[2][48];
    for (unsigned i=0;i<2;++i) {
        char **peer=peers+4*i;
        snprintf(labels[i],sizeof(labels[i]),"probe@127.0.0.1:%s",peer[0]);
        tab(HOSTS); select_row(i);
        type("127.0.0.1"); type("probe"); type(peer[0]); type(peer[1]);
        CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,peer[1]));
        tap(PRIMARY);
        CHECK(app_vault_read(vault,i,show_key,NULL)==APP_VAULT_OK);
    }
    CHECK(!starts && getchar()=='+');
    allowed=true;
    for (unsigned i=0;i<2;++i) {
        char **peer=peers+4*i;
        tab(HOSTS); select_row(i); tap(PRIMARY); tap(PRIMARY);
        type(peer[2]); tap(SECONDARY); type(peer[3]); type("probe"); type("");
        CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,labels[i]) && strstr(screen()->body,peer[2]));
        tap(PRIMARY);
        wait_for(screen()->body,"Herdr: Ready");
    }
    tab(SESSIONS);
    wait_for(screen()->rows[1].title,"sample");
    const panel_row_t *rows=screen()->rows;
    CHECK(screen()->online==2 && !strcmp(rows[0].title,rows[1].title) &&
          rows[0].id.session==rows[1].id.session && rows[0].id.host!=rows[1].id.host &&
          strstr(rows[0].origin,labels[0]) && strstr(rows[1].origin,labels[1]));
    review_reply(0,labels[0],peers[2]);
    panel_input_t stale={.key=PANEL_PRIMARY,.epoch=screen()->epoch,.token=screen()->token};
    puts("drop first");
    fflush(stdout);
    CHECK(getchar()=='+');
    uint64_t end=now()+4500;
    while ((screen()->kind!=PANEL_RESULT || screen()->online!=1) && now()<end) advance();
    CHECK(screen()->kind==PANEL_RESULT && screen()->online==1 && !*screen()->primary && !stops);
    tab(SESSIONS);
    CHECK(strstr(screen()->rows[0].origin,labels[1]) && !*screen()->rows[1].title);
    review_reply(0,labels[1],peers[6]);
    // Even with the same row, text and button, the old tap cannot confirm this review.
    desk_step(desk,now(),&stale);
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,labels[1]));
    panel_input_t send={.key=PANEL_PRIMARY,.epoch=screen()->epoch,.token=screen()->token};
    desk_step(desk,now(),&send);
    desk_step(desk,now(),&send);
    wait_for(screen()->body,"accepted");
    CHECK(screen()->kind==PANEL_RESULT);
    tab(SESSIONS);
    end=now()+4500;
    while (screen()->rows[0].status!=REMOTE_WORKING && now()<end) advance();
    CHECK(screen()->rows[0].status==REMOTE_WORKING && strstr(screen()->rows[0].origin,labels[1]));
    desk_idle(desk);
    app_vault_close(&vault);
    desk_step(desk,now(),&send);
    unsigned online,attention;
    desk_counts(desk,&online,&attention);
    CHECK(!screen() && online==1 && !attention && !stops);
    desk_free(desk);
    CHECK(starts==1 && stops==1);
    puts("desk: duplicate terminal IDs, interrupted review, stale tap and single delivery passed");
}

int main(int argc,char **argv)
{
    CHECK(app_ssh_init());
    if (argc==9) {
        two_hosts(argv+1);
        return 0;
    }
    CHECK(argc==3);
    app_vault_t *vault=NULL;
    char pass[]="only synthetic passphrase";
    CHECK(app_vault_open(&vault,test_store(),true,pass,strlen(pass))==APP_VAULT_OK);
    desk=desk_new(vault,&network,1,now());
    CHECK(desk && !starts && !screen()->online);
    desk_set_mic(desk,&microphone,signal_now);
    tab(HOSTS); select_row(0);
    type("bad..name"); CHECK(screen()->kind==PANEL_INPUT);
    type("Desk-Test.LOCAL"); type("tester"); type("65536"); CHECK(screen()->kind==PANEL_INPUT);
    type(argv[1]); type("00"); CHECK(screen()->kind==PANEL_INPUT);
    type(argv[2]); CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,argv[2]));
    CHECK(app_vault_read(vault,0,verify_gone,NULL)==APP_VAULT_MISSING);
    panel_input_t stale={.epoch=1,.token=screen()->token,.key=PANEL_PRIMARY};
    tap(PRIMARY); CHECK(!starts);
    CHECK(app_vault_read(vault,0,show_key,NULL)==APP_VAULT_OK && getchar()=='+');
    tap(BACK); tap(PRIMARY); tap(PRIMARY); type("local");
    CHECK(!starts && screen()->kind==PANEL_REVIEW && strstr(screen()->body,"local"));
    desk_step(desk,now(),&stale); CHECK(!starts && screen()->kind==PANEL_REVIEW);
    tap(PRIMARY); wait_for(screen()->body,"subnet"); CHECK(starts==1 && stops==1 && lookups==1);
    allowed=true;
    renew_during_lookup=true;
    tap(PRIMARY); type("local"); tap(PRIMARY);
    wait_for(screen()->body,"subnet");
    CHECK(starts==2 && stops==2 && lookups==2 && !screen()->online);
    renew_during_lookup=false;
    hold=true;
    tap(PRIMARY); type("local"); tap(SECONDARY); type("/lab/agent"); type("probe"); type(""); tap(PRIMARY);
    wait_for(screen()->body,"Resolving");
    CHECK(resolving && lookups==3);
    cancelled=true;
    hold=false;
    advance();
    CHECK(resolving && !screen()->online);
    desk_idle(desk);
    CHECK(!resolving && stops==3);
    cancelled=false;
    CHECK(desk_resume(desk,vault,2,now()));
    tab(HOSTS); select_row(0); tap(PRIMARY); tap(PRIMARY);
    type("local"); tap(SECONDARY); type("/lab/agent"); type("probe"); type(""); tap(PRIMARY);
    wait_for(screen()->body,"Ready");
    CHECK(lookups==4);
    tap(SECONDARY); CHECK(screen()->kind==PANEL_REVIEW); tap(PRIMARY);
    wait_for(screen()->body,"denied");
    CHECK(screen()->online==1);
    tap(SECONDARY); tap(PRIMARY);
    tap(BACK); tap(BACK); tab(SESSIONS);
    wait_for(screen()->rows[0].title,"Build report");
    uint64_t end=now()+4500;
    while (screen()->pages<13 && now()<end) advance();
    CHECK(screen()->pages>=13 && screen()->online==1 && starts==4);
    press(PANEL_PAGE,1,NULL); CHECK(strstr(screen()->rows[0].title,"Fixture"));
    select_row(0); wait_for(screen()->primary,"Transcript"); tap(PRIMARY);
    CHECK(strstr(screen()->body,"Pinned transcript"));
    tab(SESSIONS); select_row(0); wait_for(screen()->body,"Disposable output");
    dictate();
    stale=(panel_input_t){.epoch=screen()->epoch,.token=screen()->token,.key=PANEL_PRIMARY};
    desk_idle(desk); app_vault_close(&vault);
    CHECK(!desk_panel(desk) && stops==3 && recordings==wipes && !clip[0]);
    desk_step(desk,now(),&stale); CHECK(!desk_panel(desk));
    char again[]="only synthetic passphrase";
    CHECK(app_vault_open(&vault,test_store(),false,again,strlen(again))==APP_VAULT_OK);
    CHECK(desk_resume(desk,vault,3,now()));
    desk_step(desk,now(),&stale); CHECK(screen()->epoch==3 && screen()->tab==REMOTE_HOME);
    tab(HOSTS); select_row(0); tap(PRIMARY);
    wait_for(screen()->body,"Herdr: Ready");
    wait_for(screen()->body,"Hermes: Ready");
    tap(PRIMARY); tap(PRIMARY); tap(SECONDARY); tap(PRIMARY);
    CHECK(stops==4);
    // No available profile: typing still works. Then lose Wi-Fi with a
    // real, authorized profile and a pending recording on the local device.
    tap(PRIMARY); type("local"); tap(SECONDARY); type("/lab/agent"); type("probe"); type(""); tap(PRIMARY);
    wait_for(screen()->body,"Ready");
    tab(SESSIONS); select_row(0); wait_for(screen()->body,"Disposable output");
    tap(PRIMARY);
    press(PANEL_DICTATE,0,"Keyboard");
    CHECK(screen()->kind==PANEL_INPUT && !strcmp(screen()->body,"Keyboard") && recordings==wipes);
    type("Keyboard reply");
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,"Keyboard reply"));
    tab(HOSTS); select_row(0); tap(PRIMARY); tap(SECONDARY); tap(PRIMARY);
    wait_for(screen()->body,"Hermes: Ready");
    tab(SESSIONS);
    end=now()+4500;
    while (screen()->pages<13 && now()<end) advance();
    CHECK(screen()->pages>=13);
    select_row(0); wait_for(screen()->body,"Disposable output");
    tap(PRIMARY); arm("Drop on disconnect"); release_clip();
    ++generation; // The lease changed even though the numeric peer still looks local.
    desk->next_check=now()+950;
    tap(SECONDARY);
    CHECK(strstr(screen()->body,"Network lost") && !*screen()->reply && recordings==wipes);
    CHECK(!screen()->online && stops==5);
    tab(HOSTS); select_row(0); tap(PRIMARY);
    tap(BACK); tap(SECONDARY); tap(SECONDARY); tap(SECONDARY);
    CHECK(screen()->kind==PANEL_REVIEW);
    panel_input_t forget={.epoch=3,.token=screen()->token,.key=PANEL_PRIMARY};
    cancelled=true;
    desk_step(desk,now(),&forget);
    CHECK(screen()->kind==PANEL_REVIEW && screen()->token==forget.token);
    cancelled=false;
    tap(PRIMARY);
    CHECK(app_vault_read(vault,0,verify_gone,NULL)==APP_VAULT_MISSING);
    desk_free(desk); app_vault_close(&vault);
    puts("desk: two SSH services, scoped dictation, editable draft, cancellation, loss, lock and forget passed");
    return 0;
}
