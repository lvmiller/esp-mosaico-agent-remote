// SPDX-License-Identifier: Apache-2.0
#include "desk_internal.h"
#include "vault_storage.h"
#include <assert.h>
#include <stdio.h>
#include <time.h>

static desk_t *desk;
static unsigned starts,stops;
static bool start(void) { ++starts; return true; }
static bool stop(void) { ++stops; return true; }
static desk_net_t local(const char *ip) { return !strcmp(ip,"127.0.0.1") ? DESK_LOCAL : DESK_DENIED; }
static const desk_network_t network={.start=start,.local=local,.stop=stop};
static uint64_t now(void)
{
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static const panel_t *panel(void) { return desk_panel(desk); }
static void input(panel_key_t key,unsigned value,const char *text)
{
    panel_input_t ev={.token=panel()->token,.epoch=panel()->epoch,.key=key,.value=value};
    if (text) { assert(strlen(text)<=REMOTE_TEXT); strcpy(ev.text,text); }
    desk_step(desk,now(),&ev);
}
#define press(k) input(PANEL_##k,0,NULL)
#define tab(k) input(PANEL_TAB,REMOTE_##k,NULL)
#define enter(s) input(PANEL_TEXT,0,s)
static void wait_for(const char *value,const char *expected)
{
    uint64_t end=now()+4500;
    while (!strstr(value,expected) && now()<end) {
        nanosleep(&(struct timespec){.tv_nsec=1000000},NULL);
        desk_step(desk,now(),NULL);
    }
    if (!strstr(value,expected)) fprintf(stderr,"Waiting for '%s' on %s: %s\n",expected,panel()->heading,value);
    assert(strstr(value,expected));
}

static void run_again(void)
{
    tab(MODELS); press(SELECT); enter("/lab/mosaico"); press(PRIMARY);
    wait_for(panel()->rows[0].title,"Run Codex agent");
    press(SELECT); press(SECONDARY); press(PRIMARY); enter("Show the test summary"); press(PRIMARY);
}

int main(int argc,char **argv)
{
    assert(argc==3 && app_ssh_init());
    app_vault_t *vault=NULL;
    char pass[]="synthetic profile vault";
    assert(app_vault_open(&vault,test_store(),true,pass,strlen(pass))==APP_VAULT_OK);
    desk=desk_new(vault,&network,1,now());
    assert(desk);
    tab(MODELS); press(SELECT);
    assert(!*panel()->primary && !*panel()->secondary && strstr(panel()->body,"Nothing was sent"));
    tab(HOSTS); press(SELECT); enter("127.0.0.1"); enter("tester"); enter(argv[1]); enter(argv[2]); press(PRIMARY);
    puts(desk->hosts[0].meta.public_key); fflush(stdout); assert(getchar()=='+');
    tab(MODELS); press(SELECT); enter("/home/tester"); assert(panel()->kind==PANEL_INPUT);
    enter("/lab/mosaico"); assert(panel()->kind==PANEL_REVIEW && !starts && strstr(panel()->body,"tester@127.0.0.1"));
    press(PRIMARY);
    wait_for(panel()->rows[0].title,"Run Codex agent");
    assert(starts==1 && panel()->online==1);
    tab(HOSTS); press(SELECT); press(SECONDARY); press(SECONDARY);
    assert(!*panel()->primary && !*panel()->secondary && strstr(panel()->body,"Disconnect all"));
    tab(MODELS); press(SELECT);
    assert(strstr(panel()->body,"fixture-one"));
    press(SECONDARY); assert(strstr(panel()->body,"fixture-two"));
    press(PRIMARY); assert(panel()->kind==PANEL_INPUT);
    enter("Never send this"); assert(panel()->kind==PANEL_REVIEW);
    panel_input_t old={.token=panel()->token,.epoch=1,.key=PANEL_PRIMARY};
    press(BACK); assert(panel()->kind==PANEL_INPUT);
    enter("Show the test summary");
    desk_step(desk,now(),&old);
    assert(panel()->kind==PANEL_REVIEW && strstr(panel()->body,"fixture-two") && strstr(panel()->body,"OpenAI") &&
           strstr(panel()->body,"/lab/mosaico") && strstr(panel()->body,"API key") && strstr(panel()->body,"tester@127.0.0.1") &&
           strstr(panel()->body,"Show the test summary") && !strstr(panel()->body,"Never send this"));
    press(PRIMARY);
    wait_for(panel()->body,"Partial answer");
    assert(!strstr(panel()->body,"unrelated") && !strstr(panel()->body,"stderr"));
    press(BACK); tab(SESSIONS); press(SELECT); assert(!strcmp(panel()->primary,"Stop"));
    press(PRIMARY); assert(panel()->kind==PANEL_REVIEW && strstr(panel()->body,"fixture-two"));
    press(PRIMARY); wait_for(panel()->subject,"Interrupted");
    assert(!panel()->online && stops==1);
    press(BACK); tab(MODELS);
    assert(!strcmp(panel()->rows[1].title,"Dismiss Codex result"));
    input(PANEL_SELECT,1,NULL); assert(!strcmp(panel()->primary,"Dismiss")); press(PRIMARY);
    run_again();
    wait_for(panel()->body,"Model reroute");
    assert(strstr(panel()->body,"Unknown outcome") && !panel()->online);
    press(BACK); tab(MODELS);
    assert(strstr(panel()->rows[0].origin,"Model reroute"));
    run_again();
    wait_for(panel()->body,"Final answer");
    assert(!panel()->online && panel()->kind==PANEL_RESULT);
    desk_idle(desk); app_vault_close(&vault);
    assert(!desk_panel(desk) && !desk->hosts[0].links[CODEX] && stops==3);
    char again[]="synthetic profile vault";
    assert(app_vault_open(&vault,test_store(),false,again,strlen(again))==APP_VAULT_OK);
    assert(desk_resume(desk,vault,3,now()));
    desk_step(desk,now(),&old); tab(MODELS);
    assert(!panel()->online && !strcmp(panel()->rows[0].title,"Connect Codex agent") && starts==3);
    desk_free(desk); app_vault_close(&vault);
    puts("Codex-only SSH: review, stream, interruption, reroute, final answer on EOF and idle lock passed");
    return 0;
}
