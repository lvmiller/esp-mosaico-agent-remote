// SPDX-License-Identifier: Apache-2.0
#include "hermes.h"
#include <psa/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"sessions %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define READY "{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"type\":\"gateway.ready\",\"payload\":{\"session_authority\":true}}}"
#define ROSTER "{\"profiles\":[{\"name\":\"default\",\"path\":\"/lab\"},{\"name\":\"other\",\"path\":\"/other\"},{\"name\":\"away\",\"path\":\"/away\"}]}"
#define CAPS "[\"event-replay-v1\",\"session-list-picker-v1\",\"session-list-cursor-v1\",\"local-cli-create-v1\",\"durable-admission-v1\",\"session-transcript-v1\"]"
#define DESCRIBE(path) "{\"profile_id\":\"" path "\",\"instance_id\":\"gw\",\"authority_epoch\":4,\"capabilities\":" CAPS ",\"session_create\":{\"sources\":[\"cli\"],\"parameters\":[\"request_id\",\"source\"]}}"
#define ROW(id) "{\"id\":\"" id "\",\"session_id\":\"" id "\",\"title\":\"same\",\"running\":false}"
#define LIVE "{\"scope\":\"live\",\"sessions\":[" ROW("s1") "]}"
#define STORED "{\"scope\":\"stored\",\"sessions\":[" ROW("s1") "],\"next_cursor\":\"p2\"}"
#define END "{\"scope\":\"stored\",\"sessions\":[" ROW("s2") "],\"next_cursor\":null}"
#define EMPTY "{\"scope\":\"stored\",\"sessions\":[],\"next_cursor\":null}"
#define SNAP_AT(state,prompts,seq) "{\"session_id\":\"s1\",\"stored_session_id\":\"s1\",\"info\":{\"profile_id\":\"/lab\"},\"subscription_id\":\"sub\",\"execution_generation\":7,\"running\":" state ",\"authority_epoch\":4,\"last_sequence\":" seq ",\"replay_epoch\":\"r\",\"open_requests\":[],\"pending\":[],\"prompts\":" prompts "}"
#define SNAP(state,prompts) SNAP_AT(state,prompts,"8")
#define REPLAY "{\"events\":[],\"last_sequence\":8,\"latest_seq\":8,\"snapshot_required\":false,\"truncated\":false,\"replay_epoch\":\"r\",\"open_requests\":[]}"
#define ASK(id,cmd) "{\"kind\":\"approval\",\"prompt_id\":\"" id "\",\"execution_generation\":7,\"command\":\"" cmd "\",\"description\":\"List fixture files\",\"choices\":[\"once\",\"always\",\"deny\"],\"timeout_s\":10}"
#define PROMPT(cmd) ASK("p",cmd)
#define EV(seq,gen,type,body) "{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"session_id\":\"s1\",\"replay_epoch\":\"r\",\"seq\":" seq ",\"execution_generation\":" gen ",\"type\":\"" type "\",\"payload\":" body "}}"
#define RECEIPT "{\"admission_id\":\"ad1\",\"status\":\"started\",\"ref\":{\"session_id\":\"s1\",\"profile_id\":\"/lab\"},\"authority_epoch\":4,\"execution_generation\":7}"
static remote_state_t ui;
static const hm_preset_t preset = {"Safe test", "default", "cli"};
static hm_config_t config = {.host=8,.connection=1,.label="Lab",.owner=&ui,.presets=&preset,.preset_count=1};
static const hm_scope_t scope = {.instance="gw",.primary="/lab",.epoch=4,.interactive=true};
static hermes_t *h;
static hm_review_t review;

static bool incoming(const char *text)
{
    char buf[4096];
    CHECK(strlen(text)<sizeof(buf));
    strcpy(buf,text);
    return hm_receive(h,buf,strlen(buf));
}
static unsigned take(const char *method)
{
    const char *s = hm_output(h);
    CHECK(s && strstr(s,method));
    const char *id = strstr(s,"\"id\":");
    CHECK(id);
    unsigned n = (unsigned)strtoul(id+5,NULL,10);
    CHECK(hm_written(h,true) && !hm_output(h));
    return n;
}
static void reply(const char *method,const char *body,bool failure)
{
    char buf[3500];
    snprintf(buf,sizeof(buf),"{\"jsonrpc\":\"2.0\",\"id\":%u,\"%s\":%s}",take(method),failure?"error":"result",body);
    CHECK(incoming(buf));
}
#define ok(method,body) reply(method,body,false)
#define err(method,reason) reply(method,"{\"code\":4001,\"message\":\"" reason "\",\"data\":{\"reason\":\"" reason "\"}}",true)
static void start(bool multi)
{
    ui=(remote_state_t){0};
    CHECK(remote_apply(&ui,&(remote_event_t){.kind=REMOTE_UNLOCK,.now=100}));
    ++config.connection;
    hm_scope_t s=scope;
    s.interactive=multi;
    h=hm_new(&config,&s,100);
    CHECK(h && incoming(READY));
    CHECK(strstr(hm_output(h),"\"server_requests\":true"));
    ok("client.capabilities","{\"server_requests\":[\"approval\"]}");
    ok("profiles.list",ROSTER);
    ok("runtime.describe",DESCRIBE("/lab"));
    CHECK(strstr(hm_output(h),"\"profile\":\"default\""));
    ok("session.list",LIVE);
    CHECK(strstr(hm_output(h),"\"include_hidden\":true") && strstr(hm_output(h),"\"picker\":true"));
    ok("session.list",STORED);
    CHECK(strstr(hm_output(h),"\"cursor\":\"p2\""));
    ok("session.list",END);
    if (multi) {
        CHECK(strstr(hm_output(h),"\"profile\":\"other\""));
        ok("runtime.describe",DESCRIBE("/other"));
        ok("session.list",LIVE);
        ok("session.list",END);
        err("runtime.describe","profile_mismatch");
    }
    CHECK(hm_idle(h) && hm_profile_count(h)==3);
    CHECK(hermes_catalog_count(hm_catalog(h,0))==2 && hm_profile(h,2)->status==HM_SEPARATE);
    CHECK(!hm_resume(h,2,"s1"));
    if (multi) CHECK(hermes_catalog_count(hm_catalog(h,1))==2);
    else CHECK(!hm_catalog(h,1));
}
static void attach(const char *snapshot)
{
    CHECK(hm_resume(h,0,"s1") && strstr(hm_output(h),"\"omit_messages\":true"));
    ok("session.resume",snapshot);
    CHECK(strstr(hm_output(h),"\"last_sequence\":8") && strstr(hm_output(h),"\"replay_epoch\":\"r\""));
    ok("session.events.since",REPLAY);
    CHECK(hm_current(h) && hm_current(h)->generation==7);
}
static void send_action(hm_action_t action,const char *text)
{
    CHECK(hm_prepare(h,action,text,&review));
    CHECK(hm_confirm(h,&review) && !hm_confirm(h,&review));
}
static void browse(void)
{
    start(true);
    CHECK(hm_history(h,1,"s1",false));
    CHECK(strstr(hm_output(h),"\"profile\":\"other\"") && strstr(hm_output(h),"\"order\":\"latest\""));
    ok("session.transcript","{\"session_id\":\"s1\",\"rows\":[{\"role\":\"user\",\"text\":\"example\",\"row_kind\":\"message\",\"truncated\":true}],\"reset\":true,\"next_cursor\":\"older\"}");
    CHECK(hm_page(h)->count==1 && hm_page(h)->rows[0].partial && hm_page(h)->more);
    CHECK(!hm_history(h,0,"s1",true) && hm_history(h,1,"s1",true));
    ok("session.transcript","{\"session_id\":\"s1\",\"rows\":[],\"reset\":false,\"next_cursor\":null}");
    CHECK(!hm_page(h)->more && !hm_history(h,1,"s1",true));
    CHECK(hm_resume(h,1,"s1"));
    err("session.resume","permission_denied");
    CHECK(!hm_current(h) && hm_outcome(h)==HM_VIEW_ONLY && !hm_prepare(h,HM_SEND,"no",&review));
    CHECK(hm_search(h,1,"a\"b") && strstr(hm_output(h),"\"query\":\"a\\\"b\""));
    ok("session.list",STORED);
    ok("session.list",STORED);
    CHECK(hm_profile(h,1)->status==HM_INCOMPLETE && hm_catalog(h,0));
    CHECK(hm_visibility(h,0) && strstr(hm_output(h),"\"include_hidden\":false"));
    ok("session.list",END);
    ok("session.info","{\"profile_id\":\"/lab\",\"archived\":false}");
    err("session.info","permission_denied");
    CHECK(hm_idle(h) && hm_profile(h,0)->metadata_partial);
    hm_free(h);
}
static void actions(void)
{
    start(false);
    attach(SNAP("false","[]"));
    send_action(HM_SEND,"quote \"it\"");
    CHECK(strstr(hm_output(h),"submission_id") && strstr(hm_output(h),"quote \\\"it\\\""));
    ok("prompt.submit",RECEIPT);
    CHECK(hm_outcome(h)==HM_ACCEPTED && hm_receipt(h));
    ok("prompt.receipt",RECEIPT);
    CHECK(hm_outcome(h)==HM_ACCEPTED && !hm_prepare(h,HM_SEND,"again",&review));
    CHECK(hm_detach(h) && strstr(hm_output(h),"\"subscription_id\":\"sub\""));
    ok("session.detach","{\"session_id\":\"s1\",\"subscription_id\":\"sub\",\"detached\":true}");
    CHECK(!hm_can_start_model(h,0) && !hm_output(h)); // No explicit provider/model support.
    hm_free(h);
    start(false);
    attach(SNAP("true","[]"));
    send_action(HM_STOP,NULL);
    CHECK(strstr(hm_output(h),"\"execution_generation\":7"));
    take("session.interrupt");
    hm_disconnect(h);
    CHECK(hm_outcome(h)==HM_UNKNOWN && !hm_current(h) && !hm_output(h));
    hm_free(h);
}
static void reconnect(void)
{
    start(false);
    attach(SNAP("false","[]"));
    send_action(HM_SEND,"hello");
    take("prompt.submit");
    hm_checkpoint_t saved;
    CHECK(hm_checkpoint(h,&saved));
    hm_disconnect(h);
    CHECK(hm_outcome(h)==HM_UNKNOWN);
    hm_free(h);
    start(false);
    ++saved.epoch;
    CHECK(!hm_recover(h,&saved));
    --saved.epoch;
    ++saved.owner_epoch;
    CHECK(!hm_recover(h,&saved));
    --saved.owner_epoch;
    CHECK(hm_recover(h,&saved));
    CHECK(strstr(hm_output(h),"session.events.since") && !strstr(hm_output(h),"prompt.submit"));
    char replay[1024];
    snprintf(replay,sizeof(replay),"{\"events\":[{\"session_id\":\"s1\",\"seq\":9,\"replay_epoch\":\"r\",\"type\":\"message.complete\",\"execution_generation\":7,\"admission_id\":\"ad1\",\"payload\":{\"persisted_turn\":{\"submission_id\":\"%s\"}}}],\"latest_seq\":9,\"truncated\":false,\"snapshot_required\":false,\"replay_epoch\":\"r\",\"open_requests\":[]}",saved.submission);
    ok("session.events.since",replay);
    ok("session.resume",SNAP_AT("false","[]","9"));
    CHECK(strstr(hm_output(h),"\"admission_id\":\"ad1\""));
    ok("prompt.receipt",RECEIPT);
    CHECK(hm_outcome(h)==HM_SETTLED && !hm_output(h) && !hm_current(h)->running);
    hm_free(h);
}
static void permissions(void)
{
    start(false);
    attach(SNAP("true","[" PROMPT("ls") "]"));
    CHECK(hm_prepare(h,HM_ONCE,NULL,&review) && !strcmp(review.command,"ls"));
    CHECK(incoming(EV("9","7","approval.request",PROMPT("ls -l"))) && !hm_confirm(h,&review));
    CHECK(hm_prepare(h,HM_DENY,NULL,&review));
    CHECK(incoming(EV("10","7","approval.settled","{\"prompt_id\":\"p\"}")) && !hm_confirm(h,&review));
    CHECK(!hm_output(h) && !hm_prepare(h,HM_ONCE,NULL,&review));
    CHECK(incoming(EV("11","7","approval.request",PROMPT("ls"))));
    CHECK(!hm_prepare(h,HM_ONCE,NULL,&review));
    CHECK(incoming(EV("12","7","approval.request",ASK("q","ls"))));
    send_action(HM_ONCE,NULL);
    CHECK(strstr(hm_output(h),"\"choice\":\"once\"") && !strstr(hm_output(h),"always"));
    ok("approval.respond","{\"prompt_id\":\"q\",\"status\":\"already_resolved\"}");
    CHECK(hm_outcome(h)==HM_FAILED);
    CHECK(incoming(EV("13","7","approval.request",ASK("r","ls"))));
    CHECK(hm_prepare(h,HM_ONCE,NULL,&review));
    CHECK(hm_tick(h,10100) && !hm_confirm(h,&review));
    CHECK(incoming(EV("14","7","approval.request",ASK("r","ls"))));
    CHECK(!hm_prepare(h,HM_ONCE,NULL,&review));
    CHECK(incoming(EV("15","7","approval.request",ASK("t","***"))));
    CHECK(!hm_prepare(h,HM_ONCE,NULL,&review) && hm_current(h)->computer_only);
    CHECK(incoming(EV("16","7","approval.request",ASK("u","ls"))));
    CHECK(hm_prepare(h,HM_ONCE,NULL,&review));
    CHECK(incoming(EV("17","8","message.start","{}")) && !hm_confirm(h,&review));
    hm_free(h);
    start(false);
    attach(SNAP("true","[" PROMPT("ls") "]"));
    send_action(HM_DENY,NULL);
    CHECK(strstr(hm_output(h),"\"choice\":\"deny\""));
    CHECK(remote_apply(&ui,&(remote_event_t){.kind=REMOTE_LOCK}));
    CHECK(!hm_output(h) && !hm_tick(h,200) && !hm_current(h) && !hm_catalog(h,0));
    hm_free(h);
}
static void competing_requests(void)
{
    const char *request="{\"jsonrpc\":\"2.0\",\"method\":\"approval\",\"id\":\"srq-abc\",\"params\":"
        "{\"session_id\":\"s1\",\"request_id\":\"abc\",\"command\":\"ls\",\"description\":\"Show files\","
        "\"choices\":[\"once\",\"deny\"]}}";
    start(false);
    attach(SNAP("true","[]"));
    CHECK(incoming(request) && hm_prepare(h,HM_DENY,NULL,&review));
    CHECK(incoming(EV("9","7","request.cancel","{\"id\":\"srq-abc\"}")) && !hm_confirm(h,&review));
    CHECK(!hm_output(h));
    CHECK(incoming(request) && !hm_prepare(h,HM_DENY,NULL,&review));
    hm_free(h);
    start(false);
    attach(SNAP("true","[]"));
    CHECK(incoming(EV("9","7","request.cancel","{\"id\":\"srq-abc\"}")));
    CHECK(incoming(request) && !hm_prepare(h,HM_DENY,NULL,&review));
    CHECK(!hm_prepare(h,HM_ONCE,NULL,&review) && !hm_output(h));
    hm_free(h);
    start(false);
    attach(SNAP("true","[]"));
    CHECK(incoming(request));
    send_action(HM_DENY,NULL);
    CHECK(strstr(hm_output(h),"\"id\":\"srq-abc\"") && !strstr(hm_output(h),"approval.respond"));
    CHECK(hm_written(h,true) && hm_outcome(h)==HM_UNKNOWN && !hm_output(h));
    hm_free(h);
    start(false);
    attach(SNAP("true","[" PROMPT("ls") "]"));
    send_action(HM_ONCE,NULL);
    CHECK(!incoming(EV("9","7","approval.settled","{\"prompt_id\":\"p\"}")) && !hm_output(h));
    hm_free(h);
    start(false);
    attach(SNAP("true","[]"));
    CHECK(incoming(EV("9","7","approval.request","{\"kind\":\"approval\",\"prompt_id\":\"e\",\"execution_generation\":7,"
        "\"command\":\"Edit note\",\"description\":\"Replace note\",\"choices\":[\"once\"],\"edit\":{\"tool_name\":\"write_file\","
        "\"path\":\"note\",\"paths\":[],\"old_text\":\"old\",\"new_text\":\"new\",\"arguments\":{\"path\":\"note\",\"content\":\"new\"}}}")));
    CHECK(hm_prepare(h,HM_ONCE,NULL,&review) && strstr(review.command,"old") && strstr(review.command,"new"));
    CHECK(!hm_prepare(h,HM_DENY,NULL,&review));
    hm_free(h);
}

static void stale_decisions(void)
{
    start(false);
    attach(SNAP("true","[]"));
    CHECK(incoming(EV("9","7","approval.settled","{\"prompt_id\":\"early\"}")));
    CHECK(incoming(EV("10","7","approval.request",ASK("early","ls"))));
    CHECK(!hm_prepare(h,HM_ONCE,NULL,&review) && !hm_prepare(h,HM_DENY,NULL,&review));
    CHECK(incoming(EV("11","7","message.complete","{}")));
    CHECK(incoming(EV("12","7","approval.request",ASK("late","ls"))));
    CHECK(!hm_prepare(h,HM_ONCE,NULL,&review) && !hm_prepare(h,HM_DENY,NULL,&review) && !hm_output(h));
    CHECK(incoming(EV("13","8","message.start","{}")));
    CHECK(incoming(EV("14","8","approval.request","{\"kind\":\"approval\",\"prompt_id\":\"fresh\","
        "\"execution_generation\":8,\"description\":\"Show files\",\"command\":\"ls\",\"choices\":[\"deny\"]}")));
    CHECK(hm_prepare(h,HM_DENY,NULL,&review) && review.generation==8);
    hm_free(h);

    // Both profiles have s1 on the same authority, with matching sequence numbers.
    start(true);
    CHECK(hm_resume(h,0,"s1"));
    ok("session.resume",SNAP("true","[]"));
    char wire[1024];
    snprintf(wire,sizeof(wire),"{\"jsonrpc\":\"2.0\",\"id\":%u,\"result\":{\"events\":[{\"session_id\":\"s1\","
        "\"profile_id\":\"/other\",\"seq\":9,\"replay_epoch\":\"r\",\"type\":\"approval.request\","
        "\"execution_generation\":7,\"payload\":" PROMPT("ls") "}],\"latest_seq\":9,\"truncated\":false,"
        "\"snapshot_required\":false,\"replay_epoch\":\"r\",\"open_requests\":[]}}",take("session.events.since"));
    CHECK(!incoming(wire) && !hm_current(h) && !hm_output(h));
    CHECK(!hm_prepare(h,HM_ONCE,NULL,&review) && !hm_prepare(h,HM_DENY,NULL,&review));
    hm_free(h);
}

static void ordering(void)
{
    start(false);
    attach(SNAP("true","[" PROMPT("ls") "]"));
    CHECK(incoming(EV("9","null","message.complete","{\"outcome\":\"cancelled\"}")));
    CHECK(hm_current(h)->running && hm_current(h)->once);
    CHECK(hm_tick(h,20100));
    ok("\"ping\"","{\"pong\":true}");
    CHECK(hm_idle(h));
    hm_free(h);
    start(false);
    attach(SNAP("false","[]"));
    send_action(HM_SEND,"stop");
    ok("prompt.submit","{\"voice_stopped\":true}");
    CHECK(hm_idle(h) && hm_outcome(h)==HM_FAILED && !hm_receipt(h));
    send_action(HM_SEND,"test");
    ok("prompt.submit",RECEIPT);
    send_action(HM_STOP,NULL);
    take("session.interrupt");
    hm_checkpoint_t saved;
    CHECK(hm_checkpoint(h,&saved));
    hm_free(h);
    start(false);
    CHECK(hm_recover(h,&saved));
    ok("session.events.since",REPLAY);
    ok("session.resume",SNAP("true","[]"));
    CHECK(hm_idle(h) && hm_outcome(h)==HM_UNKNOWN && !hm_receipt(h));
    hm_free(h);
    start(false);
    attach(SNAP("false","[]"));
    send_action(HM_SEND,"lost");
    take("prompt.submit");
    CHECK(!hm_tick(h,30100) && !hm_current(h) && !hm_output(h));
    CHECK(hm_checkpoint(h,&saved) && *saved.submission && saved.outcome==HM_UNKNOWN);
    CHECK(remote_apply(&ui,&(remote_event_t){.kind=REMOTE_LOCK}) && !hm_checkpoint(h,&saved));
    hm_free(h);
}

int main(void)
{
    CHECK(psa_crypto_init()==PSA_SUCCESS);
    browse(); actions(); reconnect(); permissions(); competing_requests(); stale_decisions(); ordering();
    puts("Hermes: roster, live/stored paging, scoped transcript, recovery, actions and approval races passed");
}
