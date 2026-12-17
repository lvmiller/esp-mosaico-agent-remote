// SPDX-License-Identifier: Apache-2.0
#include "desk_source.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"desk Hermes %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define READY "{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"type\":\"gateway.ready\",\"payload\":{\"session_authority\":true}}}"
#define CAPS "[\"event-replay-v1\",\"session-list-picker-v1\",\"session-list-cursor-v1\",\"local-cli-create-v1\",\"durable-admission-v1\",\"session-transcript-v1\"]"
#define DESCRIBE(path) "{\"profile_id\":\"" path "\",\"instance_id\":\"gw\",\"authority_epoch\":4,\"capabilities\":" CAPS ",\"session_create\":{\"sources\":[\"cli\"],\"parameters\":[\"request_id\",\"source\",\"provider\",\"model\"]}}"
#define ROW(id,flags) "{\"id\":\"" id "\",\"session_id\":\"" id "\",\"title\":\"Duplicate title\",\"running\":false" flags "}"
#define LIVE "{\"scope\":\"live\",\"sessions\":[" ROW("s1","") "]}"
#define EMPTY "{\"scope\":\"stored\",\"sessions\":[],\"next_cursor\":null}"
#define SNAP(path,id,state,prompts) "{\"session_id\":\"" id "\",\"stored_session_id\":\"" id "\",\"info\":{\"profile_id\":\"" path "\"},\"subscription_id\":\"sub\",\"execution_generation\":7,\"running\":" state ",\"authority_epoch\":4,\"last_sequence\":8,\"replay_epoch\":\"r\",\"open_requests\":[],\"pending\":[],\"prompts\":" prompts "}"
#define REPLAY "{\"events\":[],\"latest_seq\":8,\"snapshot_required\":false,\"truncated\":false,\"replay_epoch\":\"r\",\"open_requests\":[]}"
#define PROMPT(id,cmd,choices) "{\"kind\":\"approval\",\"prompt_id\":\"" id "\",\"execution_generation\":7,\"command\":\"" cmd "\",\"description\":\"Inspect fixture files\",\"choices\":" choices ",\"timeout_s\":10}"
#define EVENT(seq,type,body) "{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"session_id\":\"s1\",\"replay_epoch\":\"r\",\"seq\":" seq ",\"execution_generation\":7,\"type\":\"" type "\",\"payload\":" body "}}"
#define TRANSCRIPT(rows,next) "{\"session_id\":\"s1\",\"rows\":" rows ",\"reset\":false,\"next_cursor\":" next "}"

static remote_state_t owner;
static const hm_preset_t presets[]={{"Safe fixture","default","cli"},{"Safe fixture","other","cli"}};
static hm_config_t cfg={.host=8,.connection=20,.label="Lab",.owner=&owner,.presets=presets,.preset_count=2};
static const hm_scope_t scope={.instance="gw",.primary="/lab",.epoch=4,.interactive=true};
static hermes_t *h;
static desk_source_t *desk;
static panel_t panel;
static panel_row_t rows[12];
static size_t count;

static void receive(const char *text)
{
    char wire[4096];
    CHECK(strlen(text)<sizeof(wire));
    strcpy(wire,text);
    CHECK(hm_receive(h,wire,strlen(wire)));
}

static void reply(const char *method,const char *args,const char *body,bool error)
{
    const char *out=hm_output(h);
    if (!out || !strstr(out,method) || (args && !strstr(out,args))) {
        fprintf(stderr,"Expected %s %s; fixture output: %s\n",method,args ? args : "",out ? out : "(none)");
        exit(1);
    }
    const char *id=strstr(out,"\"id\":");
    CHECK(id);
    unsigned token=(unsigned)strtoul(id+5,NULL,10);
    CHECK(hm_written(h,true));
    char wire[4096];
    int n=snprintf(wire,sizeof(wire),"{\"jsonrpc\":\"2.0\",\"id\":%u,\"%s\":%s}",token,error?"error":"result",body);
    CHECK(n>=0 && (size_t)n<sizeof(wire));
    CHECK(hm_receive(h,wire,(size_t)n));
    desk->poll(desk);
}
#define OK(method,args,body) reply(method,args,body,false)
#define ERR(method,reason) reply(method,NULL,"{\"code\":4001,\"data\":{\"reason\":\"" reason "\"}}",true)

static void emit(void *ctx,const panel_row_t *row)
{
    (void)ctx;
    CHECK(count<sizeof(rows)/sizeof(rows[0]));
    rows[count++]=*row;
}

static void list(remote_tab_t tab)
{
    count=0;
    desk->rows(desk,tab,emit,NULL);
}

static panel_row_t find(const char *profile,const char *title)
{
    for (size_t i=0;i<count;++i)
        if (strstr(rows[i].origin,profile) && strstr(rows[i].title,title)) return rows[i];
    CHECK(false);
    return (panel_row_t){0};
}

static void render(void)
{
    memset(&panel,0,sizeof(panel));
    desk->render(desk,&panel);
}

static void key(panel_key_t k)
{
    CHECK(desk->input(desk,k,NULL));
    render();
}

static void open_row(panel_row_t row)
{
    CHECK(desk->open(desk,&row));
    desk->poll(desk);
    render();
}

static void start(void)
{
    owner=(remote_state_t){.lock=REMOTE_OPEN,.epoch=1,.now=100};
    ++cfg.connection;
    h=hm_new(&cfg,&scope,owner.now);
    CHECK(h);
    desk=desk_hermes(h,&cfg,&owner);
    CHECK(desk);
    receive(READY);
    OK("client.capabilities",NULL,"{\"server_requests\":[\"approval\"]}");
    OK("profiles.list",NULL,"{\"profiles\":[{\"name\":\"default\",\"path\":\"/lab\"},{\"name\":\"other\",\"path\":\"/other\"},{\"name\":\"away\",\"path\":\"/away\"}]}");
    OK("runtime.describe","\"params\":{}",DESCRIBE("/lab"));
    OK("session.list","\"scope\":\"live\"",LIVE);
    OK("session.list","\"include_hidden\":true","{\"scope\":\"stored\",\"sessions\":[],\"next_cursor\":\"next\"}");
    OK("session.list","\"cursor\":\"next\"","{\"scope\":\"stored\",\"sessions\":[" ROW("s2",",\"hidden\":true,\"archived\":true") "],\"next_cursor\":null}");
    OK("runtime.describe","\"profile\":\"other\"",DESCRIBE("/other"));
    OK("session.list","\"scope\":\"live\"",LIVE);
    OK("session.list","\"include_hidden\":true",EMPTY);
    ERR("runtime.describe","profile_mismatch");
    CHECK(hm_idle(h));
}

static void finish(void)
{
    hm_free(h); // Gateway can release the adapter before the source.
    desk->destroy(desk);
}

static void catalog_and_history(void)
{
    start();
    list(REMOTE_SESSIONS);
    panel_row_t local=find("default","[s1]"), other=find("other","[s1]"), stored=find("default","[s2]");
    CHECK(local.id.profile!=other.id.profile && local.id.session!=stored.id.session);
    CHECK(find("away","Profile").status==REMOTE_UNAVAILABLE);
    open_row(other);
    const char *history=hm_output(h);
    CHECK(!hm_current(h) && history && strstr(history,"session.transcript") &&
          strstr(history,"\"profile\":\"other\"") && strstr(history,"\"session_id\":\"s1\""));
    OK("session.transcript","\"order\":\"latest\"",TRANSCRIPT("[{\"role\":\"user\",\"text\":\"alpha\"},{\"role\":\"agent\",\"text\":\"beta\",\"truncated\":true}]","\"older\""));
    key(PANEL_PRIMARY); CHECK(strstr(panel.body,"alpha"));
    key(PANEL_PRIMARY); CHECK(strstr(panel.body,"beta") && strstr(panel.foot,"Partial"));
    key(PANEL_PRIMARY);
    OK("session.transcript","\"cursor\":\"older\"",TRANSCRIPT("[{\"role\":\"agent\",\"text\":\"gamma\"}]","null"));
    render(); CHECK(strstr(panel.body,"gamma"));
    key(PANEL_BACK);
    key(PANEL_SECONDARY);
    CHECK(strstr(hm_output(h),"\"profile\":\"other\""));
    ERR("session.resume","permission_denied");
    render(); CHECK(strstr(panel.body,"Read-only") && !*panel.secondary && !hm_current(h));
    desk->leave(desk);
    CHECK(!hm_page(h) && !hm_output(h));

    open_row(find("other","Profile"));
    key(PANEL_PRIMARY); CHECK(panel.kind==PANEL_INPUT && !*panel.reply);
    CHECK(desk->input(desk,PANEL_TEXT,"search \"query\""));
    OK("session.list","\"query\":\"search \\\"query\\\"\"","{\"scope\":\"stored\",\"sessions\":[" ROW("s1","") "],\"next_cursor\":null}");
    desk->leave(desk);
    CHECK(!desk->open(desk,&other)); // same title and ID after replacing the catalog
    list(REMOTE_SESSIONS);
    open_row(find("default","Profile"));
    owner.now+=61000;
    key(PANEL_SECONDARY);
    key(PANEL_PRIMARY); // Applying All locally must not make old sessions look fresh.
    list(REMOTE_SESSIONS);
    CHECK(find("default","[s1]").updated_ms==local.updated_ms);
    key(PANEL_SECONDARY);
    key(PANEL_SECONDARY);
    key(PANEL_SECONDARY); // All -> Visible -> Hidden
    key(PANEL_PRIMARY);
    OK("session.list","\"include_hidden\":false",EMPTY);
    desk->leave(desk);
    list(REMOTE_SESSIONS);
    CHECK(find("default","[s2]").id.session==stored.id.session);
    for (size_t i=0;i<count;++i) CHECK(!strstr(rows[i].origin,"default") || !strstr(rows[i].title,"[s1]"));
    finish();
}

static void competing_approval(void)
{
    start();
    list(REMOTE_SESSIONS);
    open_row(find("default","[s1]"));
    OK("session.transcript",NULL,TRANSCRIPT("[]","null"));
    key(PANEL_SECONDARY);
    OK("session.resume","\"omit_messages\":true",SNAP("/lab","s1","true","[" PROMPT("p","ls","[\"once\",\"always\",\"deny\"]") "]"));
    OK("session.events.since","\"last_sequence\":8",REPLAY);
    CHECK(desk->attention==1);
    key(PANEL_PRIMARY); // permission options
    CHECK(!*panel.reply);
    key(PANEL_PRIMARY); // choose Approve once
    CHECK(panel.kind==PANEL_REVIEW && strstr(panel.body,"Lab") && strstr(panel.body,"default") &&
          strstr(panel.body,"s1") && strstr(panel.body,"ls") && strstr(panel.body,"Inspect fixture files"));
    receive(EVENT("9","approval.request",PROMPT("p","ls -l","[\"deny\"]")));
    desk->poll(desk);
    render(); CHECK(panel.kind!=PANEL_REVIEW && !strstr(panel.body,"Inspect fixture files"));
    CHECK(desk->input(desk,PANEL_PRIMARY,NULL) && !hm_output(h)); // stale approve must not be a write
    desk->leave(desk);
    OK("session.detach","\"subscription_id\":\"sub\"","{\"session_id\":\"s1\",\"subscription_id\":\"sub\",\"detached\":true}");
    CHECK(!hm_current(h));

    list(REMOTE_SESSIONS);
    open_row(find("default","[s1]"));
    OK("session.transcript",NULL,TRANSCRIPT("[]","null"));
    key(PANEL_SECONDARY);
    OK("session.resume",NULL,SNAP("/lab","s1","true","[" PROMPT("q","ls -l","[\"deny\"]") "]"));
    OK("session.events.since",NULL,REPLAY);
    key(PANEL_PRIMARY);
    CHECK(panel.kind==PANEL_REVIEW && strstr(panel.body,"ls -l") && strstr(panel.primary,"Deny") && !*panel.secondary);
    CHECK(!hm_output(h));
    key(PANEL_PRIMARY);
    CHECK(desk->sending && panel.kind==PANEL_WAIT);
    key(PANEL_PRIMARY); // repeated touch cannot send another choice
    OK("approval.respond","\"choice\":\"deny\"","{\"prompt_id\":\"q\",\"status\":\"resolved\"}");
    CHECK(!desk->sending && !desk->attention && !hm_output(h));
    desk->leave(desk);
    OK("session.detach",NULL,"{\"session_id\":\"s1\",\"subscription_id\":\"sub\",\"detached\":true}");
    finish();
}

static void no_unreadable_or_expired_approval(void)
{
    start();
    list(REMOTE_SESSIONS);
    open_row(find("default","[s1]"));
    OK("session.transcript",NULL,TRANSCRIPT("[]","null"));
    key(PANEL_SECONDARY);
    OK("session.resume",NULL,SNAP("/lab","s1","true","[" PROMPT("p","***","[\"once\",\"deny\"]") "]"));
    OK("session.events.since",NULL,REPLAY);
    render();
    CHECK(panel.kind==PANEL_DETAIL && strstr(panel.body,"Review on computer") && !strstr(panel.body,"***"));
    receive(EVENT("9","approval.request",PROMPT("q","echo fixture","[\"once\"]")));
    desk->poll(desk);
    key(PANEL_PRIMARY);
    CHECK(panel.kind==PANEL_REVIEW);
    owner.now=10100;
    CHECK(hm_tick(h,owner.now));
    desk->poll(desk);
    render();
    CHECK(panel.kind!=PANEL_REVIEW && !strstr(panel.body,"echo fixture"));
    key(PANEL_PRIMARY);
    CHECK(!hm_output(h));
    desk->leave(desk);
    OK("session.detach",NULL,"{\"session_id\":\"s1\",\"subscription_id\":\"sub\",\"detached\":true}");
    finish();
}

static void revoke_editor_on_approval(void)
{
    start();
    list(REMOTE_SESSIONS);
    open_row(find("default","[s1]"));
    OK("session.transcript",NULL,TRANSCRIPT("[]","null"));
    key(PANEL_SECONDARY);
    OK("session.resume",NULL,SNAP("/lab","s1","false","[]"));
    OK("session.events.since",NULL,REPLAY);
    key(PANEL_PRIMARY);
    CHECK(panel.kind==PANEL_INPUT && strstr(panel.reply,"s1") && strstr(panel.reply,"default"));
    receive(EVENT("9","approval.request",PROMPT("p","ls","[\"once\",\"deny\"]")));
    desk->poll(desk);
    render();
    CHECK(panel.kind!=PANEL_INPUT && !*panel.reply);
    CHECK(desk->input(desk,PANEL_TEXT,"Approve once") && !hm_output(h));
    finish();
}

static void uncertain_receipt(void)
{
    start();
    list(REMOTE_SESSIONS);
    open_row(find("default","[s1]"));
    OK("session.transcript",NULL,TRANSCRIPT("[]","null"));
    key(PANEL_SECONDARY);
    OK("session.resume",NULL,SNAP("/lab","s1","false","[]"));
    OK("session.events.since",NULL,REPLAY);
    key(PANEL_PRIMARY);
    CHECK(desk->input(desk,PANEL_TEXT,"one message"));
    owner.now+=20000;
    CHECK(hm_tick(h,owner.now));
    OK("ping",NULL,"{\"pong\":true}");
    render(); CHECK(panel.kind==PANEL_REVIEW && strstr(panel.body,"one message"));
    key(PANEL_PRIMARY);
    OK("prompt.submit",NULL,"{\"admission_id\":\"ad2\",\"status\":\"unknown\",\"ref\":{\"session_id\":\"s1\",\"profile_id\":\"/lab\"},\"authority_epoch\":4}");
    desk->leave(desk);
    desk->poll(desk);
    CHECK(!hm_output(h));
    list(REMOTE_SESSIONS);
    open_row(find("default","Check receipt"));
    CHECK(!strcmp(panel.secondary,"Receipt") && !*panel.primary);
    key(PANEL_SECONDARY);
    OK("prompt.receipt","\"admission_id\":\"ad2\"","{\"admission_id\":\"ad2\",\"status\":\"terminal\",\"ref\":{\"session_id\":\"s1\",\"profile_id\":\"/lab\"},\"authority_epoch\":4}");
    CHECK(hm_outcome(h)==HM_SETTLED && !hm_output(h));
    desk->leave(desk);
    OK("session.detach",NULL,"{\"session_id\":\"s1\",\"subscription_id\":\"sub\",\"detached\":true}");
    finish();
}

#define OPTIONS "{\"providers\":[{\"slug\":\"openai-api\",\"source\":\"hermes\",\"authenticated\":true,\"models\":[\"sample\"],\"total_models\":1}]}"
static void verified_create(void)
{
    OK("runtime.describe","\"profile\":\"other\"",DESCRIBE("/other"));
    OK("model.options","\"profile\":\"other\"",OPTIONS);
    OK("session.create","\"provider\":\"openai-api\",\"model\":\"sample\"",
       "{\"session_id\":\"created\",\"stored_session_id\":\"created\",\"info\":{\"profile_id\":\"/other\",\"model\":\"sample\",\"provider\":\"openai-api\","
       "\"launch_request\":{\"source\":\"cli\",\"provider\":\"openai-api\",\"model\":\"sample\"}},\"subscription_id\":\"sub\",\"execution_generation\":7,\"running\":false,\"authority_epoch\":4,\"last_sequence\":8,\"replay_epoch\":\"r\",\"open_requests\":[],\"pending\":[],\"prompts\":[]}");
    OK("session.events.since",NULL,REPLAY);
}

static void reviewed_controls(void)
{
    start();
    list(REMOTE_PRESETS);
    panel_row_t preset=find("other","Safe fixture");
    CHECK(preset.id.session!=find("default","Safe fixture").id.session);
    open_row(preset);
    CHECK(!hm_output(h));
    key(PANEL_PRIMARY);
    CHECK(panel.kind==PANEL_WAIT);
    OK("model.options","\"profile\":\"other\",\"explicit_only\":true",OPTIONS);
    render();
    CHECK(!hm_output(h) && strstr(panel.body,"sample") && strstr(panel.body,"API key"));
    key(PANEL_PRIMARY);
    CHECK(panel.kind==PANEL_REVIEW && strstr(panel.body,"Safe fixture") && strstr(panel.body,"/other") &&
          strstr(panel.body,"openai-api") && strstr(panel.body,"sample") && strstr(panel.body,"API key"));
    key(PANEL_PRIMARY);
    verified_create();
    key(PANEL_PRIMARY); // acknowledge Create accepted
    key(PANEL_PRIMARY); // enter reply
    CHECK(panel.kind==PANEL_INPUT && strstr(panel.reply,"other") && strstr(panel.reply,"created") && !hm_output(h));
    CHECK(desk->input(desk,PANEL_TEXT,"fixture reply"));
    render(); CHECK(panel.kind==PANEL_REVIEW && strstr(panel.body,"created") && strstr(panel.body,"fixture reply") &&
                    strstr(panel.body,"openai-api") && strstr(panel.body,"sample") && strstr(panel.body,"API key"));
    key(PANEL_PRIMARY);
    OK("prompt.submit","\"session_id\":\"created\"","{\"admission_id\":\"ad1\",\"status\":\"started\",\"ref\":{\"session_id\":\"created\",\"profile_id\":\"/other\"},\"authority_epoch\":4,\"execution_generation\":7}");
    key(PANEL_PRIMARY); // acknowledge admission
    key(PANEL_PRIMARY); // review Stop
    CHECK(panel.kind==PANEL_REVIEW && strstr(panel.body,"Stop") && strstr(panel.body,"created"));
    key(PANEL_PRIMARY);
    OK("session.interrupt","\"execution_generation\":7","{\"execution_state\":\"idle\",\"execution_generation\":7,\"instance_id\":\"gw\",\"authority_epoch\":4,\"ref\":{\"session_id\":\"created\",\"profile_id\":\"/other\"}}");
    render(); CHECK(panel.kind==PANEL_RESULT && !desk->sending && !hm_current(h)->running);
    desk->leave(desk);
    OK("session.detach",NULL,"{\"session_id\":\"created\",\"subscription_id\":\"sub\",\"detached\":true}");
    finish();
}

static void reviewed_model_start(void)
{
    start();
    list(REMOTE_MODELS);
    panel_row_t other=find("other","Hermes models"), invalid=other;
    ++invalid.id.host;
    CHECK(!desk->open(desk,&invalid));
    ++invalid.id.instance;
    invalid.id.host=other.id.host;
    CHECK(!desk->open(desk,&invalid));
    open_row(other);
    CHECK(strstr(panel.body,"Ask a model: unavailable") && !hm_output(h));
    key(PANEL_SECONDARY);
    CHECK(!hm_output(h));
    key(PANEL_PRIMARY);
    CHECK(panel.kind==PANEL_WAIT);
    OK("model.options","\"profile\":\"other\",\"explicit_only\":true",OPTIONS);
    CHECK(!hm_output(h)); // Loading models neither creates a session nor submits a prompt.
    render();
    CHECK(strstr(panel.body,"sample") && strstr(panel.body,"API key") && strstr(panel.body,"other"));
    key(PANEL_PRIMARY);
    CHECK(panel.kind==PANEL_REVIEW && strstr(panel.body,"Lab") && strstr(panel.body,"/other") &&
          strstr(panel.body,"openai-api") && strstr(panel.body,"sample") && strstr(panel.body,"API key"));
    CHECK(!hm_output(h));
    key(PANEL_BACK);
    CHECK(!hm_output(h));
    key(PANEL_PRIMARY);
    key(PANEL_PRIMARY);
    verified_create();
    render();
    CHECK(panel.kind==PANEL_RESULT && !strstr(panel.body,"Unknown"));
    desk->poll(desk);
    OK("session.detach",NULL,"{\"session_id\":\"created\",\"subscription_id\":\"sub\",\"detached\":true}");
    CHECK(!hm_output(h));
    finish();
}

int main(void)
{
    catalog_and_history();
    competing_approval();
    revoke_editor_on_approval();
    no_unreadable_or_expired_approval();
    uncertain_receipt();
    reviewed_controls();
    reviewed_model_start();
}
