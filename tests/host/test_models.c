// SPDX-License-Identifier: Apache-2.0
#include "hermes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"Hermes models %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define DESCRIBE(path,epoch,fields) "{\"profile_id\":\"" path "\",\"instance_id\":\"gw\",\"authority_epoch\":" epoch ",\"capabilities\":[\"local-cli-create-v1\",\"durable-admission-v1\",\"event-replay-v1\"],\"session_create\":{\"sources\":[\"cli\"],\"parameters\":[\"request_id\",\"source\"" fields "]}}"
#define EXPLICIT ",\"model\",\"provider\""
#define ROUTE(slug,model,extra) "{\"slug\":\"" slug "\",\"models\":[\"" model "\"],\"total_models\":1,\"source\":\"hermes\",\"authenticated\":true" extra "}"
#define CATALOG(rows) "{\"providers\":[" rows "]}"
#define OPENAI ROUTE("openai-api","example-model", "")
#define OPTIONS CATALOG(OPENAI)
#define LIVE "{\"scope\":\"live\",\"sessions\":[]}"
#define STORED "{\"scope\":\"stored\",\"sessions\":[],\"next_cursor\":null}"
#define RECEIPT(provider,extra) "{\"session_id\":\"new\",\"stored_session_id\":\"new\",\"subscription_id\":\"sub\",\"info\":{\"profile_id\":\"/other\",\"provider\":\"" provider "\",\"model\":\"example-model\"," \
    "\"launch_request\":{\"source\":\"cli\",\"provider\":\"openai-api\",\"model\":\"example-model\"" extra "}},\"running\":false,\"pending\":[],\"authority_epoch\":4,\"execution_generation\":0,\"last_sequence\":0,\"replay_epoch\":\"r\",\"open_requests\":[],\"prompts\":[]}"
#define SNAP(provider) RECEIPT(provider,"")
#define REPLAY "{\"events\":[],\"latest_seq\":0,\"replay_epoch\":\"r\",\"snapshot_required\":false,\"truncated\":false,\"open_requests\":[]}"

static hermes_t *h;
static remote_state_t owner;
static const hm_preset_t presets[]={{"CLI","other","cli"},{"GUI","default","gui"}};
static hm_config_t cfg={.host=8,.connection=1,.label="Lab",.owner=&owner,.presets=presets,.preset_count=2};
static const hm_scope_t scope={.instance="gw",.primary="/lab",.epoch=4,.interactive=true};

static bool receive(const char *body)
{
    char buf[8192];
    CHECK(strlen(body)<sizeof(buf));
    strcpy(buf,body);
    return hm_receive(h,buf,strlen(buf));
}

static bool reply(const char *method,const char *key,const char *body)
{
    const char *out=hm_output(h);
    CHECK(out && strstr(out,method));
    const char *id=strstr(out,"\"id\":");
    CHECK(id);
    unsigned token=(unsigned)strtoul(id+5,NULL,10);
    CHECK(hm_written(h,true));
    char buf[8192];
    int n=snprintf(buf,sizeof(buf),"{\"jsonrpc\":\"2.0\",\"id\":%u,\"%s\":%s}",token,key,body);
    CHECK(n>=0 && (size_t)n<sizeof(buf));
    return receive(buf);
}
#define OK(method,body) CHECK(reply("\"" method "\"","result",body))

static void start(const char *fields)
{
    owner=(remote_state_t){.epoch=1,.now=100,.lock=REMOTE_OPEN};
    ++cfg.connection;
    h=hm_new(&cfg,&scope,owner.now);
    CHECK(h && receive("{\"jsonrpc\":\"2.0\",\"method\":\"event\",\"params\":{\"type\":\"gateway.ready\",\"payload\":{\"session_authority\":true}}}"));
    OK("client.capabilities","{\"server_requests\":[]}");
    OK("profiles.list","{\"profiles\":[{\"name\":\"default\",\"path\":\"/lab\"},{\"name\":\"other\",\"path\":\"/other\"},{\"name\":\"away\",\"path\":\"/away\"}]}");
    OK("runtime.describe",DESCRIBE("/lab","4",EXPLICIT));
    OK("session.list",LIVE);
    OK("session.list",STORED);
    if (fields) OK("runtime.describe",fields);
    else CHECK(reply("\"runtime.describe\"","error","{\"code\":4001,\"data\":{\"reason\":\"invalid_params\"}}"));
    OK("session.list",LIVE);
    OK("session.list",STORED);
    CHECK(reply("\"runtime.describe\"","error","{\"code\":4001,\"data\":{\"reason\":\"profile_mismatch\"}}"));
    CHECK(!hm_output(h) && !hm_models(h,1)); // Boot and roster reads are not model discovery.
}

static const hm_models_t *load(unsigned profile,const char *body)
{
    CHECK(hm_model_options(h,profile));
    const char *s=hm_output(h);
    CHECK(strstr(s,"\"explicit_only\":true") && !strstr(s,"session_id") &&
          strstr(s,"\"refresh\":false") && strstr(s,"\"include_unconfigured\":false"));
    CHECK(strstr(s,profile ? "\"profile\":\"other\"" : "\"profile\":\"default\""));
    CHECK(reply("\"model.options\"","result",body));
    return hm_models(h,profile);
}

static unsigned row(const hm_models_t *m,const char *provider,const char *model)
{
    CHECK(m);
    for (unsigned i=0;i<m->count;++i)
        if (!strcmp(m->rows[i].provider,provider) && !strcmp(m->rows[i].model,model)) return i;
    CHECK(false);
    return 0;
}

static void metadata(void)
{
    start(DESCRIBE("/other","4",EXPLICIT));
    CHECK(!hm_model_options(h,2));
    const hm_models_t *m=load(1,CATALOG(OPENAI ","
        ROUTE("anthropic","claude-unknown", "") ","
        ROUTE("anthropic-oauth","claude-unsupported", ",\"auth_type\":\"oauth_external\"") ","
        ROUTE("gemini","gemini-model", "") ","
        ROUTE("xai","grok-api", ",\"limit\":{\"scope\":\"models\",\"models\":{\"grok-api\":\"2030-01-01T00:00:00Z\"}}") ","
        ROUTE("openai-codex","codex-model", "") ","
        ROUTE("xai-oauth","grok-plan", ",\"auth_type\":\"oauth_external\",\"usage\":{\"windows\":[{\"scope\":\"account\",\"used_percent\":100.0}]}") ","
        ROUTE("nous","nous-plan", ",\"plan_usage\":{\"kind\":\"usage_window\",\"subscription_model_ids\":[\"nous-plan\"],\"credits_pay\":false,\"paused_reason\":null,\"gauges\":[{\"scope\":\"all\",\"left_fraction\":0.8}]}") ","
        "{\"slug\":\"custom:relay\",\"source\":\"user-config\",\"is_user_defined\":true,\"api_url\":\"https://relay.example/v1\",\"auth_type\":\"api_key\",\"authenticated\":true,\"models\":[\"example-model\"],\"total_models\":1}"));
    CHECK(m && m->state==HM_MODELS_READY);
    CHECK(m->rows[row(m,"openai-api","example-model")].billing==HM_BILL_API);
    CHECK(m->rows[row(m,"gemini","gemini-model")].billing==HM_BILL_API);
    CHECK(m->rows[row(m,"openai-codex","codex-model")].state==HM_MODEL_UNVERIFIED);
    CHECK(m->rows[row(m,"nous","nous-plan")].billing==HM_BILL_NOUS);
    CHECK(m->rows[row(m,"custom:relay","example-model")].state==HM_MODEL_READY);
    CHECK(m->rows[row(m,"anthropic","claude-unknown")].state==HM_MODEL_UNVERIFIED);
    CHECK(m->rows[row(m,"anthropic-oauth","claude-unsupported")].state==HM_MODEL_UNVERIFIED);
    CHECK(m->rows[row(m,"xai","grok-api")].state==HM_MODEL_LIMITED);
    CHECK(m->rows[row(m,"xai-oauth","grok-plan")].state==HM_MODEL_LIMITED);
    CHECK(m->rows[row(m,"nous","nous-plan")].state==HM_MODEL_READY);
    hm_review_t r;
    CHECK(!hm_prepare_model(h,1,m->revision,row(m,"xai","grok-api"),&r));
    CHECK(!hm_prepare_model(h,0,m->revision,0,&r));
    uint64_t rev=m->revision;
    m=load(1,CATALOG(ROUTE("openai-codex","subscription",",\"auth_type\":\"oauth_external\"") ","
        ROUTE("xai-oauth","unknown","") ","
        ROUTE("nous","included",",\"plan_usage\":{\"kind\":\"usage_window\",\"subscription_model_ids\":[\"included\"],"
              "\"credits_pay\":false,\"gauges\":[{\"scope\":\"top_tier\",\"left_fraction\":0}]}")));
    CHECK(m->rows[row(m,"openai-codex","subscription")].billing==HM_BILL_CHATGPT);
    CHECK(m->rows[row(m,"xai-oauth","unknown")].state==HM_MODEL_UNVERIFIED);
    CHECK(m->rows[row(m,"nous","included")].state==HM_MODEL_READY);
    m=load(1,CATALOG(OPENAI "," OPENAI));
    CHECK(m->rows[row(m,"openai-api","example-model")].state==HM_MODEL_AMBIGUOUS);
    CHECK(!hm_prepare_model(h,1,rev,0,&r) && !hm_prepare_model(h,1,m->revision,0,&r));
    m=load(1,CATALOG(ROUTE("anthropic","claude-api",",\"auth_type\":\"api_key\",\"key_env\":\"ANTHROPIC_API_KEY\"")));
    CHECK(m->rows[row(m,"anthropic","claude-api")].state==HM_MODEL_READY);
    m=load(1,"{\"providers\":[{\"slug\":\"openai-api\",\"source\":\"hermes\",\"authenticated\":false,\"models\":[\"example-model\"],\"total_models\":4}]}");
    CHECK(m->partial && m->rows[0].state==HM_MODEL_SIGN_IN && !hm_prepare_model(h,1,m->revision,0,&r));
    hm_free(h);
}

static void catalog_errors_and_authorization(void)
{
    start(DESCRIBE("/other","4",""));
    const hm_models_t *m=load(1,OPTIONS);
    hm_review_t r;
    CHECK(m && !hm_prepare_model(h,1,m->revision,0,&r));
    CHECK(!hm_can_start_model(h,1) && !hm_output(h)); // No fallback to host defaults.
    m=load(0,OPTIONS);
    CHECK(m && !hm_prepare_model(h,0,m->revision,0,&r)); // No enrolled CLI preset.
    CHECK(hm_model_options(h,1));
    CHECK(reply("\"model.options\"","error","{\"code\":-32601,\"message\":\"not supported\"}"));
    CHECK(hm_models(h,1)->state==HM_MODELS_INCOMPATIBLE && !hm_output(h));
    CHECK(hm_model_options(h,1));
    CHECK(reply("\"model.options\"","error","{\"code\":4001,\"data\":{\"reason\":\"permission_denied\"}}"));
    CHECK(hm_models(h,1)->state==HM_MODELS_DENIED && !hm_output(h));
    m=load(1,"{\"providers\":[{\"slug\":\"openai-api\",\"models\":42}]}");
    CHECK(m && m->state==HM_MODELS_INCOMPATIBLE && !hm_output(h));
    hm_free(h);
}

static void sibling_catalog(void)
{
    start(NULL); // A strict owner accepts scoped model.options but not scoped runtime.describe.
    char catalog[7500];
    size_t n=(size_t)snprintf(catalog,sizeof(catalog),"{\"providers\":[{\"slug\":\"openai-api\","
        "\"source\":\"built-in\",\"authenticated\":true,\"models\":[");
    for (unsigned i=0;i<129;++i) {
        n+=(size_t)snprintf(catalog+n,sizeof(catalog)-n,"%s\"m%u\"",i ? "," : "",i);
        CHECK(n<sizeof(catalog));
    }
    n+=(size_t)snprintf(catalog+n,sizeof(catalog)-n,"],\"capabilities\":{");
    CHECK(n<sizeof(catalog));
    for (unsigned i=0;i<129;++i) {
        n+=(size_t)snprintf(catalog+n,sizeof(catalog)-n,"%s\"m%u\":{\"fast\":false}",i ? "," : "",i);
        CHECK(n+5<=sizeof(catalog));
    }
    strcpy(catalog+n,"}}]}");
    const hm_models_t *m=load(1,catalog);
    hm_review_t r;
    CHECK(m && m->partial && m->state==HM_MODELS_READY && m->count==HM_MODEL_CAPACITY);
    CHECK(!hm_prepare_model(h,1,m->revision,0,&r) && hm_idle(h));
    CHECK(hm_search(h,1,"sample") && strstr(hm_output(h),"\"profile\":\"other\""));
    hm_free(h);
}

static void confirm_model(hm_review_t *r)
{
    const hm_models_t *m=load(1,OPTIONS);
    CHECK(hm_prepare_model(h,1,m->revision,0,r) && !hm_output(h));
    hm_review_t wrong=*r;
    ++wrong.host;
    CHECK(!hm_confirm(h,&wrong));
    wrong=*r;
    ++wrong.connection;
    CHECK(!hm_confirm(h,&wrong));
    CHECK(hm_confirm(h,r) && !hm_confirm(h,r));
    CHECK(strstr(hm_output(h),"\"profile\":\"other\""));
}

static void creates_only_an_exact_new_agent(void)
{
    start(DESCRIBE("/other","4",EXPLICIT));
    hm_review_t r;
    confirm_model(&r);
    OK("runtime.describe",DESCRIBE("/other","4",EXPLICIT));
    OK("model.options",OPTIONS);
    const char *s=hm_output(h);
    CHECK(s && strstr(s,"\"method\":\"session.create\"") && strstr(s,"\"profile\":\"other\"") &&
          strstr(s,"\"source\":\"cli\"") && strstr(s,"\"provider\":\"openai-api\"") &&
          strstr(s,"\"model\":\"example-model\"") && !strstr(s,"session_id") && !strstr(s,"safe_mode"));
    const char *id=strstr(s,"\"request_id\":\"");
    CHECK(id && strspn(id+14,"0123456789abcdef")==32);
    char request[33];
    memcpy(request,id+14,32);
    request[32]=0;
    CHECK(hm_written(h,false) && hm_output(h) && strstr(hm_output(h),request));
    OK("session.create",SNAP("openai-api"));
    OK("session.events.since",REPLAY);
    CHECK(hm_outcome(h)==HM_ACCEPTED && hm_current(h) && !hm_output(h));
    CHECK(!hm_model_options(h,1) && !hm_prepare_model(h,1,r.revision,0,&r));
    hm_free(h);
}

static void refuses_existing_session(void)
{
    start(DESCRIBE("/other","4",EXPLICIT));
    CHECK(hm_search(h,1,""));
    OK("session.list",LIVE);
    OK("session.list","{\"scope\":\"stored\",\"sessions\":[{\"id\":\"new\",\"session_id\":\"new\","
       "\"title\":\"Existing job\",\"running\":false}],\"next_cursor\":null}");
    CHECK(hermes_catalog_find(hm_catalog(h,1),"new"));
    hm_review_t r;
    confirm_model(&r);
    OK("runtime.describe",DESCRIBE("/other","4",EXPLICIT));
    OK("model.options",OPTIONS);
    CHECK(!reply("\"session.create\"","result",SNAP("openai-api")));
    CHECK(hm_outcome(h)==HM_UNKNOWN && !hm_current(h) && !hm_output(h));
    hm_free(h);
}

static void stale_route_and_uncertain_write(void)
{
    hm_review_t r;
    for (unsigned i=0;i<5;++i) {
        start(DESCRIBE("/other","4",EXPLICIT));
        confirm_model(&r);
        if (i==0) {
            OK("runtime.describe",DESCRIBE("/other","5",EXPLICIT)); // Hot-served replacement profile.
            CHECK(hm_outcome(h)==HM_FAILED && !hm_output(h));
        } else if (i==4) {
            CHECK(hm_written(h,true));
            hm_disconnect(h);
            CHECK(hm_outcome(h)==HM_FAILED && !hm_output(h)); // Preflight cannot create a session.
        } else {
            OK("runtime.describe",DESCRIBE("/other","4",EXPLICIT));
            if (i==1) {
                OK("model.options",CATALOG(ROUTE("openai-api","example-model",",\"limit\":{\"scope\":\"account\"}")));
                CHECK(hm_outcome(h)==HM_FAILED && !hm_output(h));
            } else {
                OK("model.options",OPTIONS);
                if (i==2) {
                    CHECK(!reply("\"session.create\"","result",SNAP("openai-codex")));
                } else {
                    CHECK(hm_written(h,false) && hm_delivery_uncertain(h));
                    hm_disconnect(h);
                }
                CHECK(hm_outcome(h)==HM_UNKNOWN && !hm_current(h) && !hm_output(h));
            }
        }
        hm_free(h);
    }
    start(DESCRIBE("/other","4",EXPLICIT));
    const hm_models_t *m=load(1,OPTIONS);
    CHECK(hm_prepare_model(h,1,m->revision,0,&r));
    CHECK(hm_tick(h,r.expires));
    CHECK(!hm_confirm(h,&r));
    CHECK(!hm_output(h) || strstr(hm_output(h),"\"method\":\"ping\""));
    hm_free(h);
    start(DESCRIBE("/other","4",EXPLICIT));
    m=load(1,OPTIONS);
    CHECK(hm_prepare_model(h,1,m->revision,0,&r));
    CHECK(hm_tick(h,r.expires-1000));
    OK("ping","{\"pong\":true}");
    CHECK(hm_confirm(h,&r));
    OK("runtime.describe",DESCRIBE("/other","4",EXPLICIT));
    CHECK(hm_tick(h,r.expires)); // Overall touch review expires before preflight's own RPC deadline.
    OK("model.options",OPTIONS);
    CHECK(hm_outcome(h)==HM_FAILED && !hm_output(h));
    hm_free(h);

    start(DESCRIBE("/other","4",EXPLICIT));
    confirm_model(&r);
    OK("runtime.describe",DESCRIBE("/other","4",EXPLICIT));
    const char *id=strstr(hm_output(h),"\"id\":");
    CHECK(id);
    char response[512];
    snprintf(response,sizeof(response),"{\"jsonrpc\":\"2.0\",\"id\":%u,\"result\":%s}",
             (unsigned)strtoul(id+5,NULL,10),OPTIONS);
    CHECK(hm_written(h,true));
    owner.lock=REMOTE_HARD;
    CHECK(!receive(response) && !hm_output(h));
    hm_free(h);
}

#define ACCOUNT_ROUTE(id) CATALOG(ROUTE("openai-api","example-model",",\"usage\":{\"accounts\":[" \
    "{\"id\":\"" id "\",\"state\":\"ready\",\"windows\":[]}]}"))
static void changed_billing(void)
{
    for (unsigned i=0;i<4;++i) {
        start(DESCRIBE("/other","4",EXPLICIT));
        const hm_models_t *m=load(1,ACCOUNT_ROUTE("a"));
        hm_review_t r;
        CHECK(hm_prepare_model(h,1,m->revision,0,&r) && hm_confirm(h,&r));
        OK("runtime.describe",DESCRIBE("/other","4",EXPLICIT));
        if (i==3) {
            CHECK(hm_written(h,true) && !hm_delivery_uncertain(h));
            hm_disconnect(h);
            CHECK(hm_outcome(h)==HM_FAILED);
        } else {
            CHECK(reply("\"model.options\"","result",i==0 ? ACCOUNT_ROUTE("b") : i==1 ? OPTIONS : ACCOUNT_ROUTE("a")));
            if (i<2) CHECK(!hm_output(h) && hm_outcome(h)==HM_FAILED);
            else {
                CHECK(hm_output(h) && strstr(hm_output(h),"session.create"));
                CHECK(!reply("\"session.create\"","result",RECEIPT("openai-api",
                    ",\"route_derived\":[\"base_url\"],\"base_url\":\"https://other.invalid\"")));
                CHECK(hm_outcome(h)==HM_UNKNOWN && !hm_current(h));
            }
        }
        hm_free(h);
    }
}

int main(void)
{
    metadata(); catalog_errors_and_authorization(); creates_only_an_exact_new_agent(); stale_route_and_uncertain_write();
    sibling_catalog(); changed_billing(); refuses_existing_session();
}
