// SPDX-License-Identifier: Apache-2.0
#include "hermes_internal.h"
#include <stdarg.h>
#include <psa/crypto.h>
#include <stdio.h>
#include <stdlib.h>

bool hm_plain(const char *s,size_t capacity,bool lines)
{
    if (!s || !*s) return false;
    for (size_t i=0; i<capacity; ++i) {
        unsigned char c=s[i];
        if (!c) return true;
        if ((c<32 || c>126) && !(lines && c=='\n')) return false;
    }
    return false;
}

// Only these strings may be interpolated into an RPC without escaping.
bool hm_token(const char *s,size_t capacity)
{
    return hm_plain(s,capacity,false) && !strpbrk(s,"\"\\");
}

bool hm_copy(char *dst,size_t capacity,const char *src)
{
    if (!hm_token(src,capacity)) return false;
    if (src!=dst) strcpy(dst,src);
    return true;
}

bool hm_quote(char *dst,size_t capacity,const char *src)
{
    size_t i=0;
    for (; *src; ++src) {
        if (*src<' ' || *src>'~') return false;
        if (*src=='"' || *src=='\\') {
            if (i+1>=capacity) return false;
            dst[i++]='\\';
        }
        if (i+1>=capacity) return false;
        dst[i++]=*src;
    }
    dst[i]=0;
    return true;
}

bool hm_open(const hermes_t *h)
{
    return h && !h->failed && h->cfg && h->cfg->owner->lock==REMOTE_OPEN && h->cfg->owner->epoch==h->owner_epoch;
}

hermes_t *hm_new(const hm_config_t *cfg,const hm_scope_t *scope,uint64_t now)
{
    if (!cfg || !cfg->owner || cfg->owner->lock!=REMOTE_OPEN || !cfg->host || !cfg->connection ||
        !hm_plain(cfg->label,REMOTE_HOST_LABEL,false) || (cfg->preset_count && !cfg->presets) || !scope ||
        !hm_token(scope->instance,sizeof(scope->instance)) || !hm_plain(scope->primary,sizeof(scope->primary),false))
        return NULL;
    if (psa_crypto_init()!=PSA_SUCCESS) return NULL;
    hermes_t *h=calloc(1,sizeof(*h));
    if (!h) return NULL;
    h->cfg=cfg;
    h->scope=*scope;
    h->owner_epoch=cfg->owner->epoch;
    h->now=h->activity=now;
    h->deadline=now+30000;
    h->call=WAIT_READY;
    return h;
}

bool hm_delivery_uncertain(const hermes_t *h)
{
    return h->outcome==HM_UNKNOWN || (h->outcome==HM_SENDING && h->started &&
           h->call!=MODEL_VERIFY_PROFILE && h->call!=MODEL_VERIFY_OPTIONS);
}

void hm_disconnect(hermes_t *h)
{
    if (!h || !h->cfg) return;
    hm_outcome_t outcome=h->outcome;
    if (outcome==HM_SENDING) outcome=hm_delivery_uncertain(h) ? HM_UNKNOWN : HM_FAILED;
    for (unsigned i=0;i<h->count;++i) hermes_catalog_free(h->sources[i].catalog);
    hm_clear_models(h);
    remote_clear(h,sizeof(*h));
    h->outcome=outcome;
}

void hm_free(hermes_t *h)
{
    hm_disconnect(h);
    free(h);
}

// On protocol failure keep only the volatile reconnect record until the
// transport collects it. Lock and explicit disconnect always wipe everything.
static bool broken(hermes_t *h)
{
    if (hm_open(h) && h->attached) {
        const hm_config_t *cfg=h->cfg;
        hm_checkpoint_t saved;
        hm_checkpoint(h,&saved);
        hm_disconnect(h);
        h->cfg=cfg;
        h->owner_epoch=saved.owner_epoch;
        h->failed=true;
        h->checkpoint=saved;
        remote_clear(&saved,sizeof(saved));
    } else hm_disconnect(h);
    return false;
}

bool hm_idle(const hermes_t *h) { return hm_open(h) && h->call==IDLE; }
hm_outcome_t hm_outcome(const hermes_t *h) { return h->outcome; }
unsigned hm_profile_count(const hermes_t *h) { return hm_open(h) ? h->count : 0; }
const hm_profile_t *hm_profile(const hermes_t *h,unsigned i)
{
    return i<hm_profile_count(h) ? &h->sources[i].info : NULL;
}
const hermes_catalog_t *hm_catalog(const hermes_t *h,unsigned i)
{
    return hm_profile(h,i) ? h->sources[i].catalog : NULL;
}
const hm_page_t *hm_page(const hermes_t *h) { return hm_open(h) && h->page_valid ? &h->page : NULL; }
const hm_session_t *hm_current(const hermes_t *h) { return hm_open(h) && h->attached && !h->syncing ? &h->session : NULL; }

// Exactly one client RPC in flight. Profile always travels in params; the
// primary runtime.describe is parameterless on generation-1 strict owners.
bool hm_queue(hermes_t *h,hm_call_t call,const char *method,const char *format,...)
{
    if (!hm_idle(h) || h->next_id==UINT32_MAX) return false;
    ++h->next_id;
    if (call!=PING && call<SUBMIT && h->reviewing) hm_invalidate(h);
    char *out=h->output;
    size_t room=sizeof(h->output);
    int n=snprintf(out,room,"{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"%s\",\"params\":{",h->next_id,method);
    if (n<0 || (size_t)n>=room) return false;
    out+=n; room-=n;
    bool describe=call==DESCRIBE || call==MODEL_VERIFY_PROFILE;
    if (call>=DESCRIBE && !(describe && same_text(h->sources[h->selected].info.id,h->scope.primary))) {
        n=snprintf(out,room,"\"profile\":\"%s\"%s",h->sources[h->selected].info.name,format?",":"");
        if (n<0 || (size_t)n>=room) return false;
        out+=n; room-=n;
    }
    if (format) {
        va_list ap;
        va_start(ap,format);
        n=vsnprintf(out,room,format,ap);
        va_end(ap);
        if (n<0 || (size_t)n+3>room) { remote_clear(h->output,sizeof(h->output)); return false; }
        out+=n;
    }
    strcpy(out,"}}");
    h->call=call;
    h->sent=h->started=false;
    h->deadline=h->now+30000;
    return true;
}

const char *hm_output(const hermes_t *h)
{
    return hm_open(h) && h->call>IDLE && !h->sent ? h->output : NULL;
}

bool hm_written(hermes_t *h,bool complete)
{
    if (!hm_output(h)) return false;
    h->started=true;
    if (!complete) return true;
    h->sent=true;
    remote_clear(h->output,sizeof(h->output));
    if (h->call==ANSWER) {
        // A JSON-RPC response has no ACK. Settlement can be from another viewer.
        h->outcome=HM_UNKNOWN;
        h->call=IDLE;
    }
    return true;
}

static bool describe_next(hermes_t *h,unsigned index)
{
    while (index<h->count) {
        hm_profile_t *p=&h->sources[index].info;
        if (h->scope.interactive || same_text(p->id,h->scope.primary)) {
            h->selected=index;
            return hm_queue(h,DESCRIBE,"runtime.describe",NULL);
        }
        p->status=HM_SEPARATE;
        ++index;
    }
    h->scanning=false;
    return true;
}

static bool roster(hermes_t *h,const json_t *r)
{
    const json_t *rows=field(r,"profiles");
    if (!is(rows,'[')) return false;
    bool found=false;
    EACH_VALUE(v,rows) {
        if (h->count==HM_PROFILES) return false;
        hm_profile_t *p=&h->sources[h->count].info;
        if (!hm_copy(p->name,sizeof(p->name),str(v,"name")) || !hm_copy(p->id,sizeof(p->id),str(v,"path")))
            return false;
        for (unsigned i=0; i<h->count; ++i) {
            const hm_profile_t *other=&h->sources[i].info;
            if (same_text(p->id,other->id) || same_text(p->name,other->name)) return false;
        }
        found |= same_text(p->id,h->scope.primary);
        ++h->count;
    }
    h->scanning=true;
    return found && describe_next(h,0);
}

static bool scan_done(hermes_t *h,hm_status_t status)
{
    h->sources[h->selected].info.status=status;
    return !h->scanning || describe_next(h,h->selected+1);
}

static bool list_page(hermes_t *h,hm_call_t call)
{
    hm_source_t *s=&h->sources[h->selected];
    const char *cursor=hermes_catalog_cursor(s->catalog);
    char query[401];
    if ((cursor && !hm_token(cursor,HM_CURSOR)) || !hm_quote(query,sizeof(query),s->query)) return false;
    return hm_queue(h,call,"session.list","\"scope\":\"stored\",\"limit\":32,\"picker\":true,\"include_hidden\":%s%s%s%s%s%s%s",
        call==VISIBLE?"false":"true", *query?",\"query\":\"":"",query,*query?"\"":"",
        cursor?",\"cursor\":\"":"",cursor?cursor:"",cursor?"\"":"");
}

static bool scan(hermes_t *h,const char *query)
{
    hm_source_t *s=&h->sources[h->selected];
    hermes_catalog_t *new_catalog=*query ? hermes_search_new() : hermes_catalog_new();
    if (!new_catalog) {
        bool discovery=h->scanning;
        return scan_done(h,HM_INCOMPLETE) && discovery;
    }
    h->page_valid=false;
    hermes_catalog_free(s->catalog);
    s->catalog=new_catalog;
    s->visible_scanned=s->info.metadata_partial=false;
    s->info.status=HM_SCANNING;
    strcpy(s->query,query);
    return *query ? list_page(h,STORED) : hm_queue(h,LIVE,"session.list",
        "\"scope\":\"live\",\"limit\":200,\"include_hidden\":true");
}

static bool describe(hermes_t *h,const json_t *r,const char *error)
{
    hm_source_t *s=&h->sources[h->selected];
    hm_profile_t *p=&s->info;
    if (error) {
        // Older canonical dispatchers route a sibling but reject the profile
        // parameter on describe itself. Never retry it against the default.
        if (same_text(error,"invalid_params") && !same_text(p->id,h->scope.primary)) {
            p->transcript=true; // An explicit scoped read may still be refused.
            p->models=true; // model.options accepts a profile; no creation grant.
            return scan(h,"");
        }
        return scan_done(h,same_text(error,"profile_mismatch") ? HM_SEPARATE : HM_DENIED);
    }
    if (!same_text(str(r,"instance_id"),h->scope.instance) || !same_text(str(r,"profile_id"),p->id) ||
        !number(field(r,"authority_epoch"),&p->epoch) ||
        (same_text(p->id,h->scope.primary) && p->epoch!=h->scope.epoch)) return scan_done(h,HM_SEPARATE);
    const json_t *caps=field(r,"capabilities"), *create=field(r,"session_create");
    const json_t *sources=field(create,"sources"), *params=field(create,"parameters");
    p->replay=has(caps,"event-replay-v1");
    p->transcript=has(caps,"session-transcript-v1");
    p->can_submit=p->replay && has(caps,"durable-admission-v1");
    p->can_create=p->can_submit && has(caps,"local-cli-create-v1") && has(sources,"cli") &&
        has(params,"request_id") && has(params,"source") && has(params,"provider") && has(params,"model");
    p->models=true;
    return scan(h,"");
}

static bool queue_options(hermes_t *h,hm_call_t call)
{
    return hm_queue(h,call,"model.options","\"explicit_only\":true,\"include_unconfigured\":false,\"refresh\":false");
}

bool hm_model_options(hermes_t *h,unsigned profile)
{
    const hm_profile_t *p=hm_profile(h,profile);
    if (!hm_idle(h) || h->attached || !p || !p->models || p->status==HM_SCANNING ||
        p->status==HM_DENIED || p->status==HM_SEPARATE) return false;
    hm_clear_models(h);
    h->models=calloc(1,sizeof(*h->models));
    if (!h->models) return false;
    h->model_profile=h->selected=profile;
    h->models->state=HM_MODELS_LOADING;
    if (queue_options(h,MODEL_OPTIONS)) return true;
    hm_clear_models(h);
    return false;
}

const hm_models_t *hm_models(const hermes_t *h,unsigned profile)
{
    return hm_open(h) && h->models && h->model_profile==profile &&
           (h->models->state!=HM_MODELS_READY || h->now<h->models->expires) ? h->models : NULL;
}

void hm_clear_models(hermes_t *h)
{
    if (!h || !h->models) return;
    if (h->reviewing && h->review.action==HM_START_MODEL) hm_invalidate(h);
    remote_clear(h->models,sizeof(*h->models));
    free(h->models);
    h->models=NULL;
}

static bool model_refused(hermes_t *h)
{
    remote_clear(&h->model_pick,sizeof(h->model_pick));
    h->outcome=HM_FAILED;
    return true;
}

static bool models_result(hermes_t *h,hm_call_t call,const json_t *r,const json_t *error,const char *reason)
{
    if (call==MODEL_VERIFY_PROFILE) {
        const hm_profile_t *p=&h->sources[h->selected].info;
        const json_t *caps=field(r,"capabilities"), *create=field(r,"session_create");
        const json_t *params=field(create,"parameters");
        uint64_t epoch;
        if (!h->models || error || h->now>=h->reviewed_until || !hm_can_start_model(h,h->selected) ||
            !same_text(str(r,"instance_id"),h->scope.instance) || !same_text(str(r,"profile_id"),p->id) ||
            !number(field(r,"authority_epoch"),&epoch) || epoch!=p->epoch ||
            !has(caps,"local-cli-create-v1") || !has(caps,"event-replay-v1") || !has(caps,"durable-admission-v1") ||
            !has(field(create,"sources"),"cli") || !has(params,"request_id") || !has(params,"source") ||
            !has(params,"provider") || !has(params,"model") || !queue_options(h,MODEL_VERIFY_OPTIONS)) {
            hm_clear_models(h);
            return model_refused(h);
        }
        return true;
    }
    hm_models_t *m=h->models;
    if (!m) return call==MODEL_OPTIONS || model_refused(h); // User left while the read was in flight.
    remote_clear(m,sizeof(*m));
    m->revision=h->next_id;
    m->expires=h->now+HM_MODELS_MS;
    if (error) {
        const json_t *code=field(error,"code");
        m->state=same_text(reason,"permission_denied") || same_text(reason,"profile_mismatch") ? HM_MODELS_DENIED :
            is(code,'#') && code->length==6 && !memcmp(code->text,"-32601",6) ? HM_MODELS_INCOMPATIBLE : HM_MODELS_FAILED;
    } else {
        const hm_profile_t *p=&h->sources[h->selected].info;
        uint64_t epoch;
        bool scope_matches=(!field(r,"profile_id") || same_text(str(r,"profile_id"),p->id)) &&
            (!field(r,"instance_id") || same_text(str(r,"instance_id"),h->scope.instance)) &&
            (!field(r,"authority_epoch") || (number(field(r,"authority_epoch"),&epoch) && epoch==p->epoch));
        m->state=scope_matches && hm_parse_models(m,r) ? HM_MODELS_READY : HM_MODELS_INCOMPATIBLE;
    }
    if (call==MODEL_OPTIONS) return true;
    if (m->state==HM_MODELS_READY && h->now<h->reviewed_until && hm_can_start_model(h,h->selected)) {
        for (unsigned i=0;i<m->count;++i) {
            if (!hm_same_model(&m->rows[i],&h->model_pick)) continue;
            if (hm_queue(h,CREATE,"session.create",
                         "\"request_id\":\"%s\",\"source\":\"cli\",\"provider\":\"%s\",\"model\":\"%s\"",
                         h->action_id,h->model_pick.provider,h->model_pick.model)) return true;
            break;
        }
    }
    return model_refused(h);
}

bool hm_search(hermes_t *h,unsigned index,const char *query)
{
    if (!hm_idle(h) || h->attached || !hm_catalog(h,index) || !query || (*query && !hm_plain(query,201,false))) return false;
    h->selected=index;
    return scan(h,query);
}

bool hm_visibility(hermes_t *h,unsigned index)
{
    if (!hm_idle(h) || h->attached || !hm_catalog(h,index) || h->sources[index].visible_scanned ||
        h->sources[index].info.status==HM_INCOMPLETE) return false;
    h->selected=index;
    h->metadata=0;
    h->sources[index].visible_scanned=true;
    return list_page(h,VISIBLE);
}

static bool next_info(hermes_t *h)
{
    hm_source_t *s=&h->sources[h->selected];
    const hermes_row_t *row;
    while ((row=hermes_catalog_row(s->catalog,h->metadata))) {
        if (row->stored && !row->archived_known && hm_token(row->id,sizeof(row->id)))
            return hm_queue(h,INFO,"session.info","\"session_id\":\"%s\"",row->id);
        ++h->metadata;
    }
    return true;
}

static bool inventory(hermes_t *h,hm_call_t call,const json_t *r,const char *error)
{
    hm_source_t *s=&h->sources[h->selected];
    if (call==DESCRIBE) return describe(h,r,error);
    if (!error && field(r,"profile_id") && !same_text(str(r,"profile_id"),s->info.id))
        return scan_done(h,HM_SEPARATE);
    if (call==INFO) {
        const hermes_row_t *row=hermes_catalog_row(s->catalog,h->metadata++);
        if (error || !same_text(str(r,"profile_id"),s->info.id) || !boolean(field(r,"archived")) ||
            !hermes_catalog_info(s->catalog,row->id,r)) s->info.metadata_partial=true;
        return next_info(h);
    }
    if (error) {
        if (call==VISIBLE) { s->info.metadata_partial=true; return next_info(h); }
        return scan_done(h,same_text(error,"profile_mismatch") ? HM_SEPARATE : HM_INCOMPLETE);
    }
    if (call==VISIBLE) {
        if (!hermes_catalog_visible_page(s->catalog,r)) { s->info.metadata_partial=true; return true; }
        return hermes_catalog_cursor(s->catalog) ? list_page(h,VISIBLE) : next_info(h);
    }
    if (!hermes_catalog_page(s->catalog,r,call==STORED)) return scan_done(h,HM_INCOMPLETE);
    if (call==LIVE || hermes_catalog_cursor(s->catalog)) return list_page(h,STORED);
    return scan_done(h,s->info.replay ? HM_AVAILABLE : HM_READ_ONLY);
}

bool hm_history(hermes_t *h,unsigned profile,const char *session,bool older)
{
    if (!hm_idle(h) || h->attached || !hermes_catalog_find(hm_catalog(h,profile),session) ||
        !hm_token(session,sizeof(h->page.session)) || !h->sources[profile].info.transcript) return false;
    if (older && (!h->page_valid || !h->page.more || profile!=h->page.profile || !same_text(session,h->page.session)))
        return false;
    h->selected=profile;
    h->page_valid=false;
    h->page.profile=profile;
    if (!hm_copy(h->page.session,sizeof(h->page.session),session)) return false;
    if (!older) remote_clear(h->cursor,sizeof(h->cursor));
    return hm_queue(h,HISTORY,"session.transcript","\"session_id\":\"%s\",\"order\":\"latest\",\"limit\":8%s%s%s",
                    session,older?",\"cursor\":\"":"",h->cursor,older?"\"":"");
}

static bool history(hermes_t *h,const json_t *r)
{
    const json_t *rows=field(r,"rows"), *next=field(r,"next_cursor");
    if (!is(rows,'[') || !same_text(str(r,"session_id"),h->page.session) || !next || !boolean(field(r,"reset")))
        return false;
    h->page.reset=is(field(r,"reset"),'t');
    h->page.more=!is(next,'n');
    if (h->page.more && (same_text(string(next),h->cursor) || !hm_copy(h->cursor,sizeof(h->cursor),string(next))))
        return false;
    remote_clear(h->page.rows,sizeof(h->page.rows));
    h->page.count=0;
    EACH_VALUE(v,rows) {
        if (h->page.count>=sizeof(h->page.rows)/sizeof(h->page.rows[0])) return false;
        hm_message_t *m=&h->page.rows[h->page.count++];
        const char *text=str(v,"text");
        if (!hm_copy(m->role,sizeof(m->role),str(v,"role"))) return false;
        m->compaction=same_text(str(v,"row_kind"),"compaction");
        m->partial=is(field(v,"truncated"),'t');
        if (!text || (*text && !hm_plain(text,UINT16_MAX+1u,true))) {
            m->partial=true;
            strcpy(m->text,"Unsupported content. Review on computer.");
        } else {
            size_t n=strlen(text);
            if (n>=sizeof(m->text)) { n=sizeof(m->text)-1; m->partial=true; }
            memcpy(m->text,text,n);
        }
    }
    h->page_valid=true;
    return true;
}

static bool frame(hermes_t *h,const json_t *root)
{
    if (!same_text(str(root,"jsonrpc"),"2.0")) return false;
    const json_t *id=field(root,"id"), *r=field(root,"result"), *error=field(root,"error");
    if (field(root,"method")) {
        const json_t *p=field(root,"params");
        if (r || error || !is(p,'{')) return false;
        if (id) return h->call!=WAIT_READY && hm_request(h,root);
        if (!same_text(str(root,"method"),"event")) return false;
        if (h->call!=WAIT_READY) return hm_event(h,p);
        if (!same_text(str(p,"type"),"gateway.ready") || !is(field(field(p,"payload"),"session_authority"),'t'))
            return false;
        h->call=IDLE;
        return hm_queue(h,CAPABILITIES,"client.capabilities","\"server_requests\":true");
    }
    uint64_t n;
    if (!h->sent || h->call<=IDLE || !number(id,&n) || n!=h->next_id || (!!r==!!error) ||
        (r && !is(r,'{')) || (error && !is(error,'{'))) return false;
    const char *reason=str(field(error,"data"),"reason");
    if (error && !reason) reason="refused";
    hm_call_t call=h->call;
    h->call=IDLE;
    if (call==PING) return is(field(r,"pong"),'t');
    if (call==CAPABILITIES) {
        const json_t *methods=field(r,"server_requests");
        h->server_approval=has(methods,"approval");
        return is(methods,'[') && hm_queue(h,ROSTER,"profiles.list","\"include_sessions\":false");
    }
    if (call==ROSTER) return roster(h,r);
    if (call<=INFO) return inventory(h,call,r,reason);
    if (call==HISTORY) {
        if (!error && (!field(r,"profile_id") || same_text(str(r,"profile_id"),h->sources[h->selected].info.id)) &&
            history(h,r)) return true;
        h->outcome=error ? HM_VIEW_ONLY : HM_FAILED;
        return true;
    }
    if (call==MODEL_OPTIONS || call==MODEL_VERIFY_PROFILE || call==MODEL_VERIFY_OPTIONS)
        return models_result(h,call,r,error,reason);
    return hm_control_result(h,call,r,reason);
}

bool hm_receive(hermes_t *h,char *text,size_t size)
{
    if (!hm_open(h) || !text || !size || text[size] || memchr(text,0,size) ||
        !json_parse_line(text,h->tokens,HM_TOKENS) || !frame(h,h->tokens)) {
        return broken(h);
    }
    h->activity=h->now;
    return true;
}

bool hm_tick(hermes_t *h,uint64_t now)
{
    if (!hm_open(h) || now<h->now || (h->call!=IDLE && now>=h->deadline) ||
        (h->call>=SUBMIT && !h->sent && now>=h->reviewed_until)) {
        return broken(h);
    }
    h->now=now;
    if (h->prompt.expires && h->now>=h->prompt.expires) {
        hm_clear_prompt(h);
        h->session.computer_only=true;
    }
    if (h->reviewing && now>=h->review.expires) hm_invalidate(h);
    if (h->call==IDLE && now-h->activity>=20000) return hm_queue(h,PING,"ping",NULL);
    return true;
}
