// SPDX-License-Identifier: Apache-2.0
#include "desk_source.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    CLOSED, PROFILE, SEARCH, FILTER, SCAN, PRESET, MODELS, SESSION, HISTORY, HISTORY_WAIT,
    RESUMING, ATTACHED, REPLY, CHOICE, REVIEW, SENDING, RECEIPT, RESULT
} hm_panel_mode_t;

typedef struct {
    uint64_t revision, updated;
    size_t count;
    hm_status_t status;
    hermes_filter_t filter;
    bool searched, visibility_requested, visibility_busy;
} profile_ui_t;

typedef struct {
    hm_panel_mode_t mode, return_to;
    hm_action_t sent;
    unsigned profile, option, message;
    const hm_preset_t *preset;
    uint64_t reply_generation, model_revision;
    bool history_older, need_history, history_refused, resume_refused;
    bool retain_attachment, receipt_available;
    char session[257];
    const char *result; // constant, never borrowed server text
    hm_review_t review;
} detail_t;

typedef struct {
    desk_source_t base;
    hermes_t *hm;
    const hm_config_t *cfg;
    remote_state_t *owner;
    uint64_t epoch, opened;
    profile_ui_t *profiles;
    unsigned profile_count;
    bool clear_history;
    detail_t detail;
} desk_hm_t;

enum { PROFILE_ROW=1, PRESET_ROW, RECEIPT_ROW, MODELS_ROW, FIRST_SESSION_ROW };
static const char *const filters[]={"All sessions","Visible","Hidden","Archived","Unarchived","Refresh"};
#define REFRESH_OPTION ((unsigned)(sizeof(filters)/sizeof(filters[0])-1))

static bool unlocked(const desk_hm_t *d)
{
    return d->owner->lock==REMOTE_OPEN && d->owner->epoch==d->epoch;
}

static profile_ui_t *ui_profile(const desk_hm_t *d,unsigned profile)
{
    return d->profiles && profile<d->profile_count ? &d->profiles[profile] : NULL;
}

// Presentation labels may be shortened, IDs never are. Render non-ASCII
// bytes as visible placeholders rather than sending controls or partial UTF-8.
static void label(char *out,size_t cap,const char *in)
{
    if (!in) in="";
    size_t n=0;
    while (n+1<cap && in[n]) {
        unsigned char c=(unsigned char)in[n];
        out[n++]=c>=32 && c<=126 ? (char)c : '?';
    }
    if (in[n] && n>=3) memcpy(out+n-3,"...",3);
    out[n]=0;
}

static void origin(char *out,size_t cap,const desk_hm_t *d,const char *profile)
{
    char host[29], name[38];
    label(host,sizeof(host),d->cfg->label);
    label(name,sizeof(name),profile);
    snprintf(out,cap,"Hermes | %s | %s",host,name);
}

static uint64_t session_key(const char *s)
{
    uint64_t key=UINT64_C(14695981039346656037);
    for (;*s;++s) key=(key^(unsigned char)*s)*UINT64_C(1099511628211);
    return key ? key : 1;
}

static remote_id_t identity(const desk_hm_t *d,unsigned profile,uint64_t key,uint64_t slot)
{
    return (remote_id_t){.host=d->cfg->host,.instance=d->cfg->connection,
        .profile=(uint64_t)profile+1,.session=key,.birth=slot};
}

static const char *profile_status(const hm_profile_t *p,const hermes_catalog_t *cat)
{
    if (!p) return "Profile unavailable";
    switch (p->status) {
    case HM_SCANNING: return "Scanning profile";
    case HM_SEPARATE: return "Separate attachment required";
    case HM_DENIED: return "Profile access denied";
    case HM_INCOMPLETE: return "Incomplete catalog";
    case HM_READ_ONLY: return "Read-only profile";
    case HM_AVAILABLE: break;
    }
    if (cat && hermes_catalog_failed(cat)) return "Incomplete catalog";
    if (hermes_catalog_capped(cat)) return "Live catalog may be capped";
    if (p->metadata_partial) return "Incomplete filter metadata";
    return "Profile available";
}

static remote_status_t profile_indicator(const hm_profile_t *p,const hermes_catalog_t *cat)
{
    switch (p->status) {
    case HM_DENIED: return REMOTE_DENIED;
    case HM_SCANNING: return REMOTE_WORKING;
    case HM_SEPARATE: case HM_INCOMPLETE: return REMOTE_UNAVAILABLE;
    case HM_READ_ONLY: case HM_AVAILABLE:
        if (p->metadata_partial || (cat && hermes_catalog_failed(cat)) || hermes_catalog_capped(cat))
            return REMOTE_UNAVAILABLE;
        return REMOTE_AVAILABLE;
    }
    return REMOTE_UNAVAILABLE;
}

static void row_revision(const desk_hm_t *d,unsigned index,panel_row_t *row)
{
    const profile_ui_t *u=ui_profile(d,index);
    row->revision=u ? u->revision : 1;
    row->updated_ms=u ? u->updated : d->opened;
}

static bool row_passes(const hermes_row_t *r,const profile_ui_t *u)
{
    return hermes_catalog_matches(r,u ? u->filter : HERMES_FILTER_ALL);
}

static bool same_session(const hm_session_t *s,unsigned profile,const char *id)
{
    return s && s->profile==profile && !strcmp(s->session,id);
}

static unsigned preset_profile(const desk_hm_t *d,const hm_preset_t *preset)
{
    unsigned n=hm_profile_count(d->hm), p=0;
    while (p<n && strcmp(hm_profile(d->hm,p)->name,preset->profile)) ++p;
    return p;
}

static bool preset_ready(const desk_hm_t *d,const hm_preset_t *preset,unsigned profile)
{
    return preset->source && !strcmp(preset->source,"cli") && hm_can_start_model(d->hm,profile);
}

static void rows(desk_source_t *source,remote_tab_t tab,desk_emit_t emit,void *ctx)
{
    const desk_hm_t *d=(const desk_hm_t *)source;
    if (!unlocked(d) || (tab!=REMOTE_SESSIONS && tab!=REMOTE_HOME && tab!=REMOTE_PRESETS && tab!=REMOTE_MODELS)) return;
    unsigned n=hm_profile_count(d->hm);
    if (tab==REMOTE_MODELS) {
        for (unsigned p=0;p<n;++p) {
            const hm_profile_t *prof=hm_profile(d->hm,p);
            panel_row_t row={.id=identity(d,p,1,MODELS_ROW),.title="Hermes models",
                .status=prof->models ? REMOTE_AVAILABLE : profile_indicator(prof,hm_catalog(d->hm,p))};
            origin(row.origin,sizeof(row.origin),d,prof->name);
            row_revision(d,p,&row);
            emit(ctx,&row);
        }
        return;
    }
    if (tab==REMOTE_PRESETS) {
        // Include enrolled presets even when the profile is separate or unavailable.
        for (unsigned i=0;i<d->cfg->preset_count;++i) {
            const hm_preset_t *preset=&d->cfg->presets[i];
            unsigned p=preset_profile(d,preset);
            panel_row_t row={.id=identity(d,0,(uint64_t)i+1,PRESET_ROW),
                .status=preset_ready(d,preset,p) ? REMOTE_AVAILABLE : REMOTE_UNAVAILABLE};
            row_revision(d,p,&row);
            label(row.title,sizeof(row.title),preset->name);
            origin(row.origin,sizeof(row.origin),d,preset->profile);
            emit(ctx,&row);
        }
        return;
    }
    const hm_session_t *active=hm_current(d->hm);
    if (active && hm_pending_receipt(d->hm)) {
        panel_row_t row={.id=identity(d,active->profile,session_key(active->session),RECEIPT_ROW),
                         .status=REMOTE_REVIEW,.title="Check receipt"};
        origin(row.origin,sizeof(row.origin),d,hm_profile(d->hm,active->profile)->name);
        row_revision(d,active->profile,&row);
        emit(ctx,&row);
    }
    for (unsigned p=0;p<n;++p) {
        const hm_profile_t *prof=hm_profile(d->hm,p);
        const hermes_catalog_t *cat=hm_catalog(d->hm,p);
        const profile_ui_t *u=ui_profile(d,p);
        panel_row_t row={0};
        origin(row.origin,sizeof(row.origin),d,prof->name);
        row_revision(d,p,&row);
        if (tab==REMOTE_SESSIONS) {
            row.id=identity(d,p,1,PROFILE_ROW);
            bool checking=u && u->visibility_busy;
            row.status=checking ? REMOTE_WORKING : profile_indicator(prof,cat);
            snprintf(row.title,sizeof(row.title),"Profile: %s",checking ? "Checking filters" : profile_status(prof,cat));
            emit(ctx,&row);
        }
        // Wait for the scan to reconcile compaction aliases before assigning
        // display slots. An incomplete scan still exposes the rows it has.
        if (prof->status==HM_SCANNING) continue;
        if (tab==REMOTE_SESSIONS && u && u->visibility_busy) continue;
        size_t total=hermes_catalog_count(cat);
        for (size_t i=0;i<total;++i) {
            const hermes_row_t *r=hermes_catalog_row(cat,i);
            bool current=same_session(active,p,r->id);
            if (tab==REMOTE_HOME ? !r->live : !row_passes(r,u)) continue;
            bool running=current ? active->running || active->queued : r->running;
            bool pending=current && (active->once || active->deny || active->computer_only);
            row.id=identity(d,p,session_key(r->id),i+FIRST_SESSION_ROW);
            row.status=pending ? REMOTE_REVIEW : running ? REMOTE_WORKING : r->live ? REMOTE_READY : REMOTE_DONE;
            char title[36], id[17];
            label(title,sizeof(title),*r->title ? r->title : "Session");
            label(id,sizeof(id),r->id);
            snprintf(row.title,sizeof(row.title),"%s [%s]",title,id);
            emit(ctx,&row);
        }
    }
}

static void drop_review(desk_hm_t *d)
{
    hm_cancel_review(d->hm);
    remote_clear(&d->detail.review,sizeof(d->detail.review));
}

static void leave(desk_source_t *source)
{
    desk_hm_t *d=(desk_hm_t *)source;
    if (d->detail.mode==REVIEW) drop_review(d);
    hm_clear_models(d->hm);
    remote_clear(&d->detail,sizeof(d->detail));
    d->clear_history=true;
    hm_clear_history(d->hm);
    if (hm_idle(d->hm)) {
        d->clear_history=false;
        if (!hm_pending_receipt(d->hm)) (void)hm_detach(d->hm);
    }
}

static bool open_row(desk_source_t *source,const panel_row_t *row)
{
    desk_hm_t *d=(desk_hm_t *)source;
    if (!unlocked(d) || d->detail.mode!=CLOSED || !row || row->id.host!=d->cfg->host ||
        row->id.instance!=d->cfg->connection || !row->id.profile) return false;
    unsigned profile;
    const hm_preset_t *preset=NULL;
    const hermes_row_t *session=NULL;
    hm_panel_mode_t mode;
    if (row->id.birth==PRESET_ROW) {
        if (row->id.profile!=1 || !row->id.session || row->id.session>d->cfg->preset_count) return false;
        preset=&d->cfg->presets[row->id.session-1];
        profile=preset_profile(d,preset);
        mode=PRESET;
    } else {
        if (row->id.profile>hm_profile_count(d->hm)) return false;
        profile=(unsigned)(row->id.profile-1);
        const hm_profile_t *p=hm_profile(d->hm,profile);
        if (row->id.birth==PROFILE_ROW && row->id.session==1) mode=PROFILE;
        else if (row->id.birth==MODELS_ROW && row->id.session==1) mode=MODELS;
        else if (row->id.birth==RECEIPT_ROW) {
            const hm_session_t *s=hm_current(d->hm);
            if (!s || !hm_pending_receipt(d->hm) || s->profile!=profile ||
                session_key(s->session)!=row->id.session) return false;
            mode=ATTACHED;
        } else {
            const hermes_catalog_t *cat=hm_catalog(d->hm,profile);
            if (p->status==HM_SCANNING || row->id.birth<FIRST_SESSION_ROW ||
                row->id.birth-FIRST_SESSION_ROW>=hermes_catalog_count(cat)) return false;
            session=hermes_catalog_row(cat,(size_t)(row->id.birth-FIRST_SESSION_ROW));
            if (session_key(session->id)!=row->id.session) return false;
            mode=SESSION;
        }
    }
    const profile_ui_t *u=ui_profile(d,profile);
    if (row->revision!=(u ? u->revision : 1)) return false;
    d->detail.mode=mode;
    d->detail.profile=profile;
    d->detail.preset=preset;
    if (mode==ATTACHED) {
        strcpy(d->detail.session,hm_current(d->hm)->session);
        d->detail.receipt_available=d->detail.retain_attachment=true;
    }
    if (session) {
        strcpy(d->detail.session,session->id);
        d->detail.need_history=true;
    }
    return true;
}

static const hm_page_t *page(const desk_hm_t *d)
{
    const detail_t *v=&d->detail;
    const hm_page_t *p=hm_page(d->hm);
    return p && p->profile==v->profile && !strcmp(p->session,v->session) ? p : NULL;
}

static const hm_session_t *current(const desk_hm_t *d)
{
    const detail_t *v=&d->detail;
    const hm_session_t *s=hm_current(d->hm);
    return same_session(s,v->profile,v->session) ? s : NULL;
}

static bool reply_current(const desk_hm_t *d)
{
    const hm_session_t *s=current(d);
    const hm_profile_t *p=hm_profile(d->hm,d->detail.profile);
    return s && s->generation==d->detail.reply_generation && !s->running && !s->queued &&
           !s->once && !s->deny && !s->computer_only && p && p->can_submit && hm_outcome(d->hm)!=HM_UNKNOWN;
}

static void result(desk_hm_t *d,hm_panel_mode_t back,const char *message)
{
    d->detail.mode=RESULT;
    d->detail.return_to=back;
    d->detail.result=message;
}

static hm_panel_mode_t review_back(hm_action_t action)
{
    return action==HM_START_MODEL ? MODELS : ATTACHED;
}

static void changed(desk_hm_t *d)
{
    hm_panel_mode_t back=review_back(d->detail.review.action);
    drop_review(d);
    result(d,back,"Review changed or expired");
}

static const char *outcome(hm_outcome_t out,hm_action_t action)
{
    switch (out) {
    case HM_ACCEPTED: return action==HM_SEND ? "Admitted; not finished" : "Accepted; session started";
    case HM_SETTLED: return action==HM_STOP ? "Interrupted" : "Settled";
    case HM_UNKNOWN: return "Unknown outcome; not retried";
    case HM_VIEW_ONLY: return "Control refused; read-only";
    default: return "Operation failed or refused";
    }
}

static void update_profiles(desk_hm_t *d,bool idle)
{
    unsigned n=hm_profile_count(d->hm);
    if (n && !d->profile_count) {
        d->profile_count=n;
        d->profiles=calloc(n,sizeof(*d->profiles));
    }
    if (!d->profiles) return;
    for (unsigned i=0;i<n && i<d->profile_count;++i) {
        profile_ui_t *u=&d->profiles[i];
        const hm_profile_t *p=hm_profile(d->hm,i);
        size_t count=hermes_catalog_count(hm_catalog(d->hm,i));
        if (!u->revision || u->count!=count || u->status!=p->status || (idle && u->visibility_busy)) {
            if (idle) u->visibility_busy=false;
            ++u->revision;
            u->updated=d->owner->now;
            u->count=count;
            u->status=p->status;
        }
    }
}

static bool history(desk_hm_t *d,bool older,hm_panel_mode_t back)
{
    detail_t *v=&d->detail;
    if (!hm_history(d->hm,v->profile,v->session,older)) return false;
    v->history_older=older;
    v->history_refused=false;
    v->message=0;
    v->return_to=back;
    v->mode=HISTORY_WAIT;
    return true;
}

static void poll(desk_source_t *source)
{
    desk_hm_t *d=(desk_hm_t *)source;
    detail_t *v=&d->detail;
    if (!unlocked(d)) {
        remote_clear(v,sizeof(*v));
        if (d->profiles) remote_clear(d->profiles,d->profile_count*sizeof(*d->profiles));
        source->attention=0;
        source->sending=false;
        source->status="Locked";
        return;
    }
    hm_outcome_t out=hm_outcome(d->hm);
    bool idle=hm_idle(d->hm);
    update_profiles(d,idle);
    if (v->mode==MODELS) {
        const hm_models_t *m=hm_models(d->hm,v->profile);
        if (m && m->revision!=v->model_revision) {
            v->model_revision=m->revision;
            v->option=0;
        }
    }
    source->sending=out==HM_SENDING || (v->mode==SENDING && !idle);
    source->status=source->sending ? "Sending" : out==HM_UNKNOWN ? "Unknown outcome" :
        !idle ? "Syncing" : out==HM_ACCEPTED ? "Accepted" : out==HM_SETTLED ? "Settled" : "Ready";
    if (v->mode==REVIEW && !hm_review_current(d->hm,&v->review)) changed(d);
    if (v->mode==REPLY && !reply_current(d)) result(d,ATTACHED,"Session changed. Draft discarded.");
    if (idle && d->clear_history) {
        hm_clear_history(d->hm);
        d->clear_history=false;
    }
    const hm_session_t *s=hm_current(d->hm);
    source->attention=s && (s->once || s->deny || s->computer_only) ? 1u : 0u;
    if (!idle) return;
    if (s && !v->retain_attachment && !hm_pending_receipt(d->hm)) {
        (void)hm_detach(d->hm);
        return;
    }
    switch (v->mode) {
    case SCAN: v->mode=PROFILE; break;
    case SESSION:
        if (v->need_history) {
            v->need_history=false;
            if (!history(d,false,SESSION)) v->history_refused=true;
        }
        break;
    case HISTORY_WAIT:
        v->history_refused=!page(d);
        v->mode=v->history_refused ? SESSION : v->return_to;
        break;
    case RESUMING:
        v->retain_attachment=current(d)!=NULL;
        v->resume_refused=!v->retain_attachment;
        v->mode=v->retain_attachment ? ATTACHED : SESSION;
        break;
    case SENDING: {
        hm_action_t action=v->sent;
        v->receipt_available=action==HM_SEND && (out==HM_ACCEPTED || out==HM_UNKNOWN);
        if (action==HM_START_MODEL && v->preset && s && s->profile==v->profile && out==HM_ACCEPTED) {
            strcpy(v->session,s->session);
            result(d,ATTACHED,"Session created. No prompt sent.");
        } else if (action==HM_START_MODEL) {
            v->retain_attachment=false;
            result(d,MODELS,out==HM_ACCEPTED ? "Agent session created. No prompt sent. Open Sessions and refresh this profile." :
                   out==HM_UNKNOWN ? "Creation outcome unknown. Check Sessions or the computer; not retried." :
                   "Cannot start this route. Check its eligibility on the computer; not retried.");
        } else result(d,ATTACHED,outcome(out,action));
        break;
    }
    case RECEIPT:
        v->receipt_available=out==HM_ACCEPTED || out==HM_UNKNOWN;
        result(d,ATTACHED,outcome(out,HM_SEND));
        break;
    default: break;
    }
}

static const char *verb(hm_action_t action)
{
    switch (action) {
    case HM_START_MODEL: return "Start";
    case HM_STOP: return "Stop";
    case HM_SEND: return "Send";
    case HM_ONCE: return "Approve once";
    case HM_DENY: return "Deny";
    }
    return "Confirm";
}

static int review_body(const desk_hm_t *d,char *body,size_t capacity)
{
    const detail_t *v=&d->detail;
    const hm_review_t *r=&v->review;
    const hm_profile_t *p=hm_profile(d->hm,v->profile);
    if (!p || strcmp(p->name,r->profile)) return -1;
    if (r->action==HM_START_MODEL)
        return snprintf(body,capacity,"Run an agent\nHermes host: %s\nGateway: %s\nProfile: %s\nProfile ID: %s\n"
            "Session: %s\nProvider: %s\nModel: %s\nBilling: %s\n\n"
            "Start rechecks this route and creates one session. No prompt is sent. "
            "Future turns use this host's agent configuration and may incur charges.",
            r->label,r->instance,r->profile,p->id,v->preset ? v->preset->name : "New CLI agent",
            r->model.provider,r->model.model,hm_billing_label(r->model.billing));
    if (r->action==HM_SEND && *r->model.provider)
        return snprintf(body,capacity,"Send\nHermes host: %s\nGateway: %s\nProfile: %s\nProfile ID: %s\n"
            "Session: %s\nGeneration: %" PRIu64 "\nAt creation:\nProvider: %s\nModel: %s\nBilling: %s\n"
            "Reply text:\n%s\nEffect: One agent prompt. Host controls tools and actual charges.",
            r->label,r->instance,r->profile,p->id,r->session,r->generation,r->model.provider,r->model.model,
            hm_billing_label(r->model.billing),r->text);
    const char *heading, *content, *effect;
    switch (r->action) {
    case HM_STOP: heading="Execution"; content="Current running turn"; effect="Requests an interrupt; waits for the host result."; break;
    case HM_SEND: heading="Reply text"; content=r->text; effect="One agent prompt. Host controls model and tools. Billing unverified; charges may apply."; break;
    case HM_ONCE: heading="Command or edit"; content=r->command; effect="Allows this request once. No lasting permission."; break;
    default: heading="Command or edit"; content=r->command; effect="Denies this request. No command or edit is approved."; break;
    }
    const char *value=r->consequence;
    const char *field=*value ? "Consequence: " : "";
    return snprintf(body,capacity,"%s\nHermes host: %s\nGateway: %s\nProfile: %s\nProfile ID: %s\nSession: %s\n"
        "Generation: %" PRIu64 "\n%s%s%s%s:\n%s\n%s%s%sEffect: %s",
        verb(r->action),r->label,r->instance,r->profile,p->id,r->session,r->generation,
        *r->prompt ? "Request: " : "",r->prompt,*r->prompt ? "\n" : "",heading,content,
        field,value,*value ? "\n" : "",effect);
}

static void prepare(desk_hm_t *d,hm_action_t action,const char *text)
{
    detail_t *v=&d->detail;
    hm_panel_mode_t back=review_back(action);
    bool ready=action==HM_START_MODEL ?
        hm_prepare_model(d->hm,v->profile,v->model_revision,v->option,&v->review) :
        hm_prepare(d->hm,action,text,&v->review);
    if (ready) {
        int n=review_body(d,NULL,0);
        if (n>=0 && (size_t)n<sizeof(((panel_t *)0)->body)) {
            v->mode=REVIEW;
            return;
        }
    }
    drop_review(d);
    result(d,back,"Cannot review; use computer");
}

static bool resumption(const desk_hm_t *d,const hm_profile_t *p)
{
    return p && p->status==HM_AVAILABLE && !d->detail.resume_refused && hm_idle(d->hm) &&
           !hm_current(d->hm) && hm_outcome(d->hm)!=HM_UNKNOWN;
}

static void scan(desk_hm_t *d,const char *query)
{
    detail_t *v=&d->detail;
    profile_ui_t *u=ui_profile(d,v->profile);
    if (u && hm_search(d->hm,v->profile,query)) {
        ++u->revision;
        u->updated=d->owner->now;
        u->searched=*query!=0;
        u->visibility_requested=u->visibility_busy=false;
        u->filter=HERMES_FILTER_ALL;
        v->mode=SCAN;
    } else result(d,PROFILE,"Catalog refresh unavailable");
}

static void apply_filter(desk_hm_t *d)
{
    detail_t *v=&d->detail;
    profile_ui_t *u=ui_profile(d,v->profile);
    if (!u) { result(d,PROFILE,"Filter unavailable"); return; }
    if (v->option==REFRESH_OPTION) { scan(d,""); return; }
    u->filter=(hermes_filter_t)v->option;
    ++u->revision;
    v->mode=PROFILE;
    if (u->filter!=HERMES_FILTER_ALL && !u->visibility_requested && hm_visibility(d->hm,v->profile)) {
        u->visibility_requested=u->visibility_busy=true;
        v->mode=SCAN;
    }
}

static bool input(desk_source_t *source,panel_key_t key,const char *text)
{
    desk_hm_t *d=(desk_hm_t *)source;
    detail_t *v=&d->detail;
    if (!unlocked(d) || v->mode==CLOSED) return false;
    if (v->mode==PRESET) v->profile=preset_profile(d,v->preset);
    const hm_profile_t *p=hm_profile(d->hm,v->profile);
    const hm_session_t *s=current(d);
    if (key==PANEL_BACK) {
        if (d->base.sending || v->mode==SENDING) return true;
        switch (v->mode) {
        case SEARCH: case FILTER: v->mode=PROFILE; return true;
        case HISTORY: v->mode=SESSION; return true;
        case REPLY: case CHOICE: v->mode=ATTACHED; return true;
        case REVIEW: {
            hm_panel_mode_t back=review_back(v->review.action);
            drop_review(d);
            v->mode=back;
            return true;
        }
        default: return false;
        }
    }
    if (key==PANEL_TEXT) {
        if (!text) return true;
        if (v->mode==SEARCH) scan(d,text);
        else if (v->mode==REPLY && reply_current(d)) prepare(d,HM_SEND,text);
        return true;
    }
    if (key!=PANEL_PRIMARY && key!=PANEL_SECONDARY) return true;
    bool primary=key==PANEL_PRIMARY, idle=hm_idle(d->hm);
    switch (v->mode) {
    case PROFILE:
        if (!idle || hm_current(d->hm) || !ui_profile(d,v->profile) || !hm_catalog(d->hm,v->profile)) break;
        if (primary) v->mode=SEARCH;
        else { v->mode=FILTER; v->option=HERMES_FILTER_ALL; }
        break;
    case FILTER:
        if (primary && idle) apply_filter(d);
        else if (!primary) v->option=(v->option+1)%(REFRESH_OPTION+1);
        break;
    case PRESET:
        if (primary && idle && preset_ready(d,v->preset,v->profile)) {
            if (hm_model_options(d->hm,v->profile)) v->mode=MODELS;
            else result(d,PRESET,"Could not load models for this profile");
        }
        break;
    case MODELS: {
        const hm_models_t *m=hm_models(d->hm,v->profile);
        if (!idle) break;
        if (m && m->state==HM_MODELS_READY && m->count && v->model_revision==m->revision) {
            if (!primary) v->option=(v->option+1)%m->count;
            else if (m->rows[v->option].state==HM_MODEL_READY && hm_can_start_model(d->hm,v->profile))
                prepare(d,HM_START_MODEL,NULL);
        } else if (primary && p && p->models && !hm_current(d->hm)) {
            if (!hm_model_options(d->hm,v->profile)) result(d,MODELS,"Could not load models for this profile");
        }
        break;
    }
    case SESSION:
        if (primary && page(d)) v->mode=HISTORY;
        if (!primary && resumption(d,p) && hm_resume(d->hm,v->profile,v->session)) {
            v->retain_attachment=true;
            v->need_history=false;
            v->mode=RESUMING;
        }
        break;
    case HISTORY: {
        const hm_page_t *hp=page(d);
        if (!hp) break;
        if (primary && v->message+1<hp->count) ++v->message;
        else if (primary && hp->more && idle) (void)history(d,true,HISTORY);
        else if (!primary && v->message) --v->message;
        else if (!primary && v->history_older && idle) (void)history(d,false,HISTORY);
        break;
    }
    case ATTACHED:
        if (!s || !idle) break;
        if (!primary && v->receipt_available) {
            if (hm_receipt(d->hm)) v->mode=RECEIPT;
            else result(d,ATTACHED,"Receipt not available");
        } else if (primary && s->once && s->deny) v->mode=CHOICE;
        else if (primary && (s->once || s->deny)) prepare(d,s->once ? HM_ONCE : HM_DENY,NULL);
        else if (primary && hm_outcome(d->hm)!=HM_UNKNOWN) {
            if (s->running) prepare(d,HM_STOP,NULL);
            else if (!s->queued && !s->computer_only && p && p->can_submit) {
                v->reply_generation=s->generation;
                v->mode=REPLY;
            }
        }
        break;
    case CHOICE:
        if (s && idle && (primary ? s->once : s->deny)) prepare(d,primary ? HM_ONCE : HM_DENY,NULL);
        break;
    case REVIEW:
        if (primary && idle) {
            if (!hm_review_current(d->hm,&v->review) || !hm_confirm(d->hm,&v->review)) changed(d);
            else {
                v->sent=v->review.action;
                remote_clear(&v->review,sizeof(v->review));
                if (v->sent==HM_START_MODEL) v->retain_attachment=true;
                v->mode=SENDING;
                d->base.sending=true;
            }
        }
        break;
    case RESULT:
        if (primary) v->mode=v->return_to;
        break;
    default: break;
    }
    return true;
}

static void profile_panel(const desk_hm_t *d,panel_t *out,const hm_profile_t *p)
{
    const detail_t *v=&d->detail;
    const hermes_catalog_t *cat=hm_catalog(d->hm,v->profile);
    const profile_ui_t *u=ui_profile(d,v->profile);
    out->kind=PANEL_DETAIL;
    strcpy(out->heading,"Hermes profile");
    label(out->subject,sizeof(out->subject),p ? p->name : "Profile unavailable");
    size_t total=hermes_catalog_count(cat), shown=total;
    if (u && u->filter!=HERMES_FILTER_ALL) {
        shown=0;
        for (size_t i=0;i<total;++i)
            if (row_passes(hermes_catalog_row(cat,i),u)) ++shown;
    }
    snprintf(out->body,sizeof(out->body),"%s\nProfile: %s\n%s: %zu of %zu\n%s%s%s%s",
        profile_status(p,cat),p ? p->name : "Unavailable",u && u->searched ? "Search results" : "Catalog",shown,total,
        u ? filters[u->filter] : filters[0],
        hermes_catalog_capped(cat) ? "\nLive list may have reached its cap." : "",
        (p && p->metadata_partial) || (cat && hermes_catalog_failed(cat)) ? "\nSome metadata or rows could not be loaded." : "",
        u && u->filter!=HERMES_FILTER_ALL ? "\nUnclassified rows may be omitted." : "");
    if (u && cat && hm_idle(d->hm) && !hm_current(d->hm)) {
        strcpy(out->primary,"Search");
        strcpy(out->secondary,"Filters");
    }
}

static void session_panel(const desk_hm_t *d,panel_t *out,const hm_profile_t *p)
{
    const detail_t *v=&d->detail;
    const hermes_row_t *r=hermes_catalog_find(hm_catalog(d->hm,v->profile),v->session);
    const hm_page_t *hp=page(d);
    out->kind=PANEL_DETAIL;
    strcpy(out->heading,"Hermes session");
    snprintf(out->body,sizeof(out->body),"Profile: %s\nSession: %s\n%s%s%s%s",
        p ? p->name : "Unavailable",out->subject,
        r && r->live ? (r->running ? "Live - working" : "Live") : "Stored session",
        r && r->hidden_known && r->hidden ? "\nHidden" : "",
        r && r->archived_known && r->archived ? "\nArchived" : "",
        v->resume_refused || (p && p->status==HM_READ_ONLY) ? "\nRead-only; control unavailable." : "");
    // Append the public ID independently of the compact heading/title.
    char id[sizeof(v->session)];
    label(id,sizeof(id),v->session);
    size_t used=strlen(out->body);
    snprintf(out->body+used,sizeof(out->body)-used,"\nID: %s",id);
    if (hp) strcpy(out->primary,"Transcript");
    if (resumption(d,p)) strcpy(out->secondary,"Resume");
    if (v->history_refused) strcpy(out->foot,"Transcript unavailable");
}

static void history_panel(const desk_hm_t *d,panel_t *out)
{
    const detail_t *v=&d->detail;
    const hm_page_t *hp=page(d);
    out->kind=PANEL_DETAIL;
    strcpy(out->heading,"Transcript");
    if (!hp) { strcpy(out->body,"Transcript unavailable"); return; }
    if (v->message<hp->count) {
        const hm_message_t *m=&hp->rows[v->message];
        snprintf(out->body,sizeof(out->body),"%s%s\n%s",m->role,m->compaction ? " (compaction)" : "",m->text);
        snprintf(out->foot,sizeof(out->foot),"%u/%u%s%s",v->message+1,hp->count,
            m->partial ? " | Partial message" : "",hp->reset ? " | Reset" : "");
    } else strcpy(out->body,"No transcript messages in this page.");
    if (v->message+1<hp->count) strcpy(out->primary,"Next message");
    else if (hp->more && hm_idle(d->hm)) strcpy(out->primary,"Older page");
    if (v->message) strcpy(out->secondary,"Previous");
    else if (v->history_older && hm_idle(d->hm)) strcpy(out->secondary,"Latest page");
}

static void attached_panel(const desk_hm_t *d,panel_t *out,const hm_profile_t *p)
{
    const hm_session_t *s=current(d);
    out->kind=PANEL_DETAIL;
    strcpy(out->heading,"Hermes control");
    if (!s) { strcpy(out->body,"Control unavailable or reconnecting."); return; }
    hm_outcome_t state=hm_outcome(d->hm);
    snprintf(out->body,sizeof(out->body),"Profile: %s\nSession: %s\nGeneration: %" PRIu64 "\n%s%s",
        p ? p->name : "Unavailable",s->session,s->generation,
        s->computer_only ? "Review on computer" : s->once || s->deny ? "Permission requested" :
        s->queued ? "Queued" : s->running ? "Working" : "Ready",
        state==HM_UNKNOWN ? "\nPrevious outcome unknown; no retry." : "");
    if (!hm_idle(d->hm)) return;
    if (d->detail.receipt_available) strcpy(out->secondary,"Receipt");
    if (s->once && s->deny) strcpy(out->primary,"Review");
    else if (s->once || s->deny) strcpy(out->primary,verb(s->once ? HM_ONCE : HM_DENY));
    else if (state!=HM_UNKNOWN) {
        if (s->running) strcpy(out->primary,"Stop");
        else if (!s->queued && !s->computer_only && p && p->can_submit) strcpy(out->primary,"Reply");
    }
}

static void model_panel(const desk_hm_t *d,panel_t *out,const hm_profile_t *p)
{
    const detail_t *v=&d->detail;
    const hm_models_t *m=hm_models(d->hm,v->profile);
    const char *ask="Ask a model: unavailable\nHermes cannot verify a model-only route without overrides or fallback.";
    out->kind=PANEL_DETAIL;
    strcpy(out->heading,"Hermes models");
    strcpy(out->subject,"Run an agent");
    if (m && m->state==HM_MODELS_LOADING) {
        out->kind=PANEL_WAIT;
        strcpy(out->body,"Reading configured providers for this profile. No session is being created.");
        return;
    }
    bool can_start=hm_can_start_model(d->hm,v->profile), idle=hm_idle(d->hm);
    const char *not_enrolled="New model sessions require an authorized CLI preset and compatible owner.";
    if (m && m->state==HM_MODELS_READY && v->model_revision==m->revision && m->count && v->option<m->count) {
        const hm_model_t *r=&m->rows[v->option];
        snprintf(out->body,sizeof(out->body),"Run an agent (%u/%u)%s\nHost: %s\nProfile: %s\nProvider: %s\nModel: %s\n"
                 "Billing: %s\n%s\n%s\n\n%s",v->option+1,m->count,m->partial ? " (partial catalog)" : "",
                 d->cfg->label,p->name,r->provider,*r->model ? r->model : "(no model)",
                 hm_billing_label(r->billing),hm_model_label(r->state),can_start ? "New CLI session only." : not_enrolled,ask);
        if (idle && can_start && r->state==HM_MODEL_READY) strcpy(out->primary,"Review start");
        if (idle && m->count>1) strcpy(out->secondary,"Next model");
        return;
    }
    const char *status=!p || !p->models ? profile_status(p,hm_catalog(d->hm,v->profile)) : !m ?
        "Load explicitly configured models for this profile." :
        m->state==HM_MODELS_DENIED ? "Model catalog access denied." :
        m->state==HM_MODELS_INCOMPATIBLE ? "Model catalog not supported by this owner." :
        m->state==HM_MODELS_FAILED ? "Model catalog could not be loaded." :
        m->partial ? "Catalog exceeds display limits; no verified models shown." : "No configured models returned.";
    snprintf(out->body,sizeof(out->body),"Run an agent\nHost: %s\nProfile: %s\n%s\n%s\n\n%s",
             d->cfg->label,p ? p->name : "(unavailable)",status,can_start ? "New CLI session only." : not_enrolled,ask);
    if (idle && p && p->models && !hm_current(d->hm)) strcpy(out->primary,"Load models");
}

static void render(desk_source_t *source,panel_t *out)
{
    desk_hm_t *d=(desk_hm_t *)source;
    const detail_t *v=&d->detail;
    if (!unlocked(d)) return;
    const hm_preset_t *preset=v->mode==PRESET ? v->preset : NULL;
    unsigned profile=preset ? preset_profile(d,preset) : v->profile;
    const hm_profile_t *p=hm_profile(d->hm,profile);
    const hermes_row_t *r=*v->session ? hermes_catalog_find(hm_catalog(d->hm,profile),v->session) : NULL;
    origin(out->destination,sizeof(out->destination),d,p ? p->name : preset ? preset->profile : "");
    label(out->subject,sizeof(out->subject),r && *r->title ? r->title : v->session);
    switch (v->mode) {
    case PROFILE: profile_panel(d,out,p); break;
    case SEARCH: case REPLY:
        out->kind=PANEL_INPUT;
        strcpy(out->heading,v->mode==SEARCH ? "Server search" : "Hermes reply");
        strcpy(out->subject,v->mode==SEARCH ? "Search this profile" : "Write a reply");
        if (v->mode==REPLY && reply_current(d)) {
            snprintf(out->reply,sizeof(out->reply),"Hermes: %s\nProfile: %s\nSession: %s\nGeneration: %" PRIu64,
                     d->cfg->label,p->name,v->session,v->reply_generation);
        }
        strcpy(out->foot,v->mode==SEARCH ? "Empty clears search" : "Nothing sent until confirmed");
        break;
    case FILTER:
        out->kind=PANEL_DETAIL;
        strcpy(out->heading,"Session filter");
        strcpy(out->subject,filters[v->option]);
        strcpy(out->body,v->option==REFRESH_OPTION ? "Reload live and stored sessions; clears search and filters." :
               "Filter this profile in Sessions. Unknown metadata does not match a specific filter.");
        if (hm_idle(d->hm)) strcpy(out->primary,"Apply");
        strcpy(out->secondary,"Next filter");
        break;
    case PRESET:
        out->kind=PANEL_DETAIL;
        strcpy(out->heading,"Hermes preset");
        if (!preset) break;
        label(out->subject,sizeof(out->subject),preset->name);
        if (preset_ready(d,preset,profile)) {
            strcpy(out->body,"Choose a model and review billing before creating a new CLI session. The host may check provider availability.");
            if (hm_idle(d->hm)) strcpy(out->primary,"Load models");
        } else {
            snprintf(out->body,sizeof(out->body),"Cannot start. Requires a full session list and explicit model support.\n%s",
                     profile_status(p,hm_catalog(d->hm,profile)));
        }
        break;
    case MODELS: model_panel(d,out,p); break;
    case SESSION: session_panel(d,out,p); break;
    case HISTORY: history_panel(d,out); break;
    case ATTACHED: attached_panel(d,out,p); break;
    case CHOICE: {
        const hm_session_t *s=current(d);
        out->kind=PANEL_DETAIL;
        strcpy(out->heading,"Permission");
        strcpy(out->body,"Choose a decision to review. The next screen shows the exact request before any decision is sent.");
        if (s && hm_idle(d->hm)) {
            if (s->once) strcpy(out->primary,"Approve once");
            if (s->deny) strcpy(out->secondary,"Deny");
        }
        break;
    }
    case REVIEW:
        if (hm_review_current(d->hm,&v->review)) {
            int n=review_body(d,out->body,sizeof(out->body));
            if (n>=0 && (size_t)n<sizeof(out->body)) {
                out->kind=PANEL_REVIEW;
                strcpy(out->heading,"Review Hermes");
                strcpy(out->primary,verb(v->review.action));
                strcpy(out->foot,"Read all pages before confirming");
                break;
            }
        }
        out->kind=PANEL_RESULT;
        strcpy(out->heading,"Review changed");
        strcpy(out->body,"No action sent. Open a fresh review.");
        break;
    case SCAN: case HISTORY_WAIT: case RESUMING: case SENDING: case RECEIPT:
        out->kind=PANEL_WAIT;
        strcpy(out->heading,v->mode==SENDING ? "Sending" : v->mode==RESUMING ? "Connecting" : "Reading");
        strcpy(out->body,v->mode==SCAN ? "Updating profile catalog." : v->mode==HISTORY_WAIT ? "Loading transcript." :
            v->mode==RESUMING ? "Resuming and checking session events." : v->mode==RECEIPT ? "Checking admission receipt." :
            v->sent==HM_START_MODEL ? "Checking the reviewed route and waiting for the host. No prompt will be sent." :
            "Waiting for the host result. The operation will not be retried automatically.");
        break;
    case RESULT:
        out->kind=PANEL_RESULT;
        strcpy(out->heading,"Hermes result");
        strcpy(out->body,v->result);
        strcpy(out->primary,"Continue");
        break;
    default: break;
    }
}

static void destroy(desk_source_t *source)
{
    desk_hm_t *d=(desk_hm_t *)source;
    if (d->profiles) {
        remote_clear(d->profiles,d->profile_count*sizeof(*d->profiles));
        free(d->profiles);
    }
    remote_clear(d,sizeof(*d));
    free(d);
}

desk_source_t *desk_hermes(hermes_t *adapter,const hm_config_t *config,remote_state_t *owner)
{
    if (!adapter || !config || !owner || config->owner!=owner || owner->lock!=REMOTE_OPEN) return NULL;
    desk_hm_t *d=calloc(1,sizeof(*d));
    if (!d) return NULL;
    d->base=(desk_source_t){.poll=poll,.rows=rows,.open=open_row,.input=input,.render=render,.leave=leave,.destroy=destroy,
        .status="Syncing"};
    d->hm=adapter;
    d->cfg=config;
    d->owner=owner;
    d->epoch=owner->epoch;
    d->opened=owner->now;
    return &d->base;
}
