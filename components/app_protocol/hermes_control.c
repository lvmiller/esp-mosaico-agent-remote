// SPDX-License-Identifier: Apache-2.0
#include "hermes_internal.h"
#include <inttypes.h>
#include <psa/crypto.h>
#include <stdio.h>
#include <strings.h>

// A review is a snapshot, not a reference to the currently highlighted row.
void hm_invalidate(hermes_t *h)
{
    ++h->revision;
    h->reviewing=false;
    remote_clear(&h->review,sizeof(h->review));
}

void hm_clear_prompt(hermes_t *h)
{
    hm_invalidate(h);
    if (*h->prompt.id) {
        for (unsigned i=0;i<h->decision_count;++i)
            if (same_text(h->decisions[i].id,h->prompt.id)) h->decisions[i].deadline=0;
    }
    remote_clear(&h->prompt,sizeof(h->prompt));
    h->session.once=h->session.deny=h->session.computer_only=false;
}

static void leave(hermes_t *h)
{
    hm_clear_prompt(h);
    h->attached=h->syncing=false;
    h->observed=0;
    h->finished=false;
    h->decision_count=0;
    remote_clear(h->decisions,sizeof(h->decisions));
    remote_clear(&h->session,sizeof(h->session));
    remote_clear(&h->checkpoint,sizeof(h->checkpoint));
    remote_clear(&h->model_pick,sizeof(h->model_pick));
    remote_clear(h->subscription,sizeof(h->subscription));
}

static bool unique(char out[33])
{
    uint8_t bytes[16];
    if (psa_generate_random(bytes,sizeof(bytes))!=PSA_SUCCESS) return false;
    for (size_t i=0;i<sizeof(bytes);++i) snprintf(out+2*i,3,"%02x",(unsigned)bytes[i]);
    return true;
}

static bool reviewable(const char *s,size_t size,bool multiline)
{
    if (!hm_plain(s,size,multiline) || !s[strspn(s," \n")]) return false;
    const char *const markers[]={"***","redacted","[truncated]","...","sudo ","password:","secret:"};
    for (const char *p=s;*p;++p)
        for (unsigned i=0;i<sizeof(markers)/sizeof(*markers);++i)
            if (!strncasecmp(p,markers[i],strlen(markers[i]))) return false;
    return true;
}

// ACP write_file has both an executable argument set and a display
// projection. Require identical content and path, with no other effects.
static bool edit_review(hm_prompt_t *out,const json_t *edit,const char *command)
{
    const char *path=str(edit,"path"), *before=str(edit,"old_text"), *after=str(edit,"new_text");
    const json_t *args=field(edit,"arguments"), *paths=field(edit,"paths");
    if (!same_text(str(edit,"tool_name"),"write_file") || !reviewable(path,257,false) ||
        !is(paths,'[') || paths->width!=1 || !is(args,'{') || args->width!=5 || edit->width!=17 ||
        !same_text(str(args,"path"),path) || !same_text(str(args,"content"),after) ||
        !command || strncmp(command,"Edit ",5) || !same_text(command+5,path) ||
        !reviewable(before,sizeof(out->command),true) || !reviewable(after,sizeof(out->command),true)) return false;
    int n=snprintf(out->command,sizeof(out->command),"%s\nBefore (%u bytes):\n%s\nAfter (%u bytes):\n%s",
                   command,(unsigned)strlen(before),before,(unsigned)strlen(after),after);
    return n>0 && (size_t)n<sizeof(out->command);
}

static bool same_profile(const hermes_t *h,const json_t *p)
{
    return (!field(p,"profile") || same_text(str(p,"profile"),h->checkpoint.profile)) &&
           (!field(p,"profile_id") || same_text(str(p,"profile_id"),h->checkpoint.identity));
}

// Either identity can arrive first. A cancellation is final even if a
// delayed request later supplies the missing half of the pair.
static unsigned decision(const hermes_t *h,const char *id,const char *wire)
{
    for (unsigned i=0;i<h->decision_count;++i)
        if (same_text(h->decisions[i].id,id) || same_text(h->decisions[i].wire,wire)) return i;
    return h->decision_count;
}

static bool retire(hermes_t *h,const char *key,bool wire)
{
    if (!hm_token(key,sizeof(h->prompt.id))) return false;
    unsigned i=decision(h,wire ? NULL : key,wire ? key : NULL);
    if (i==h->decision_count) {
        if (i==sizeof(h->decisions)/sizeof(h->decisions[0])) return false;
        ++h->decision_count;
        strcpy(wire ? h->decisions[i].wire : h->decisions[i].id,key);
    }
    h->decisions[i].deadline=0;
    if (same_text(wire ? h->prompt.wire : h->prompt.id,key)) hm_clear_prompt(h);
    return true;
}

// Only one fully displayable decision at a time. A prompt never confers a
// reusable choice. Unknown, multi-file or incomplete edits stay on the host.
static bool parse_prompt(hermes_t *h,const json_t *p,const char *wire)
{
    const char *id=str(p,wire?"request_id":"prompt_id");
    const char *description=str(p,"description"), *command=str(p,"command");
    const json_t *choices=field(p,"choices"), *edit=field(p,"edit"), *timeout=field(p,"timeout_s");
    uint64_t generation, seconds=30;
    if (!is(p,'{') || !same_profile(h,p) || (h->finished && h->session.generation<=h->finished_generation) ||
        (!wire && !field(p,"execution_generation")) ||
        (field(p,"execution_generation") && (!number(field(p,"execution_generation"),&generation) ||
                                             generation!=h->session.generation)) ||
        (field(p,"session_id") && !same_text(str(p,"session_id"),h->session.session)) ||
        (field(p,"kind") && !same_text(str(p,"kind"),"approval")) ||
        (field(p,"tool_name") && !same_text(str(p,"tool_name"),"terminal") && !present(edit)) ||
        !hm_token(id,sizeof(h->prompt.id)) || !reviewable(description,sizeof(h->prompt.consequence),false) ||
        (present(timeout) && (!number(timeout,&seconds) || !seconds)) || is(field(p,"truncated"),'t') ||
        is(field(p,"redacted"),'t') || (field(p,"complete") && !is(field(p,"complete"),'t'))) return false;
    if (wire) {
        if (!h->server_approval || !hm_token(wire,sizeof(h->prompt.wire)) || strncmp(wire,"srq-",4) ||
            !same_text(str(p,"session_id"),h->session.session)) return false;
        strcpy(h->prompt.wire,wire);
    } else if (!same_text(str(p,"kind"),"approval")) return false;
    if (present(edit)) {
        if (!edit_review(&h->prompt,edit,command)) return false;
    } else {
        if (!reviewable(command,sizeof(h->prompt.command),false)) return false;
        strcpy(h->prompt.command,command);
    }
    unsigned i=decision(h,id,wire);
    uint64_t deadline=h->now+(seconds<30 ? seconds*1000 : HM_REVIEW_MS);
    if (i==h->decision_count) {
        if (i==sizeof(h->decisions)/sizeof(h->decisions[0])) return false;
        ++h->decision_count;
        strcpy(h->decisions[i].id,id);
        if (wire) strcpy(h->decisions[i].wire,wire);
        h->decisions[i].deadline=deadline;
    }
    if (!same_text(h->decisions[i].id,id) || !same_text(h->decisions[i].wire,wire ? wire : "") ||
        h->decisions[i].deadline<=h->now) return false;
    if (deadline<h->decisions[i].deadline) h->decisions[i].deadline=deadline;
    strcpy(h->prompt.id,id);
    strcpy(h->prompt.consequence,description);
    h->prompt.expires=h->decisions[i].deadline;
    h->session.once=has(choices,"once");
    h->session.deny=has(choices,"deny");
    return h->session.once || h->session.deny;
}

static void computer(hermes_t *h)
{
    hm_clear_prompt(h);
    h->session.computer_only=true;
}

// Replacing a still-open request invalidates the displayed review but never
// extends the deadline. Absence from a refreshed open set closes it.
static void replace_prompt(hermes_t *h,const char *id)
{
    if (same_text(h->prompt.id,id)) h->prompt.id[0]=0;
    hm_clear_prompt(h);
}

static void prompts(hermes_t *h,const json_t *snapshot,bool replay)
{
    const json_t *requests=field(snapshot,"open_requests"), *pending=field(snapshot,"prompts");
    if (!replay || *h->prompt.wire) {
        const json_t *first=is(requests,'[') && requests->width>1 ? requests+1 : NULL;
        if (first && same_text(str(first,"id"),h->prompt.wire))
            replace_prompt(h,str(field(first,"params"),"request_id"));
        else hm_clear_prompt(h);
    }
    if (!replay) {
        if (!is(pending,'[')) { computer(h); return; }
        EACH_VALUE(p,pending) {
            if (*h->prompt.id || !parse_prompt(h,p,NULL)) { computer(h); return; }
        }
    }
    if (present(requests) && !is(requests,'[')) { computer(h); return; }
    if (is(requests,'[')) EACH_VALUE(req,requests) {
        const char *id=str(req,"id");
        if (*h->prompt.id || h->session.computer_only || !same_text(str(req,"method"),"approval") ||
            !id || !parse_prompt(h,field(req,"params"),id)) { computer(h); return; }
    }
}

bool hm_request(hermes_t *h,const json_t *frame)
{
    if (!h->attached) return true;
    if (h->syncing) return false;
    if (h->call>=SUBMIT && !h->sent) return false;
    const char *id=str(frame,"id");
    const json_t *params=field(frame,"params");
    if (!id || !same_text(str(frame,"method"),"approval") ||
        (*h->prompt.id && !same_text(id,h->prompt.wire))) {
        computer(h);
        return true;
    }
    replace_prompt(h,str(params,"request_id"));
    if (!parse_prompt(h,params,id)) computer(h);
    return true;
}

static bool resume(hermes_t *h,hm_call_t call)
{
    h->syncing=true;
    return hm_queue(h,call,"session.resume","\"session_id\":\"%s\",\"omit_messages\":true",h->session.session);
}

static bool replay(hermes_t *h,hm_call_t call)
{
    h->syncing=true;
    return hm_queue(h,call,"session.events.since","\"session_id\":\"%s\",\"last_sequence\":%" PRIu64 ",\"replay_epoch\":\"%s\"",
                    h->session.session,h->checkpoint.sequence,h->checkpoint.replay);
}

static bool event(hermes_t *h,const json_t *p,bool catchup)
{
    hm_checkpoint_t *cp=&h->checkpoint;
    const char *type=str(p,"type");
    const json_t *payload=field(p,"payload");
    uint64_t seq,epoch,gen=h->session.generation;
    if (!type || (catchup && !same_profile(h,p)) || !same_text(str(p,"session_id"),h->session.session) ||
        !same_text(str(p,"replay_epoch"),cp->replay) ||
        !number(field(p,"seq"),&seq) || !is(payload,'{') ||
        (present(field(p,"authority_epoch")) && (!number(field(p,"authority_epoch"),&epoch) || epoch!=cp->epoch)) ||
        (present(field(p,"execution_generation")) && !number(field(p,"execution_generation"),&gen))) return false;
    if (seq<=cp->sequence) return true;
    if (seq!=cp->sequence+1 || gen<h->session.generation) return false;
    if (!catchup && h->call>=SUBMIT && !h->sent) return false;
    hm_invalidate(h);
    if (gen!=h->session.generation) {
        hm_clear_prompt(h);
        h->session.generation=gen;
    }
    cp->sequence=seq;
    // An admission ID is not a submission ID. Only bind them when the owner
    // supplies both on the same event, never by matching prompt text or time.
    if (same_text(type,"message.complete") && *cp->submission &&
        same_text(str(field(payload,"persisted_turn"),"submission_id"),cp->submission) && str(p,"admission_id")) {
        if (*cp->admission && !same_text(str(p,"admission_id"),cp->admission)) return false;
        if (!hm_copy(cp->admission,sizeof(cp->admission),str(p,"admission_id"))) return false;
    }
    if (same_text(type,"message.start")) {
        if (!present(field(p,"execution_generation")) || (h->finished && gen<=h->finished_generation)) return false;
        h->session.running=true;
        h->session.queued=false;
    } else if (same_text(type,"message.complete") || same_text(type,"message.error")) {
        // Queue cancellations carry no execution generation and must not
        // stop another admission's running turn or clear its approval.
        if (present(field(p,"execution_generation"))) {
            h->finished=true;
            h->finished_generation=gen;
            h->session.running=false;
            hm_clear_prompt(h);
        }
    } else if (same_text(type,"approval.request")) {
        if (*h->prompt.id && !same_text(h->prompt.id,str(payload,"prompt_id"))) computer(h);
        else {
            replace_prompt(h,str(payload,"prompt_id"));
            if (!parse_prompt(h,payload,NULL)) computer(h);
        }
    } else if (same_text(type,"approval.settled")) {
        return retire(h,str(payload,"prompt_id"),false);
    } else if (same_text(type,"request.cancel")) {
        return retire(h,str(payload,"id"),true);
    } else if (same_text(type,"clarify.request")) computer(h);
    return true;
}

bool hm_event(hermes_t *h,const json_t *p)
{
    const char *type=str(p,"type");
    if (!type || same_text(type,"gateway.ready")) return false;
    if (!h->attached || !same_text(str(p,"session_id"),h->session.session)) return true;
    if (!same_profile(h,p)) return false;
    if (h->syncing) {
        // A fanout can precede the reply. Only trust a snapshot or replay
        // which covers every such event; never skip a racing cancellation.
        uint64_t seen;
        if (!same_text(str(p,"replay_epoch"),h->checkpoint.replay) || !number(field(p,"seq"),&seen)) return false;
        if (seen>h->observed) h->observed=seen;
        return true;
    }
    if (h->call>=SUBMIT && !h->sent) return false;
    if (same_text(type,"session.replay_gap") || !same_text(str(p,"replay_epoch"),h->checkpoint.replay)) {
        hm_clear_prompt(h);
        return hm_idle(h) && resume(h,RESUME);
    }
    uint64_t seq;
    if (number(field(p,"seq"),&seq) && seq>h->checkpoint.sequence+1) {
        hm_clear_prompt(h);
        h->observed=seq;
        return hm_idle(h) && replay(h,REPLAY);
    }
    return event(h,p,false);
}

bool hm_resume(hermes_t *h,unsigned index,const char *id)
{
    if (!hm_idle(h) || h->attached || !hermes_catalog_find(hm_catalog(h,index),id) ||
        h->sources[index].info.status!=HM_AVAILABLE || !hm_token(id,sizeof(h->session.session))) return false;
    leave(h);
    h->selected=h->session.profile=index;
    strcpy(h->session.session,id);
    h->outcome=HM_NONE;
    return resume(h,RESUME);
}

bool hm_detach(hermes_t *h)
{
    if (!hm_idle(h) || !hm_current(h)) return false;
    hm_clear_prompt(h);
    return hm_queue(h,DETACH,"session.detach","\"session_id\":\"%s\",\"subscription_id\":\"%s\"",h->session.session,h->subscription);
}

static bool snapshot(hermes_t *h,const json_t *r,hm_call_t call)
{
    const hm_profile_t *source=&h->sources[h->selected].info;
    hm_checkpoint_t *cp=&h->checkpoint;
    const char *id=str(r,"session_id"), *profile=str(field(r,"info"),"profile_id");
    const json_t *pending=field(r,"pending");
    if (call==CREATE) {
        const json_t *info=field(r,"info"), *launch=field(info,"launch_request");
        if (!is(launch,'{') || field(launch,"route_derived") || field(launch,"base_url") ||
            field(launch,"model_requested") || !same_text(str(launch,"source"),"cli") ||
            !same_text(str(launch,"provider"),h->model_pick.provider) ||
            !same_text(str(launch,"model"),h->model_pick.model)) return false;
        // Creation opens a session but should never admit a turn. Don't use a
        // different route if the owner resolved an alias or changed its config.
        if (!same_text(profile,source->id) || !same_text(str(info,"provider"),h->model_pick.provider) ||
            !same_text(str(info,"model"),h->model_pick.model) || !is(field(r,"running"),'f') ||
            !is(pending,'[') || pending->width!=1 || hermes_catalog_find(h->sources[h->selected].catalog,id))
            return false;
    } else remote_clear(&h->model_pick,sizeof(h->model_pick));
    uint64_t epoch,sequence;
    if (!is(pending,'[') || !number(field(r,"last_sequence"),&sequence) ||
        (same_text(cp->replay,str(r,"replay_epoch")) && (sequence<cp->sequence || sequence<h->observed))) return false;
    if (!hm_token(id,sizeof(cp->session)) || !same_text(id,str(r,"stored_session_id")) ||
        (call!=CREATE && !same_text(id,h->session.session)) || (profile && !same_text(profile,source->id)) ||
        !number(field(r,"authority_epoch"),&epoch) || epoch!=source->epoch || !boolean(field(r,"running")) ||
        !number(field(r,"execution_generation"),&h->session.generation) ||
        !hm_copy(h->subscription,sizeof(h->subscription),str(r,"subscription_id")) ||
        !hm_copy(cp->replay,sizeof(cp->replay),str(r,"replay_epoch"))) return false;
    h->observed=0;
    h->session.queued=pending->width>1;
    cp->sequence=sequence;
    cp->owner_epoch=h->owner_epoch;
    strcpy(cp->instance,h->scope.instance);
    cp->epoch=epoch;
    cp->host=h->cfg->host;
    strcpy(cp->profile,source->name);
    strcpy(cp->identity,source->id);
    strcpy(cp->session,id);
    strcpy(h->session.session,id);
    h->session.profile=h->selected;
    h->session.running=is(field(r,"running"),'t');
    if (h->finished && h->session.running && h->session.generation<=h->finished_generation) return false;
    h->attached=true;
    prompts(h,r,false);
    if (call==CREATE) h->outcome=HM_ACCEPTED;
    if (call!=REATTACH) return replay(h,REPLAY);
    h->syncing=false;
    return cp->action!=HM_SEND || !*cp->admission || hm_receipt(h);
}

static bool replayed(hermes_t *h,const json_t *r,bool reconnect)
{
    const json_t *events=field(r,"events");
    uint64_t latest;
    if (!same_profile(h,r) || (field(r,"session_id") && !same_text(str(r,"session_id"),h->session.session)) ||
        !boolean(field(r,"snapshot_required")) || !boolean(field(r,"truncated"))) return false;
    if (is(field(r,"snapshot_required"),'t') || is(field(r,"truncated"),'t')) {
        // A changed epoch invalidates every displayed decision. Reattach once;
        // do not loop when the new snapshot has no usable replay window.
        hm_clear_prompt(h);
        return resume(h,REATTACH);
    }
    if (!is(events,'[') || !same_text(str(r,"replay_epoch"),h->checkpoint.replay) ||
        !number(field(r,"latest_seq"),&latest)) return false;
    EACH_VALUE(v,events) if (!event(h,v,true)) return false;
    if (latest!=h->checkpoint.sequence || latest<h->observed) return false;
    h->observed=0;
    if (reconnect) return resume(h,REATTACH);
    prompts(h,r,true);
    h->syncing=false;
    return true;
}

bool hm_checkpoint(const hermes_t *h,hm_checkpoint_t *out)
{
    if (!h || !out || !h->cfg || h->cfg->owner->lock!=REMOTE_OPEN ||
        h->cfg->owner->epoch!=h->owner_epoch || (!h->attached && !h->failed)) return false;
    *out=h->checkpoint;
    out->outcome=h->outcome==HM_SENDING ? HM_UNKNOWN : h->outcome;
    return true;
}

bool hm_recover(hermes_t *h,const hm_checkpoint_t *cp)
{
    if (!hm_idle(h) || h->attached || !cp || cp->host!=h->cfg->host || cp->owner_epoch!=h->owner_epoch ||
        !hm_token(cp->instance,sizeof(cp->instance)) || !same_text(cp->instance,h->scope.instance) ||
        !hm_token(cp->session,sizeof(cp->session)) || !hm_token(cp->replay,sizeof(cp->replay)) ||
        !hm_token(cp->profile,sizeof(cp->profile)) || !hm_token(cp->identity,sizeof(cp->identity)) ||
        (*cp->admission && !hm_token(cp->admission,sizeof(cp->admission))) ||
        (*cp->submission && !hm_token(cp->submission,sizeof(cp->submission)))) return false;
    for (unsigned i=0;i<h->count;++i) {
        const hm_profile_t *p=&h->sources[i].info;
        if (!same_text(cp->profile,p->name) || !same_text(cp->identity,p->id) || cp->epoch!=p->epoch ||
            p->status!=HM_AVAILABLE || !hermes_catalog_find(h->sources[i].catalog,cp->session)) continue;
        leave(h);
        h->checkpoint=*cp;
        h->selected=h->session.profile=i;
        h->outcome=cp->outcome;
        strcpy(h->session.session,cp->session);
        return replay(h,RECOVER);
    }
    return false;
}

bool hm_pending_receipt(const hermes_t *h)
{
    return hm_current(h) && h->outcome==HM_UNKNOWN && h->checkpoint.action==HM_SEND && *h->checkpoint.admission;
}

bool hm_receipt(hermes_t *h)
{
    if (!hm_idle(h) || !hm_current(h) || h->checkpoint.action!=HM_SEND || !*h->checkpoint.admission) return false;
    return hm_queue(h,RECEIPT,"prompt.receipt","\"session_id\":\"%s\",\"admission_id\":\"%s\"",
                    h->session.session,h->checkpoint.admission);
}

static bool matches_ref(hermes_t *h,const json_t *r)
{
    const json_t *ref=field(r,"ref");
    uint64_t epoch;
    return same_text(str(ref,"session_id"),h->session.session) && same_text(str(ref,"profile_id"),h->checkpoint.identity) &&
           number(field(r,"authority_epoch"),&epoch) && epoch==h->checkpoint.epoch;
}

static bool admission(hermes_t *h,const json_t *r)
{
    const char *status=str(r,"status"), *id=str(r,"admission_id");
    uint64_t generation;
    if (!matches_ref(h,r) || (*h->checkpoint.admission && !same_text(id,h->checkpoint.admission)) ||
        !hm_copy(h->checkpoint.admission,sizeof(h->checkpoint.admission),id)) return false;
    bool numbered=number(field(r,"execution_generation"),&generation);
    if (numbered && h->finished && generation<=h->finished_generation) {
        h->outcome=HM_SETTLED;
        return true;
    }
    if (same_text(status,"queued") || same_text(status,"started")) {
        h->outcome=HM_ACCEPTED;
        h->session.queued=true;
        if (same_text(status,"started") && numbered && generation>=h->session.generation) {
            if (generation!=h->session.generation) hm_clear_prompt(h);
            h->session.generation=generation;
            h->session.running=true;
            h->session.queued=false;
        }
    } else if (same_text(status,"terminal")) {
        h->session.queued=false;
        h->outcome=HM_SETTLED;
        if (numbered && generation==h->session.generation) {
            h->finished=true;
            h->finished_generation=generation;
            h->session.running=false;
            hm_clear_prompt(h);
        }
    }
    else h->outcome=HM_UNKNOWN;
    return true;
}

bool hm_control_result(hermes_t *h,hm_call_t call,const json_t *r,const char *error)
{
    if (error) {
        if (call==RESUME || call==REATTACH || call==RECOVER || call==REPLAY) {
            if (h->attached) return false;
            leave(h);
            h->outcome=HM_VIEW_ONLY;
        } else if (call==DETACH) return false;
        else if (call==RECEIPT) h->outcome=HM_UNKNOWN;
        else {
            if (call==CREATE) remote_clear(&h->model_pick,sizeof(h->model_pick));
            h->outcome=same_text(error,"permission_denied") || same_text(error,"stale_generation") ||
                same_text(error,"invalid_params") || same_text(error,"profile_mismatch") ? HM_FAILED : HM_UNKNOWN;
            if (same_text(error,"stale_generation")) { hm_clear_prompt(h); return resume(h,RESUME); }
        }
        return true;
    }
    switch (call) {
    case RESUME: case REATTACH: case CREATE: return snapshot(h,r,call);
    case REPLAY: case RECOVER: return replayed(h,r,call==RECOVER);
    case SUBMIT:
        if (is(field(r,"voice_stopped"),'t') && !field(r,"admission_id")) {
            h->outcome=HM_FAILED; // Owner consumed a stop phrase, no admission.
            return true;
        }
        return admission(h,r);
    case RECEIPT: return admission(h,r);
    case APPROVE:
        if (!same_text(str(r,"prompt_id"),h->action_id)) return false;
        h->outcome=same_text(str(r,"status"),"resolved") ? HM_SETTLED : HM_FAILED;
        return true;
    case INTERRUPT: {
        uint64_t generation;
        const char *state=str(r,"execution_state");
        if (!matches_ref(h,r) || !same_text(str(r,"instance_id"),h->scope.instance) ||
            !number(field(r,"execution_generation"),&generation) || generation!=h->session.generation) return false;
        bool stopped=same_text(state,"idle") || same_text(state,"terminal");
        h->outcome=stopped ? HM_SETTLED : HM_UNKNOWN;
        if (stopped) {
            h->finished=true;
            h->finished_generation=generation;
            h->session.running=false;
            hm_clear_prompt(h);
        }
        return true;
    }
    case DETACH:
        if (!same_text(str(r,"session_id"),h->session.session) || !same_text(str(r,"subscription_id"),h->subscription) ||
            !is(field(r,"detached"),'t')) return false;
        leave(h);
        return true;
    default: return false;
    }
}

bool hm_can_start_model(const hermes_t *h,unsigned profile)
{
    const hm_profile_t *p=hm_profile(h,profile);
    if (!p || !p->can_create || p->status!=HM_AVAILABLE || *h->sources[profile].query ||
        h->attached || h->outcome==HM_UNKNOWN) return false;
    for (unsigned i=0;i<h->cfg->preset_count;++i) {
        const hm_preset_t *preset=&h->cfg->presets[i];
        if (same_text(preset->profile,p->name) && same_text(preset->source,"cli") &&
            hm_plain(preset->name,sizeof(h->review.text),false)) return true;
    }
    return false;
}

static bool show(hermes_t *h,hm_action_t action,hm_review_t *out)
{
    hm_review_t *v=&h->review;
    v->action=action;
    v->host=h->cfg->host;
    v->connection=h->cfg->connection;
    v->epoch=h->owner_epoch;
    v->revision=h->revision;
    strcpy(v->label,h->cfg->label);
    strcpy(v->instance,h->scope.instance);
    strcpy(v->profile,h->sources[h->selected].info.name);
    h->reviewing=true;
    memcpy(out,v,sizeof(*v));
    return true;
}

bool hm_prepare_model(hermes_t *h,unsigned profile,uint64_t revision,unsigned index,hm_review_t *out)
{
    if (!out || !hm_idle(h) || !hm_can_start_model(h,profile)) return false;
    const hm_models_t *m=hm_models(h,profile);
    if (!m || m->state!=HM_MODELS_READY || revision!=m->revision || index>=m->count ||
        m->rows[index].state!=HM_MODEL_READY) return false;
    hm_invalidate(h);
    h->selected=profile;
    uint64_t expires=h->now+HM_REVIEW_MS;
    h->review.expires=expires<m->expires ? expires : m->expires;
    h->review.model=m->rows[index];
    return show(h,HM_START_MODEL,out);
}

bool hm_prepare(hermes_t *h,hm_action_t action,const char *text,hm_review_t *out)
{
    if (!hm_idle(h) || !out || action==HM_START_MODEL || (action!=HM_SEND && text)) return false;
    hm_invalidate(h);
    const hm_session_t *s=hm_current(h);
    if (!s) return false;
    hm_review_t *v=&h->review;
    v->expires=h->now+HM_REVIEW_MS;
    v->generation=s->generation;
    strcpy(v->session,s->session);
    if (action==HM_SEND) {
        if (s->running || s->queued || s->once || s->deny || s->computer_only || !h->sources[h->selected].info.can_submit ||
            h->outcome==HM_UNKNOWN || !hm_plain(text,sizeof(v->text),false) || !text[strspn(text," ")]) return false;
        strcpy(v->text,text);
        v->model=h->model_pick;
    } else if (action==HM_STOP) {
        if (!s->running || h->outcome==HM_UNKNOWN) return false;
    } else {
        if (!((action==HM_ONCE && s->once) || (action==HM_DENY && s->deny)) ||
            s->computer_only || h->now>=h->prompt.expires) return false;
        strcpy(v->prompt,h->prompt.id);
        strcpy(v->command,h->prompt.command);
        strcpy(v->consequence,h->prompt.consequence);
        v->expires=h->prompt.expires;
    }
    return show(h,action,out);
}

bool hm_review_current(const hermes_t *h,const hm_review_t *shown)
{
    return hm_open(h) && shown && h->reviewing && h->now<shown->expires &&
        !memcmp(shown,&h->review,sizeof(*shown)) && same_text(shown->profile,h->sources[h->selected].info.name);
}

void hm_cancel_review(hermes_t *h)
{
    if (h && h->reviewing) hm_invalidate(h);
}

void hm_clear_history(hermes_t *h)
{
    if (!h || h->call==HISTORY) return;
    remote_clear(&h->page,sizeof(h->page));
    remote_clear(h->cursor,sizeof(h->cursor));
    h->page_valid=false;
}

bool hm_confirm(hermes_t *h,const hm_review_t *shown)
{
    if (!hm_idle(h) || !hm_review_current(h,shown)) return false;
    hm_review_t *v=&h->review;
    bool ok=false;
    h->reviewed_until=v->expires;
    switch (v->action) {
    case HM_START_MODEL:
        // Consume the touch review before the read-only preflight. It may
        // authorize exactly one create while the same review remains fresh.
        if (hm_can_start_model(h,h->selected) && unique(h->action_id)) {
            // hm_queue invalidates read-side reviews, so retain the exact pick by value first.
            h->model_pick=v->model;
            ok=hm_queue(h,MODEL_VERIFY_PROFILE,"runtime.describe",NULL);
            if (!ok) remote_clear(&h->model_pick,sizeof(h->model_pick));
        }
        break;
    case HM_SEND: {
        char text[2*REMOTE_TEXT+1];
        if (hm_quote(text,sizeof(text),v->text) && unique(h->checkpoint.submission)) {
            remote_clear(h->checkpoint.admission,sizeof(h->checkpoint.admission));
            ok=hm_queue(h,SUBMIT,"prompt.submit","\"session_id\":\"%s\",\"submission_id\":\"%s\",\"text\":\"%s\"",
                        v->session,h->checkpoint.submission,text);
        }
        remote_clear(text,sizeof(text));
        break;
    }
    case HM_STOP:
        ok=hm_queue(h,INTERRUPT,"session.interrupt","\"session_id\":\"%s\",\"execution_generation\":%" PRIu64,
                    v->session,v->generation);
        break;
    case HM_ONCE: case HM_DENY: {
        const char *choice=v->action==HM_ONCE ? "once" : "deny";
        strcpy(h->action_id,v->prompt);
        if (*h->prompt.wire) {
            snprintf(h->output,sizeof(h->output),"{\"jsonrpc\":\"2.0\",\"id\":\"%s\",\"result\":{\"choice\":\"%s\"}}",
                     h->prompt.wire,choice);
            h->call=ANSWER;
            h->deadline=v->expires;
            h->started=h->sent=false;
            ok=true;
        } else {
            ok=hm_queue(h,APPROVE,"approval.respond","\"session_id\":\"%s\",\"execution_generation\":%" PRIu64
                        ",\"prompt_id\":\"%s\",\"choice\":\"%s\"",v->session,v->generation,v->prompt,choice);
        }
        hm_clear_prompt(h);
        break;
    }
    }
    hm_invalidate(h);
    if (ok) {
        h->checkpoint.action=shown->action;
        h->outcome=HM_SENDING;
    }
    return ok;
}
