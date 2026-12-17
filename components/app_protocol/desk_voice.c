// SPDX-License-Identifier: Apache-2.0
#include "desk_internal.h"
#include <stdio.h>
#include <string.h>

// The source never leaves its reply editor during dictation. It remains the
// authority for the reply target. The audio destination is a separate grant.
void desk_set_mic(desk_t *d,const mic_port_t *mic,mic_signal_t (*signal)(void))
{
    d->mic=mic;
    d->signal=signal;
}

static void release(desk_t *d)
{
    dictation_t *v=&d->voice;
    if (v->phase==UPLOADING) gateway_transcribe_cancel(v->link->gateway);
    if (v->phase==RECORDING || v->phase==RECORDED || v->phase==UPLOADING) d->mic->reset();
    v->link=NULL;
    v->wav=NULL;
    v->bytes=0;
}

void desk_voice_clear(desk_t *d)
{
    if (!d->voice.phase) return;
    release(d);
    remote_clear(&d->voice,sizeof(d->voice));
}

static void editor(desk_t *d,const char *message)
{
    release(d);
    d->voice.phase=DRAFT;
    d->voice.message=message;
}

void desk_voice_disconnected(desk_t *d,const desk_link_t *link)
{
    if (d->voice.link==link) editor(d,"Hermes disconnected. Use the keyboard.");
}

// Enumerate only on a deliberate Dictate / Next profile tap. A route cannot
// silently change when a different computer finishes connecting or disappears.
static void choose(desk_t *d)
{
    dictation_t *v=&d->voice;
    unsigned count=0;
    desk_link_t *first=NULL, *next=NULL;
    unsigned first_index=0, index=0;
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
        desk_link_t *l=d->hosts[i].links[HERMES];
        if (!l || !l->source) continue;
        hermes_t *h=gateway_sessions(l->gateway);
        for (unsigned j=0;j<hm_profile_count(h);++j) {
            if (!gateway_can_transcribe(l->gateway,j)) continue;
            ++count;
            if (!first) { first=l; first_index=j; }
            if (!next && (!v->link || i>v->slot || (i==v->slot && j>v->index))) { next=l; index=j; }
        }
    }
    if (!first) { editor(d,"Connect a Hermes profile first."); return; }
    if (!next) { next=first; index=first_index; }
    const hm_profile_t *p=hm_profile(gateway_sessions(next->gateway),index);
    v->phase=CHOOSE_MIC;
    v->link=next;
    v->slot=next->slot;
    v->connection=next->hm_config.connection;
    v->index=index;
    v->multiple=count>1;
    v->authority=p->epoch;
    strcpy(v->name,p->name);
    strcpy(v->identity,p->id);
    v->deadline=d->now+120000;
}

static bool current(const desk_t *d)
{
    const dictation_t *v=&d->voice;
    desk_link_t *l=d->hosts[v->slot].links[HERMES];
    if (l!=v->link || l->hm_config.connection!=v->connection || !gateway_can_transcribe(l->gateway,v->index))
        return false;
    const hm_profile_t *p=hm_profile(gateway_sessions(l->gateway),v->index);
    return p->epoch==v->authority && !strcmp(p->id,v->identity) && !strcmp(p->name,v->name);
}

void desk_voice_panel(desk_t *d,panel_t *out)
{
    dictation_t *v=&d->voice;
    if (!v->phase) return;
    if (out->kind!=PANEL_INPUT || !*out->reply) { desk_voice_clear(d); return; }
    if (v->phase!=DRAFT) {
        if (!current(d)) editor(d,"Profile changed. Audio discarded.");
        else if (d->now>=v->deadline) editor(d,"Dictation timed out. Use the keyboard.");
    }
    if (v->phase==DRAFT) {
        strcpy(out->body,v->draft);
        strcpy(out->foot,v->message);
        return;
    }
    const char *host=d->hosts[v->slot].label;
    strcpy(out->heading,"Dictation");
    snprintf(out->destination,sizeof(out->destination),"Hermes / %s",host);
    snprintf(out->subject,sizeof(out->subject),"Profile: %.46s",v->name);
    out->kind=PANEL_DETAIL;
    if (v->phase==CHOOSE_MIC) {
        out->kind=PANEL_REVIEW;
        strcpy(out->subject,"Choose transcription service");
        snprintf(out->body,sizeof(out->body),"Reply to:\n%s\n\nAudio to Hermes:\n%s\nProfile: %s\n"
                 "This service may send audio to a cloud provider. Charges may apply. Only a draft comes back.",
                 out->reply,host,v->name);
        strcpy(out->foot,"Back keeps your typed text.");
        strcpy(out->primary,"Use profile");
        if (v->multiple) strcpy(out->secondary,"Next profile");
    } else if (v->phase==ARMED) {
        out->hold=true;
        strcpy(out->body,"Hold to record up to 15 seconds. Slide up to cancel. Release to stop.");
        strcpy(out->primary,"Hold to talk");
        strcpy(out->foot,"Release does not upload audio.");
    } else if (v->phase==RECORDING) {
        out->recording_since=v->started;
        strcpy(out->body,"Slide up to cancel.\nLift to stop.");
        strcpy(out->foot,"Local only / not uploaded");
    } else if (v->phase==RECORDED) {
        out->kind=PANEL_REVIEW; // Require a freshly rendered frame and a separate tap.
        unsigned ms=(unsigned)((v->bytes-VOICE_WAV_HEADER)/(2*VOICE_PCM_HZ/1000));
        snprintf(out->body,sizeof(out->body),"%u.%u s recorded.\nUpload this clip for transcription?\nBack discards it.",ms/1000,ms%1000/100);
        strcpy(out->secondary,"Transcribe");
        strcpy(out->foot,"Cloud processing possible. Draft only.");
    } else {
        out->kind=PANEL_WAIT;
        strcpy(out->body,"Transcribing...\nBack cancels, but audio may already have been received.");
        strcpy(out->foot,"No reply sent.");
    }
}

bool desk_voice_input(desk_t *d,const panel_input_t *in)
{
    dictation_t *v=&d->voice;
    if (v->phase==DRAFT) desk_voice_clear(d);
    if (!v->phase) {
        if (in->key!=PANEL_DICTATE) return in->key==PANEL_HOLD;
        if (!*d->shown.reply) return true;
        strcpy(v->draft,in->text);
        if (d->mic && d->signal) choose(d);
        else editor(d,"Microphone unavailable. Type instead.");
        return true;
    }
    if (in->key==PANEL_BACK) editor(d,"Dictation cancelled. No reply sent.");
    else if (v->phase==CHOOSE_MIC && in->key==PANEL_SECONDARY) choose(d);
    else if (v->phase==CHOOSE_MIC && in->key==PANEL_PRIMARY) {
        v->phase=ARMED;
        v->deadline=d->now+60000;
    } else if (v->phase==ARMED && in->key==PANEL_HOLD) {
        if (d->signal()!=MIC_HOLD) editor(d,"Hold longer to record.");
        else if (!d->mic->start(d->signal)) editor(d,"Microphone unavailable. Type instead.");
        else {
            v->phase=RECORDING;
            v->started=d->now;
            v->deadline=d->now+VOICE_MAX_MS+5000;
        }
    } else if (v->phase==RECORDED && in->key==PANEL_SECONDARY) {
        if (d->signal()!=MIC_RELEASE || !gateway_transcribe(v->link->gateway,v->index,v->wav,v->bytes,d->now))
            editor(d,"Transcription unavailable. Type instead.");
        else { v->phase=UPLOADING; v->deadline=d->now+45000; }
    }
    return true;
}

// Only called after refreshing both the selected source and the audio grant.
bool desk_voice_step(desk_t *d)
{
    dictation_t *v=&d->voice;
    if (v->phase==RECORDING) {
        mic_status_t state=d->mic->poll(&v->wav,&v->bytes);
        mic_signal_t signal=d->signal();
        if (signal==MIC_CANCEL || state==MIC_CANCELLED) editor(d,"Recording cancelled.");
        else if (state==MIC_TOO_SHORT) editor(d,"Hold for at least 0.3 seconds.");
        else if (state==MIC_ERROR) editor(d,"Microphone failed. Type instead.");
        else if (state==MIC_READY && signal==MIC_RELEASE) {
            v->phase=RECORDED;
            v->deadline=d->now+30000;
        } else return false;
        return true;
    }
    if (v->phase!=UPLOADING) return false;
    stt_result_t result={0};
    stt_status_t status=gateway_transcribe_step(v->link->gateway,d->now,&result);
    if (status==STT_BUSY) return false;
    if (status==STT_OK && desk_permitted(d)) {
        size_t n=strlen(v->draft), space=n && v->draft[n-1]!=' ';
        if (n+space+strlen(result.text)>REMOTE_TEXT) editor(d,"Too long. Try a shorter phrase.");
        else {
            if (space) v->draft[n++]=' ';
            strcpy(v->draft+n,result.text);
            editor(d,"Edit draft. OK reviews before sending.");
        }
    } else editor(d,status==STT_SILENT ? "No speech detected. Try again." :
                    status==STT_EXPIRED ? "Ticket expired. No retry." :
                    status==STT_DENIED ? "Transcription denied. Type instead." :
                    status==STT_TIMEOUT ? "Transcription timed out. No retry." :
                    status==STT_INVALID ? "Invalid or unsupported text. Type instead." :
                    "Transcription lost. No retry.");
    remote_clear(&result,sizeof(result));
    return true;
}
