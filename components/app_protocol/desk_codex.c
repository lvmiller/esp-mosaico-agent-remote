// SPDX-License-Identifier: Apache-2.0
#include "desk_internal.h"
#include "codex.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    desk_source_t api;
    app_ssh_stream_t *stream;
    codex_t *client;
    const remote_state_t *owner;
    const char *label, *workspace; // borrowed from the live pinned connection
    remote_id_t id;
    cx_state_t state;
    uint64_t revision, preview_at;
    unsigned index;
    enum { CHOOSE, WRITE, REVIEW_RUN, REVIEW_STOP } view;
    bool invalid, has_turn;
    char draft[REMOTE_TEXT+1], model[129], preview[100];
    cx_auth_t billing;
} codex_view_t;

static const char *mode(cx_auth_t auth)
{
    return auth==CX_CHATGPT ? "ChatGPT plan / usage limits" : auth==CX_API_KEY ? "API key / metered" : "Unavailable";
}

static void leave(desk_source_t *source)
{
    codex_view_t *d=(codex_view_t *)source;
    remote_clear(d->draft,sizeof(d->draft));
    d->view=CHOOSE;
}

static void poll_client(desk_source_t *source)
{
    codex_view_t *d=(codex_view_t *)source;
    cx_state_t state=cx_state(d->client);
    if (state!=d->state) {
        leave(source);
        d->state=state;
        ++d->revision;
        if (state==CX_FAILED || state==CX_SIGN_IN || state==CX_UNKNOWN) remote_clear(d->preview,sizeof(d->preview));
    }
    if (state==CX_RUNNING && d->owner->now>=d->preview_at) {
        // Avoid invalidating the Stop button on every token. Show the latest
        // line fragment now and paginate the bounded result at completion.
        const char *text=cx_text(d->client);
        size_t n=strlen(text);
        memcpy(d->preview,text+(n<sizeof(d->preview) ? 0 : n-sizeof(d->preview)+1),
               n<sizeof(d->preview) ? n+1 : sizeof(d->preview));
        d->preview_at=d->owner->now+750;
    }
    source->status=cx_status(d->client);
}

bool desk_codex_pending(const desk_source_t *source)
{
    const codex_view_t *d=(const codex_view_t *)source;
    cx_state_t state=cx_state(d->client);
    // CX_UNKNOWN already has a sanitized, specific outcome warning.
    return state==CX_STARTING || state==CX_RUNNING || state==CX_STOPPING;
}

static void rows(desk_source_t *source,remote_tab_t tab,desk_emit_t emit,void *ctx)
{
    codex_view_t *d=(codex_view_t *)source;
    if (tab!=REMOTE_MODELS && (!d->has_turn || (tab!=REMOTE_SESSIONS && tab!=REMOTE_HOME))) return;
    panel_row_t row={.id=d->id,.revision=d->revision};
    bool working=d->state==CX_STARTING || d->state==CX_RUNNING || d->state==CX_STOPPING;
    bool done=d->state==CX_COMPLETE || d->state==CX_INTERRUPTED;
    row.status=working || d->state==CX_DISCOVERING ? REMOTE_WORKING : done ? REMOTE_DONE :
               d->state==CX_READY ? REMOTE_AVAILABLE : REMOTE_UNAVAILABLE;
    strcpy(row.title,d->state==CX_READY ? "Run Codex agent" : working ? "Codex in progress" : done ? "Codex result" : "Codex status");
    snprintf(row.origin,sizeof(row.origin),"%s / %.28s",d->label,source->status);
    emit(ctx,&row);
}

static bool open_row(desk_source_t *source,const panel_row_t *row)
{
    codex_view_t *d=(codex_view_t *)source;
    return row->id.host==d->id.host && row->id.instance==d->id.instance && row->id.session==d->id.session &&
           row->id.birth==d->id.birth && row->id.profile==d->id.profile && row->revision==d->revision;
}

static bool input(desk_source_t *source,panel_key_t key,const char *text)
{
    codex_view_t *d=(codex_view_t *)source;
    codex_t *c=d->client;
    if (key==PANEL_BACK) {
        if (d->view==CHOOSE) return false;
        if (d->view==REVIEW_RUN) d->view=WRITE;
        else leave(source);
        return true;
    }
    if (d->state==CX_RUNNING && key==PANEL_PRIMARY) {
        if (d->view==REVIEW_STOP) { cx_interrupt(c); leave(source); }
        else d->view=REVIEW_STOP;
    } else if (d->state==CX_READY && d->index<cx_count(c)) {
        const char *model=cx_model(c,d->index);
        if (d->view==CHOOSE && key==PANEL_SECONDARY) d->index=(d->index+1)%cx_count(c);
        else if (d->view==CHOOSE && key==PANEL_PRIMARY && strlen(model)<sizeof(d->model)) {
            strcpy(d->model,model);
            d->billing=cx_auth(c);
            d->view=WRITE;
        } else if (d->view==WRITE && key==PANEL_TEXT && text[strspn(text," ")]) {
            strcpy(d->draft,text);
            d->view=REVIEW_RUN;
        } else if (d->view==REVIEW_RUN && key==PANEL_PRIMARY) {
            if (d->billing==cx_auth(c) && d->billing!=CX_NO_AUTH && !strcmp(model,d->model) && cx_start(c,d->index,d->draft)) {
                d->has_turn=true;
                ++d->id.birth;
            }
            leave(source);
        }
    }
    poll_client(source);
    return true;
}

// The GSP font and pager are ASCII only. Never split UTF-8 into invalid
// glyph bytes or pass host-supplied control characters through to the UI.
static void display_text(char *s)
{
    for (;*s;++s) {
        if (*s=='\t' || *s=='\r') *s=' ';
        else if (*s!='\n' && ((unsigned char)*s<32 || (unsigned char)*s>126)) *s='?';
    }
}

static void render(desk_source_t *source,panel_t *o)
{
    codex_view_t *d=(codex_view_t *)source;
    codex_t *c=d->client;
    o->kind=PANEL_DETAIL;
    strcpy(o->heading,"Codex agent");
    strcpy(o->destination,d->label);
    if (d->view==WRITE) {
        o->kind=PANEL_INPUT;
        strcpy(o->subject,"Write a Codex prompt");
        strcpy(o->body,d->draft);
        strcpy(o->foot,"OK reviews the prompt. It does not send.");
        snprintf(o->reply,sizeof(o->reply),"Codex / %s\nOpenAI / %s\n%s\n%s",d->label,d->model,mode(d->billing),d->workspace);
    } else if (d->view==REVIEW_RUN || d->view==REVIEW_STOP) {
        bool run=d->view==REVIEW_RUN;
        o->kind=PANEL_REVIEW;
        strcpy(o->subject,run ? "Run an agent?" : "Stop Codex?");
        strcpy(o->primary,run ? "Run agent" : "Confirm stop");
        snprintf(o->body,sizeof(o->body),"%s\nOpenAI / Codex\n%s\n%s\nWorkspace:\n%s\n%s%s",
                 d->label,d->model,mode(d->billing),d->workspace,
                 run ? "New thread. Read only. No command network. Charges may apply.\nPrompt:\n" :
                       "Interrupt this turn only. Work already done may be billed.",run ? d->draft : "");
        strcpy(o->foot,"Review the exact target");
    } else if (d->state==CX_READY && d->index<cx_count(c)) {
        snprintf(o->subject,sizeof(o->subject),"Run an agent / %u of %u",d->index+1,cx_count(c));
        snprintf(o->body,sizeof(o->body),"OpenAI / Codex\n%s\n%s\nWorkspace:\n%s\nNew coding agent. No prior conversation.",
                 cx_model(c,d->index),mode(cx_auth(c)),d->workspace);
        if (cx_auth(c)!=CX_NO_AUTH) strcpy(o->primary,"Write prompt");
        if (cx_count(c)>1) strcpy(o->secondary,"Next model");
    } else if (d->state==CX_RUNNING) {
        strcpy(o->subject,"Working / latest text");
        strcpy(o->body,*d->preview ? d->preview : "Waiting for output...");
        display_text(o->body);
        strcpy(o->primary,"Stop");
    } else if (d->state==CX_INTERRUPTED || d->state==CX_COMPLETE) {
        o->kind=PANEL_RESULT;
        strcpy(o->subject,d->state==CX_INTERRUPTED ? "Interrupted" : "Codex result");
        const char *text=cx_text(c);
        snprintf(o->body,sizeof(o->body),"%s\n%s",source->status,text);
        display_text(o->body);
        strcpy(o->foot,strlen(text)+strlen(source->status)+2>sizeof(o->body) ? "Partial response / check computer" : "Reconnect for a new thread");
    } else {
        strcpy(o->subject,"Codex status");
        snprintf(o->body,sizeof(o->body),"%s",source->status);
        if (d->state==CX_FAILED || d->state==CX_SIGN_IN || d->state==CX_UNKNOWN)
            strcpy(o->foot,"Check the computer. No automatic retry.");
    }
}

static void receive(void *ctx,bool diagnostic,const uint8_t *bytes,size_t n)
{
    codex_view_t *d=ctx;
    if (!diagnostic && !d->invalid) d->invalid=!cx_feed(d->client,bytes,n);
}

static bool urgent_write(void *ctx,const void *offered)
{
    codex_view_t *d=ctx;
    return !d->invalid && cx_state(d->client)==CX_STOPPING && cx_output(d->client)==offered;
}

const char *desk_codex_step(desk_source_t *source,uint64_t now,bool *retained)
{
    codex_view_t *d=(codex_view_t *)source;
    if (!cx_tick(d->client,now)) return cx_status(d->client);
    size_t written=0;
    const char *line=cx_output(d->client);
    app_ssh_result_t rc=app_ssh_pump(d->stream,line,line ? strlen(line) : 0,false,&written);
    if (d->invalid || (written && !cx_written(d->client,written))) return cx_status(d->client);
    cx_state_t state=cx_state(d->client);
    if (state==CX_COMPLETE || state==CX_INTERRUPTED) {
        // A final notification and channel EOF may arrive in the same read.
        app_ssh_stream_free(d->stream);
        d->stream=NULL;
        *retained=true;
        return NULL;
    }
    return rc==APP_SSH_AGAIN ? NULL : "Codex disconnected";
}

static void destroy(desk_source_t *source)
{
    codex_view_t *d=(codex_view_t *)source;
    app_ssh_stream_free(d->stream);
    cx_free(d->client);
    remote_clear(d,sizeof(*d));
    free(d);
}

desk_source_t *desk_codex_open(app_ssh_client_t *client,remote_state_t *owner,uint64_t host,
                               uint64_t instance,const char *label,const char *workspace)
{
    codex_view_t *d=calloc(1,sizeof(*d));
    if (!d) return NULL;
    d->api=(desk_source_t){.rows=rows,.open=open_row,.input=input,.render=render,.poll=poll_client,.leave=leave,.destroy=destroy};
    d->owner=owner; d->label=label; d->workspace=workspace;
    d->id=(remote_id_t){.host=host,.instance=instance,.session=1};
    d->revision=1;
    d->client=cx_new(owner,workspace,owner->now);
    if (d->client) d->stream=app_ssh_exec(client,APP_SSH_CODEX,300000,receive,d);
    if (!d->stream) { destroy(&d->api); return NULL; }
    app_ssh_prioritize_reads(d->stream);
    app_ssh_set_urgent_write(d->stream,urgent_write);
    return &d->api;
}
