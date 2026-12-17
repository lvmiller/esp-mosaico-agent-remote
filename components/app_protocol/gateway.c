// SPDX-License-Identifier: Apache-2.0
#include "gateway_auth.h"
#include "gateway_stream.h"
#include "transcribe.h"
#include <stdlib.h>
#include <string.h>

struct gateway {
    app_ssh_client_t *client;
    app_ssh_stream_t *command, *forward;
    gateway_stream_t *ws;
    gateway_auth_t auth;
    const hm_config_t *config;
    hermes_t *sessions;
    uint64_t epoch, now, line_time;
    size_t used, sent;
    char line[16384];
    bool ended, invalid, staged;
    hm_checkpoint_t saved;
    hm_outcome_t outcome;
    stt_job_t *stt;
    stt_status_t stt_status;
    unsigned stt_profile;
    bool stt_pending;
};

static void collect(void *ctx, bool diagnostic, const uint8_t *bytes, size_t size)
{
    gateway_t *g=ctx;
    if (diagnostic || g->invalid) return;
    if (g->ended || g->auth.state>=GW_DIAL || (g->auth.state==GW_MINT && g->sent!=sizeof(GATEWAY_MINT_LINE)-1) ||
        size>=sizeof(g->line)-g->used || memchr(bytes,0,size)) {
        g->invalid=true;
        return;
    }
    const uint8_t *lf=memchr(bytes,'\n',size);
    if (lf && lf!=bytes+size-1) { g->invalid=true; return; }
    if (lf) { g->ended=true; g->line_time=g->now; --size; }
    memcpy(g->line+g->used,bytes,size);
    g->used+=size;
    g->line[g->used]=0;
}

static bool message(void *ctx, char *text, size_t size)
{
    gateway_t *g=ctx;
    return hm_receive(g->sessions,text,size);
}

static void receive(void *ctx, bool diagnostic, const uint8_t *data, size_t size)
{
    gateway_t *g=ctx;
    if (!diagnostic && !g->invalid) g->invalid=!gateway_stream_feed(g->ws,data,size);
}

static gateway_status_t close_link(gateway_t *g, gateway_status_t status)
{
    gateway_transcribe_cancel(g);
    if (g->sessions) {
        hm_checkpoint(g->sessions,&g->saved);
        hm_disconnect(g->sessions);
        g->outcome=hm_outcome(g->sessions);
        hm_free(g->sessions);
        g->sessions=NULL;
    }
    if (g->config->owner->lock!=REMOTE_OPEN || g->config->owner->epoch!=g->epoch)
        remote_clear(&g->saved,sizeof(g->saved));
    app_ssh_stream_free(g->forward);
    app_ssh_stream_free(g->command);
    g->command=g->forward=NULL;
    if (g->ws) gateway_stream_free(g->ws);
    g->ws=NULL;
    remote_clear(g->line,sizeof(g->line));
    remote_clear(&g->auth,sizeof(g->auth));
    g->auth.state=status;
    return status;
}

void gateway_close(gateway_t *g)
{
    if (!g) return;
    close_link(g,GW_LOST);
    remote_clear(g,sizeof(*g));
    free(g);
}

gateway_t *gateway_open(app_ssh_client_t *client, const hm_config_t *cfg, bool allow_start, uint64_t now)
{
    if (!client || !cfg || !cfg->owner || cfg->owner->lock!=REMOTE_OPEN) return NULL;
    gateway_t *g=calloc(1,sizeof(*g));
    if (g) {
        g->client=client;
        g->config=cfg;
        g->now=now;
        g->epoch=cfg->owner->epoch;
        gateway_auth_init(&g->auth,allow_start,now);
    }
    return g;
}

static gateway_status_t bootstrap(gateway_t *g)
{
    gateway_auth_t *a=&g->auth;
    bool once=a->state==GW_PROBE || a->state==GW_ATTACH;
    if (!g->command) {
        g->command=app_ssh_exec(g->client,a->command,once?90000:UINT32_MAX,collect,g);
        if (!g->command) return GW_LOST;
        app_ssh_prioritize_reads(g->command);
    }
    size_t sent=0, n=a->state==GW_MINT ? sizeof(GATEWAY_MINT_LINE)-1-g->sent : 0;
    const char *input=n ? &GATEWAY_MINT_LINE[g->sent] : NULL;
    app_ssh_result_t rc=app_ssh_pump(g->command,input,n,once,&sent);
    if (sent && !g->sent && a->state==GW_MINT) a->since=g->now;
    g->sent+=sent;
    if (g->invalid) return GW_INCOMPATIBLE;
    if (rc==APP_SSH_DENIED) return GW_DENIED;
    if (rc!=APP_SSH_AGAIN && rc!=APP_SSH_EOF && rc!=APP_SSH_READ_EOF) return GW_LOST;
    if (once && rc==APP_SSH_AGAIN) return a->state;
    if (!g->ended) return rc==APP_SSH_AGAIN ? a->state : GW_INCOMPATIBLE;
    if (once) {
        app_ssh_stream_free(g->command);
        g->command=NULL;
    }
    gateway_status_t next=gateway_auth_line(a,g->line,g->line_time);
    remote_clear(g->line,g->used);
    g->ended=false;
    g->used=0;
    if (next!=GW_DIAL) return next;
    g->sessions=hm_new(g->config,&a->scope,g->now);
    if (!g->sessions) return GW_LOST;
    g->ws=gateway_stream_new(a->authority,a->ticket,message,g);
    remote_clear(a->ticket,sizeof(a->ticket));
    if (!g->ws) return GW_INCOMPATIBLE;
    g->forward=app_ssh_forward(g->client,a->loopback,a->port,90000,receive,g);
    if (!g->forward) return GW_LOST;
    app_ssh_prioritize_reads(g->forward);
    return GW_DIAL;
}

static gateway_status_t exchange(gateway_t *g)
{
    size_t written=0,n=0;
    if (app_ssh_pump(g->command,NULL,0,false,&written)!=APP_SSH_AGAIN || g->invalid) return GW_LOST;
    bool closing=gateway_stream_closing(g->ws);
    if (!closing && g->auth.state==GW_DIAL && g->now>=g->auth.expires) return GW_EXPIRED;
    if (!closing && !hm_tick(g->sessions,g->now)) return GW_LOST;
    const char *rpc=closing ? NULL : hm_output(g->sessions);
    if (g->staged && (!rpc || !gateway_stream_ready(g->ws))) return GW_LOST;
    const uint8_t *data=gateway_stream_output(g->ws,&n);
    if (!n && rpc && gateway_stream_ready(g->ws) && !gateway_stream_receiving(g->ws)) {
        if (!gateway_stream_send(g->ws,rpc,strlen(rpc))) return GW_LOST;
        data=gateway_stream_output(g->ws,&n);
        g->staged=true;
    }
    if (g->staged && gateway_stream_receiving(g->ws)) n=0;
    // Read-priority guarantees that a cancellation observed during this pump
    // cannot race the queued frame out to the channel in the same turn.
    app_ssh_result_t rc=app_ssh_pump(g->forward,data,n,false,&written);
    if (written) {
        if (!gateway_stream_written(g->ws,written)) return GW_LOST;
        if (g->staged) {
            if (!hm_written(g->sessions,written==n)) return GW_LOST;
            if (written==n) g->staged=false;
        }
    }
    if (g->invalid) {
        unsigned code=gateway_stream_status(g->ws);
        return code==401 || code==403 ? GW_DENIED : GW_INCOMPATIBLE;
    }
    if (rc==APP_SSH_DENIED) return GW_DENIED;
    if (rc!=APP_SSH_AGAIN) return GW_LOST;
    if (!written && g->staged && gateway_stream_yield(g->ws)) g->staged=false;
    if (gateway_stream_closing(g->ws)) return GW_CONNECTED;
    return gateway_stream_ready(g->ws) ? GW_CONNECTED : GW_DIAL;
}

gateway_status_t gateway_step(gateway_t *g, uint64_t now)
{
    if (!g) return GW_LOST;
    if (g->config->owner->lock!=REMOTE_OPEN || g->config->owner->epoch!=g->epoch || now<g->now)
        return close_link(g,GW_LOST);
    if (g->auth.state>GW_CONNECTED) return g->auth.state;
    g->now=now;
    if (g->auth.state<GW_DIAL && now-g->auth.since>=90000) return close_link(g,GW_LOST);
    gateway_status_t next=g->ws ? exchange(g) : bootstrap(g);
    if (next>GW_CONNECTED) return close_link(g,next);
    g->auth.state=next;
    return next;
}

hermes_t *gateway_sessions(gateway_t *g)
{
    return g && g->auth.state==GW_CONNECTED && gateway_stream_ready(g->ws) ? g->sessions : NULL;
}
static bool owner_open(const gateway_t *g)
{
    return g && g->config->owner->lock==REMOTE_OPEN && g->config->owner->epoch==g->epoch;
}

static const hm_profile_t *voice_profile(gateway_t *g, unsigned index)
{
    if (!owner_open(g) || !g->auth.native_http) return NULL;
    hermes_t *h=gateway_sessions(g);
    return h ? hm_profile(h,index) : NULL;
}

bool gateway_can_transcribe(gateway_t *g, unsigned profile)
{
    return stt_profile_valid(voice_profile(g,profile));
}

bool gateway_transcribe(gateway_t *g, unsigned profile, const uint8_t *wav, size_t bytes, uint64_t now)
{
    const hm_profile_t *p=voice_profile(g,profile);
    if (!p || g->stt_pending || now<g->now) return false;
    g->stt=stt_new(&g->auth,p,wav,bytes,now);
    if (!g->stt) return false;
    g->stt_profile=profile;
    g->stt_status=STT_BUSY;
    g->stt_pending=true;
    return true;
}

stt_status_t gateway_transcribe_step(gateway_t *g, uint64_t now, stt_result_t *out)
{
    if (out) remote_clear(out,sizeof(*out));
    if (!owner_open(g) || g->auth.state!=GW_CONNECTED || now<g->now) {
        gateway_transcribe_cancel(g);
        return STT_LOST;
    }
    if (!g->stt_pending) return STT_INVALID;
    if (!g->stt) return g->stt_status==STT_OK ? STT_INVALID : g->stt_status;
    g->stt_status=!stt_matches(g->stt,voice_profile(g,g->stt_profile)) ? STT_LOST :
        out ? stt_step(g->stt,g->client,now,out) : STT_INVALID;
    if (g->stt_status!=STT_BUSY) {
        stt_free(g->stt);
        g->stt=NULL;
    }
    return g->stt_status;
}

void gateway_transcribe_cancel(gateway_t *g)
{
    if (!g) return;
    stt_free(g->stt);
    g->stt=NULL;
    g->stt_pending=false;
    g->stt_profile=0;
    g->stt_status=STT_INVALID;
}

hm_outcome_t gateway_outcome(const gateway_t *g) { return g->sessions ? hm_outcome(g->sessions) : g->outcome; }
bool gateway_checkpoint(const gateway_t *g, hm_checkpoint_t *saved)
{
    if (!saved || g->config->owner->lock!=REMOTE_OPEN || g->config->owner->epoch!=g->epoch) return false;
    if (g->sessions) return hm_checkpoint(g->sessions,saved);
    if (!g->saved.host) return false;
    *saved=g->saved;
    return true;
}
