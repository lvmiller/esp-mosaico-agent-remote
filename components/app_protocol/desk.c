// SPDX-License-Identifier: Apache-2.0
#include "desk_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void leave(desk_t *d)
{
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (d->view.route==VPN_STATUS) desk_vpn_leave(d);
#endif
    desk_scan_stop(d);
    desk_voice_clear(d);
    if (d->view.selected) {
        desk_source_t *source=d->view.selected->source;
        source->leave(source);
    }
    remote_clear(&d->view,sizeof(d->view));
}

void desk_notice(desk_t *d,const char *message)
{
    // May be called after gateway_step has already torn down the adapter.
    desk_scan_stop(d);
    desk_voice_clear(d);
    remote_clear(&d->view,sizeof(d->view));
    d->view.route=NOTICE;
    d->view.error=message;
}

void desk_counts(const desk_t *d,unsigned *online,unsigned *attention)
{
    *online=*attention=0;
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
        bool up=false;
        for (unsigned j=0;j<SERVICE_COUNT;++j) {
            desk_link_t *l=d->hosts[i].links[j];
            if (l && l->authenticated) { up=true; *attention+=l->attention; }
        }
        if (up) ++*online;
    }
}

typedef struct { panel_t *panel; unsigned count, group; } picker_t;

// Paginate the authorized catalogs in place. Never copy the entire inventory
// into a 16-row remote_snapshot or resolve a selection by a display string.
static void emit(void *ctx,const panel_row_t *row)
{
    picker_t *pick=ctx;
    panel_t *o=pick->panel;
    unsigned rank=row->status==REMOTE_REVIEW ? 0 : row->status==REMOTE_WORKING ? 1 : 2;
    if (o->tab==REMOTE_HOME && rank!=pick->group) return;
    unsigned i=pick->count++;
    if (i/3==o->page) o->rows[i%3]=*row;
}

static void list(desk_t *d,panel_t *o)
{
    static const char *const headings[]={"Overview","Sessions","New from preset","Models","Hosts"};
    static const char *const empty[]={"No active jobs","No sessions","No verified presets","No verified routes","No saved hosts"};
    o->kind=PANEL_LIST;
    o->page=d->page;
    strcpy(o->heading,headings[d->tab]);
    picker_t pick={.panel=o};
    if (d->tab==REMOTE_HOSTS) {
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        if (d->vpn) {
            panel_row_t row={0};
            desk_vpn_row(d,&row);
            emit(&pick,&row);
        }
#endif
        unsigned available=APP_VAULT_CAPACITY;
        for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
            station_t *s=&d->hosts[i];
            if (!s->meta.port) { if (available==APP_VAULT_CAPACITY) available=i; continue; }
            panel_row_t row={.id.host=i+1,.status=REMOTE_OFFLINE};
            snprintf(row.title,sizeof(row.title),"%s",*s->label ? s->label : "Saved identity");
            snprintf(row.origin,sizeof(row.origin),"Herdr: %.24s / Hermes: %.24s",
                     s->status[CORE] ? s->status[CORE] : "Off",s->status[HERMES] ? s->status[HERMES] : "Off");
            for (unsigned j=0;j<SERVICE_COUNT;++j) if (s->links[j]) {
                if (s->links[j]->authenticated) row.status=REMOTE_READY;
                else if (!s->links[j]->retained && row.status!=REMOTE_READY) row.status=REMOTE_WORKING;
            }
            emit(&pick,&row);
        }
        if (available<APP_VAULT_CAPACITY) {
            panel_row_t add={.id.host=available+1,.status=REMOTE_AVAILABLE,
                .title="Add SSH host",.origin="Type a name or IP"};
            emit(&pick,&add);
        }
        if (d->scanner) {
            panel_row_t scan={.id.host=1,.id.instance=1,.status=REMOTE_AVAILABLE,
                .title="Scan QR",.origin="Pair from your computer"};
            emit(&pick,&scan);
        }
    } else {
        for (pick.group=0;pick.group<(d->tab==REMOTE_HOME ? 3u : 1u);++pick.group) {
            for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) for (unsigned j=0;j<SERVICE_COUNT;++j) {
                desk_link_t *l=d->hosts[i].links[j];
                if (l && l->source) l->source->rows(l->source,d->tab,emit,&pick);
            }
        }
        if (d->tab==REMOTE_MODELS) {
            for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
                station_t *s=&d->hosts[i];
                if (!*s->label) continue;
                desk_link_t *link=s->links[CODEX];
                panel_row_t row={.id.host=i+1,.status=link ? REMOTE_WORKING : REMOTE_AVAILABLE};
                if (link && link->retained) {
                    strcpy(row.title,"Dismiss Codex result");
                    row.status=REMOTE_DONE;
                } else {
                    strcpy(row.title,link ? "Disconnect Codex" : "Connect Codex agent");
                    if (link && link->authenticated) row.status=REMOTE_READY;
                }
                snprintf(row.origin,sizeof(row.origin),"%s / %.28s",s->label,s->status[CODEX] ? s->status[CODEX] : "Pinned SSH");
                emit(&pick,&row);
            }
            panel_row_t ask={.title="Ask a model",.origin="No verified one-shot route",.status=REMOTE_UNAVAILABLE};
            emit(&pick,&ask);
        }
    }
    o->pages=(pick.count+2)/3;
    if (d->page && d->page>=o->pages) {
        d->page=0;
        list(d,o);
    } else if (!pick.count) {
        strcpy(o->subject,empty[d->tab]);
        strcpy(o->body,d->tab==REMOTE_PRESETS ? "Choose a trusted preset when connecting a service in Hosts." :
            o->online ? "Check Sessions for profile history or Hosts for connection status." :
            "Open Hosts to add a computer or connect to Herdr or Hermes.");
        strcpy(o->foot,"Pinned SSH / no automatic login");
    }
}

static void refresh(desk_t *d,bool force)
{
    panel_t *o=&d->next;
    memset(o,0,sizeof(*o));
    o->epoch=d->epoch;
    o->token=d->shown.token;
    o->tab=d->tab;
    desk_counts(d,&o->online,&o->attention);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (d->vpn && (d->view.route>=VPN_STATUS || d->view.vpn.peer.ticket)) {
        unsigned ticket=d->vpn->status().ticket;
        force|=ticket!=d->vpn_frame_ticket;
        d->vpn_frame_ticket=ticket;
    }
#endif
    switch (d->view.route) {
    case LIST: list(d,o); break;
    case SOURCE: {
        desk_source_t *s=d->view.selected->source;
        s->render(s,o);
        desk_voice_panel(d,o);
        break;
    }
    case ASK:
        o->kind=PANEL_DETAIL; strcpy(o->heading,"Ask a model");
        strcpy(o->subject,"One-shot unavailable");
        strcpy(o->body,"Hermes may use a different provider for a one-shot request. This device cannot verify the billing route. "
               "Nothing was sent.\n\nTo run an agent instead, add a computer in Hosts. Attach Hermes there or connect Codex in Models.");
        break;
    case NOTICE:
        o->kind=PANEL_RESULT; strcpy(o->heading,"Workspace");
        strcpy(o->subject,"Connection and vault");
        snprintf(o->body,sizeof(o->body),"%s",d->view.error); break;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    case VPN_STATUS: case VPN_SETTINGS: case VPN_IDENTITY: case VPN_DATE: case VPN_TIME: case VPN_CLOCK_REVIEW:
    case VPN_ENROLL_REVIEW: case VPN_RESUME_REVIEW: case VPN_FORGET_REVIEW: case VPN_PEER: case VPN_SERVICES:
        desk_vpn_panel(d,o); break;
#endif
    default: desk_host_panel(d,o); break;
    }
    // Counts are independent of the touch target. Deliver them without
    // invalidating an unrelated draft or resetting a multi-page review.
    d->shown.online=o->online;
    d->shown.attention=o->attention;
    if (force || memcmp(o,&d->shown,sizeof(*o))) {
        ++o->token;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        if (o->ticking_utc && !d->shown.ticking_utc) d->utc_first_token=o->token;
#endif
        d->shown=*o;
    }
    d->next_refresh=d->now+150;
}

static void open_row(desk_t *d,const panel_row_t *row)
{
    if (!*row->title || row->id.host>APP_VAULT_CAPACITY) return;
    if (!row->id.host) {
        if (d->tab==REMOTE_MODELS) d->view.route=ASK;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        else if (d->tab==REMOTE_HOSTS && d->vpn) desk_vpn_status(d);
#endif
        return;
    }
    unsigned slot=(unsigned)row->id.host-1;
    station_t *s=&d->hosts[slot];
    if (d->tab==REMOTE_MODELS && !row->id.instance) {
        d->view=(selection_t){.slot=slot,.service=CODEX,.route=s->links[CODEX] ? DISCONNECT : WORKSPACE};
        return;
    }
    if (d->tab==REMOTE_HOSTS) {
        if (row->id.instance) { desk_scan_start(d); return; }
        d->view.slot=slot;
        d->view.route=s->meta.port ? HOST : ADDRESS;
        return;
    }
    for (unsigned j=0;j<SERVICE_COUNT;++j) {
        desk_link_t *l=s->links[j];
        if (!l || !l->source) continue;
        uint64_t connection=j==CORE ? l->core_config.instance : j==CODEX ? l->codex_instance : l->hm_config.connection;
        if (connection==row->id.instance && l->source->open(l->source,row)) {
            d->view.route=SOURCE;
            d->view.selected=l;
            return;
        }
    }
    desk_notice(d,"Target changed or unavailable. Return to the list and select again.");
}

static bool current_frame(const desk_t *d,const panel_input_t *in)
{
    if (in->epoch!=d->shown.epoch) return false;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    // All ticks of one suggestion have the same actions. The display can
    // trail the worker; a new lookup must never accept an old confirmation.
    if (d->shown.ticking_utc) return in->token>=d->utc_first_token && in->token<=d->shown.token;
#endif
    return in->token==d->shown.token;
}

static void dispatch(desk_t *d,const panel_input_t *in)
{
    const panel_t *o=&d->shown;
    if (!current_frame(d,in) || d->storage_fault) return;
    if (d->view.selected && d->view.selected->source->sending) return;
    if (in->key==PANEL_TAB && in->value<=REMOTE_HOSTS) {
        leave(d); d->tab=(remote_tab_t)in->value; d->page=0;
    } else if (d->view.route==LIST) {
        if (in->key==PANEL_PAGE && in->value<o->pages) d->page=in->value;
        if (in->key==PANEL_SELECT && in->value<3) open_row(d,&o->rows[in->value]);
    } else {
        if (in->key==PANEL_TEXT || in->key==PANEL_DICTATE) {
            if (o->kind!=PANEL_INPUT || !memchr(in->text,0,sizeof(in->text))) return;
            for (const char *p=in->text;*p;++p) if (*p<' ' || *p>'~') return;
        } else if (in->key==PANEL_HOLD ? !o->hold : in->key==PANEL_PRIMARY ? !*o->primary :
                   in->key==PANEL_SECONDARY ? !*o->secondary : in->key!=PANEL_BACK) return;
        if (d->view.route==SOURCE) {
            if (desk_voice_input(d,in)) return;
            desk_source_t *s=d->view.selected->source;
            if (!s->input(s,in->key,in->text)) leave(d);
        } else if (d->view.route==NOTICE || d->view.route==ASK) leave(d);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        else if (desk_vpn_input(d,in)) return;
#endif
        else desk_host_input(d,in);
    }
}

void desk_step(desk_t *d,uint64_t now,const panel_input_t *input)
{
    if (input && !d->vault) return;
    d->now=now;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    // A displayed login may have changed QR or state since the previous frame.
    // Navigation from that frame cancels before polling or invalidating its token.
    bool leaving=input && d->view.route==VPN_STATUS &&
        (input->key==PANEL_BACK || (input->key==PANEL_TAB && input->value<=REMOTE_HOSTS)) &&
        current_frame(d,input) &&
        desk_permitted(d) && !d->storage_fault;
    if (leaving) { dispatch(d,input); input=NULL; }
#endif
    desk_pump(d);
    if (!d->vault) return;
    // Check again after processing network events, even when a touch was
    // queued against the previous frame. Acknowledge rejects with a new token.
    if (!desk_permitted(d)) { desk_scan_stop(d); desk_voice_clear(d); return; }
    // Back, Home or Lock takes priority over a simultaneous camera result.
    if (!input && d->view.route==SCANNING) {
        desk_scan_step(d);
        if (d->view.route!=SCANNING) refresh(d,false);
        return;
    }
    bool active=d->voice.phase==RECORDING || d->voice.phase==UPLOADING;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (leaving) { refresh(d,true); return; }
    if (!input && d->view.route==VPN_STATUS) { refresh(d,false); return; }
#endif
    if (input || active || now>=d->next_refresh) refresh(d,false);
    if (input) { dispatch(d,input); refresh(d,true); }
    else if (active && desk_voice_step(d)) refresh(d,false);
}

const panel_t *desk_panel(const desk_t *d) { return d->vault ? &d->shown : NULL; }

void desk_idle(desk_t *d)
{
    desk_scan_stop(d);
    desk_voice_clear(d);
    d->vault=NULL;
    remote_clear(&d->view,sizeof(d->view));
    remote_clear(&d->shown,sizeof(d->shown));
    remote_clear(&d->next,sizeof(d->next));
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i)
        remote_clear(d->hosts[i].scanned_core,sizeof(d->hosts[i].scanned_core));
    desk_suspend_links(d);
}

void desk_free(desk_t *d)
{
    if (!d) return;
    desk_scan_stop(d);
    desk_voice_clear(d);
    d->vault=NULL;
    remote_clear(&d->view,sizeof(d->view));
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
        desk_clear_checkpoint(&d->hosts[i]);
        for (unsigned j=0;j<SERVICE_COUNT;++j) desk_disconnect(d,i,j,NULL);
    }
    remote_clear(d,sizeof(*d)); free(d);
}

bool desk_resume(desk_t *d,app_vault_t *vault,uint64_t epoch,uint64_t now)
{
    if (d->vault || !vault || !epoch) return false;
    desk_suspend_links(d);
    d->vault=vault; d->epoch=epoch; d->now=now;
    d->storage_fault=false;
    if (!desk_inventory(d)) { d->vault=NULL; return false; }
    d->tab=REMOTE_HOME; d->page=0;
    refresh(d,true);
    return true;
}

desk_t *desk_new(app_vault_t *vault,const desk_network_t *net,uint64_t epoch,uint64_t now)
{
    desk_t *d=calloc(1,sizeof(*d));
    if (!d) return NULL;
    d->net=net;
    if (!desk_resume(d,vault,epoch,now)) { desk_free(d); return NULL; }
    return d;
}
