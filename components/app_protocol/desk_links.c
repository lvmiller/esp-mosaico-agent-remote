// SPDX-License-Identifier: Apache-2.0
#include "desk_internal.h"
#include <stdlib.h>
#include <string.h>

void desk_clear_checkpoint(station_t *s)
{
    if (s->checkpoint) {
        remote_clear(s->checkpoint,sizeof(*s->checkpoint));
        free(s->checkpoint);
        s->checkpoint=NULL;
    }
}

static void clear_channels(desk_link_t *l)
{
    if (l->source) l->source->destroy(l->source);
    l->source=NULL;
    herdr_ssh_close(l->pipes);
    herdr_destroy(l->core);
    gateway_close(l->gateway);
    l->pipes=NULL; l->core=NULL; l->gateway=NULL;
    remote_clear(&l->owner,sizeof(l->owner));
}

static void stop_unused(desk_t *d)
{
    if (!d->radio) return;
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) for (unsigned j=0;j<SERVICE_COUNT;++j) {
        const desk_link_t *l=d->hosts[i].links[j];
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        if (l==d->vpn_link) continue; // The port owns its own radio demand.
#endif
        if (l && !l->retained) return;
    }
    d->radio_fault=!d->net->stop();
    d->radio=false;
    if (d->radio_fault && d->vault) desk_notice(d,"Radio shutdown failed. Power off the device.");
}

void desk_disconnect(desk_t *d,unsigned slot,service_t service,const char *reason)
{
    station_t *s=&d->hosts[slot];
    desk_link_t *l=s->links[service];
    if (!l) return;
    if (l->resolve_ticket) d->net->cancel_resolve(l->resolve_ticket);
    desk_voice_disconnected(d,l);
    bool pending=l->source && l->source->sending;
    if (service==CODEX && l->source) pending=desk_codex_pending(l->source);
    if (l->core && l->source) {
        herdr_disconnect(l->core);
        l->source->poll(l->source);
        pending=l->owner.outcome==REMOTE_UNKNOWN;
    }
    if (l->gateway && d->vault && reason) {
        hermes_t *h=gateway_sessions(l->gateway);
        pending=h ? hm_delivery_uncertain(h) : gateway_outcome(l->gateway)==HM_UNKNOWN;
        // A failed dial or replay must not erase a previously uncertain delivery.
        if (!s->checkpoint) {
            s->checkpoint=calloc(1,sizeof(*s->checkpoint));
            if (s->checkpoint && !gateway_checkpoint(l->gateway,s->checkpoint)) desk_clear_checkpoint(s);
        }
    }
    if (service==HERMES && !reason) desk_clear_checkpoint(s);
    if (d->view.selected==l) desk_notice(d,pending ? "Unknown outcome. Check the computer before acting again. No retry." :
                                            reason ? reason : "Disconnected");
    clear_channels(l);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (l==d->vpn_link) {
        d->vpn_link=NULL;
        remote_clear(&d->vpn_route,sizeof(d->vpn_route));
        d->vpn->close();
        if (d->view.route==VPN_STATUS && reason) d->view.error=reason;
    } else
#endif
    app_ssh_free(l->ssh);
    remote_clear(l,sizeof(*l)); free(l);
    s->links[service]=NULL;
    s->status[service]=pending ? "Unknown outcome" : reason;
    stop_unused(d);
}

void desk_connect(desk_t *d)
{
    const selection_t *v=&d->view;
    station_t *s=&d->hosts[v->slot];
    if (s->links[v->service] || !*s->label) return;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (!v->vpn.peer.ticket && desk_vpn_address(s->meta.address)) {
        s->status[v->service]="Use Hosts / Tailscale";
        return;
    }
#endif
    desk_link_t *l=calloc(1,sizeof(*l));
    if (!l) { s->status[v->service]="Not enough memory"; return; }
    l->slot=v->slot;
    l->service=v->service;
    l->policy=v->policy;
    l->deadline=d->now+25000;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (v->vpn.peer.ticket) {
        if (!desk_vpn_open_route(d,l)) {
            remote_clear(l,sizeof(*l)); free(l);
            s->status[v->service]="Tailscale route unavailable";
            return;
        }
        s->status[v->service]="Verifying SSH";
    } else
#endif
    s->status[v->service]="Joining Wi-Fi";
    s->links[v->service]=l;
}

static void import(void *ctx,const app_vault_host_t *host,const char *key)
{
    desk_link_t *l=ctx;
    l->ssh=app_ssh_start(l->peer,host->port,host->user,host->pin,key,10000);
}

static uint32_t net_generation(const desk_t *d)
{
    return d->net->generation ? d->net->generation() : 0;
}

static bool local_peer(const desk_t *d,const desk_link_t *l)
{
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (desk_vpn_address(l->peer)) return false;
#endif
    return l->net_generation==net_generation(d) && d->net->local(l->peer)==DESK_LOCAL &&
           l->net_generation==net_generation(d);
}

static const char *login(desk_t *d,desk_link_t *l,station_t *s)
{
    if (!d->vault) return "Unlock to connect";
    if (!d->radio) {
        if (d->radio_fault) return "Power cycle required";
        if (!d->net->start()) {
            d->radio_fault=!d->net->stop();
            return "Check saved WPA2/3 Wi-Fi";
        }
        d->radio=true;
        return NULL; // check cancellation before importing the SSH key
    }
    if (!l->ssh) {
        if (d->now>=l->deadline) return "Check Wi-Fi / local subnet";
        const char *address=s->meta.address;
        if (!app_vault_address_valid(address)) return "Check SSH address";
        uint32_t generation=net_generation(d);
        bool named=address[strspn(address,"0123456789.")]!='\0';
        if (named) {
            if (!d->net->resolve || !d->net->cancel_resolve) return "Computer name lookup unavailable";
            s->status[l->service]="Resolving computer name";
            char peer[sizeof(l->peer)]={0};
            desk_net_t state=d->net->resolve(address,&l->resolve_ticket,peer);
            if (state==DESK_WAIT) return NULL;
            size_t n=strnlen(peer,sizeof(peer));
            if (state!=DESK_LOCAL || n==sizeof(peer) || strspn(peer,"0123456789.")!=n ||
                !app_vault_address_valid(peer)) return "Check computer name / local subnet";
            memcpy(l->peer,peer,n+1);
        } else {
            strcpy(l->peer,address);
        }
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        if (desk_vpn_address(l->peer)) return "Use a saved numeric Tailscale peer";
#endif
        l->net_generation=generation;
        desk_net_t state=d->net->local(l->peer);
        if (state==DESK_WAIT && !named) return NULL;
        if (state!=DESK_LOCAL || generation!=net_generation(d)) return "Check Wi-Fi / local subnet";
        if (!desk_permitted(d)) return NULL;
        if (app_vault_read(d->vault,l->slot,import,l)!=APP_VAULT_OK || !l->ssh) return "Cannot load SSH identity";
        app_ssh_set_gate(l->ssh,d->net->permitted);
        s->status[l->service]="Verifying SSH";
        return NULL;
    }
    if (!local_peer(d,l)) return "Network lost";
    if (!desk_permitted(d)) return NULL;
    switch (app_ssh_connect_step(l->ssh)) {
    case APP_SSH_AGAIN: return NULL;
    case APP_SSH_READY: l->authenticated=true; return NULL;
    case APP_SSH_PIN_MISMATCH: return "Host pin changed. Login blocked.";
    case APP_SSH_DENIED: return "Key denied. Check public key.";
    case APP_SSH_TIMEOUT: return "SSH timeout";
    default: return "SSH connection lost";
    }
}

static const char *core_step(desk_t *d,desk_link_t *l,station_t *s)
{
    if (!l->core) {
        policy_t *p=&l->policy;
        l->core_config=(herdr_config_t){.host=l->slot+1,.instance=++d->instance,.label=s->label,.core_id=p->core};
        if (d->vault && *p->path) {
            l->core_config.agent_path=p->path;
            l->core_config.agent_app=p->app;
        }
        if (d->vault && *p->name) {
            l->core_preset=(herdr_preset_t){p->name,p->command};
            l->core_config.presets=&l->core_preset;
            l->core_config.preset_count=1;
        }
        l->core=herdr_create(&l->core_config,d->now);
        l->pipes=herdr_ssh_open(l->core,l->ssh);
        if (!l->pipes) return "Core unavailable";
        if (d->vault) {
            l->source=desk_herdr(l->core,&l->core_config,&l->owner);
            if (!l->source) return "Not enough memory";
        }
    }
    if (!herdr_ssh_step(l->pipes,d->now)) return "Check Core ID / hc connect";
    if (!d->vault) herdr_idle_counts(l->core,&l->attention);
    return NULL;
}

static const char *gateway_step_link(desk_t *d,desk_link_t *l,station_t *s)
{
    if (!d->vault) return NULL; // no tickets, transcript or private RPC while idle
    if (!l->gateway) {
        l->hm_config=(hm_config_t){.host=l->slot+1,.connection=++d->instance,.label=s->label,.owner=&l->owner};
        if (*l->policy.profile) {
            l->hm_preset=(hm_preset_t){"New CLI session",l->policy.profile,"cli"};
            l->hm_config.presets=&l->hm_preset;
            l->hm_config.preset_count=1;
        }
        l->gateway=gateway_open(l->ssh,&l->hm_config,l->policy.allow_start,d->now);
        l->policy.allow_start=false;
        if (!l->gateway) return "Gateway unavailable";
        s->status[HERMES]="Attaching";
    }
    gateway_status_t status=gateway_step(l->gateway,d->now);
    switch (status) {
    case GW_ABSENT: return "Gateway absent";
    case GW_DENIED: return "Gateway denied";
    case GW_INCOMPATIBLE: return "Incompatible Gateway";
    case GW_REPLACED: return "Gateway replaced";
    case GW_EXPIRED: return "Ticket expired";
    case GW_LOST: return "Gateway lost";
    case GW_BUSY: return "Gateway busy";
    default: break;
    }
    hermes_t *h=gateway_sessions(l->gateway);
    if (!h || l->source) return NULL;
    if (s->checkpoint) {
        if (!hm_idle(h)) return NULL;
        if (!l->recovering) {
            l->recovering=true;
            if (hm_recover(h,s->checkpoint)) { s->status[HERMES]="Checking delivery"; return NULL; }
        }
        if (hm_current(h)) desk_clear_checkpoint(s);
        else {
            // Keep the record for the next deliberate reconnect. Explicit
            // disconnect or lock abandons it; no other view is interrupted.
            s->status[HERMES]="Check prior delivery on computer";
            return NULL;
        }
    }
    l->source=desk_hermes(h,&l->hm_config,&l->owner);
    return l->source ? NULL : "Not enough memory";
}

static const char *codex_step(desk_t *d,desk_link_t *l,station_t *s)
{
    if (!l->source) {
        l->codex_instance=++d->instance;
        l->source=desk_codex_open(l->ssh,&l->owner,l->slot+1,l->codex_instance,s->label,l->policy.path);
        if (!l->source) return "Cannot open Codex";
    }
    const char *err=desk_codex_step(l->source,d->now,&l->retained);
    if (l->retained) {
        app_ssh_free(l->ssh);
        l->ssh=NULL;
        l->authenticated=false;
        stop_unused(d);
    }
    return err;
}

#ifdef AGENT_REMOTE_MICROLINK_LIVE
static const char *vpn_step(desk_t *d,desk_link_t *l)
{
    if (!desk_vpn_valid(d,l->slot,&d->vpn_route)) return "Tailscale peer or SSH record changed";
    app_ssh_client_t *ssh=NULL;
    app_ssh_result_t result=d->vpn->step(&ssh);
    if (!desk_vpn_valid(d,l->slot,&d->vpn_route)) return "Tailscale peer or SSH record changed";
    switch (result) {
    case APP_SSH_AGAIN: return l->authenticated ? "Tailscale route lost" : NULL;
    case APP_SSH_READY:
        if (!ssh || (l->authenticated && l->ssh!=ssh)) return "Tailscale route lost";
        l->ssh=ssh;
        l->authenticated=true;
        return NULL;
    case APP_SSH_PIN_MISMATCH: return "Host pin changed. Login blocked.";
    case APP_SSH_DENIED: return "Tailscale route or SSH denied";
    case APP_SSH_TIMEOUT: return "SSH timeout";
    default: return "Tailscale route lost";
    }
}
#endif

static const char *step(desk_t *d,desk_link_t *l,station_t *s,bool check)
{
    if (l->retained) return NULL;
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (l==d->vpn_link) {
        bool ready=l->authenticated;
        const char *err=vpn_step(d,l);
        if (err || !ready) return err;
    } else
#endif
    {
        if (!l->authenticated) return login(d,l,s);
        if (l->net_generation!=net_generation(d) ||
            (check && (!local_peer(d,l) || app_ssh_connect_step(l->ssh)!=APP_SSH_READY)))
            return "Network lost";
    }
    if (d->vault && l->owner.lock!=REMOTE_OPEN) {
        l->owner.epoch=d->epoch-1;
        remote_apply(&l->owner,&(remote_event_t){.kind=REMOTE_UNLOCK,.epoch=d->epoch-1,.now=d->now});
    }
    l->owner.now=d->now;
    const char *err=l->service==CORE ? core_step(d,l,s) :
                    l->service==CODEX ? codex_step(d,l,s) : gateway_step_link(d,l,s);
    if (!err && l->source) {
        l->source->poll(l->source);
        l->attention=l->source->attention;
        s->status[l->service]=l->source->status;
    }
    return err;
}

void desk_pump(desk_t *d)
{
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    if (d->vpn_link && (!d->vault || !desk_permitted(d))) desk_drop_vpn(d,"Tailscale access closed");
#endif
    bool check=d->now>=d->next_check;
    if (check) d->next_check=d->now+1000;
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) for (unsigned j=0;j<SERVICE_COUNT;++j) {
        station_t *s=&d->hosts[i];
        desk_link_t *l=s->links[j];
        if (!l) continue;
        if (!desk_permitted(d)) return;
        // Neither audio nor a late draft may advance on a now-disallowed
        // network while waiting for the next one-second background poll.
        bool voice=d->voice.link && (l==d->voice.link || l==d->view.selected);
        const char *reason=step(d,l,s,check || voice || j==CODEX);
        if (reason) desk_disconnect(d,i,j,reason);
    }
}

void desk_suspend_links(desk_t *d)
{
#ifdef AGENT_REMOTE_MICROLINK_LIVE
    desk_drop_vpn(d,NULL);
#endif
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
        station_t *s=&d->hosts[i];
        desk_clear_checkpoint(s);
        for (unsigned j=0;j<SERVICE_COUNT;++j) {
            desk_link_t *l=s->links[j];
            if (!l) continue;
            if (!l->authenticated || j==CODEX) desk_disconnect(d,i,j,NULL);
            else {
                clear_channels(l);
                if (j==HERMES) l->attention=0;
                s->status[j]="Refreshing";
            }
        }
    }
}
