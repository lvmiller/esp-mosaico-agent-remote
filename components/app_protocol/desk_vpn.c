// SPDX-License-Identifier: Apache-2.0
#ifdef AGENT_REMOTE_MICROLINK_LIVE
#include "desk_internal.h"
#include "vault_vpn.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

static uint32_t ipv4(const char *address)
{
    struct in_addr ip;
    return inet_pton(AF_INET,address,&ip)==1 ? ntohl(ip.s_addr) : 0;
}

bool desk_vpn_address(const char *address)
{
    return (ipv4(address)&UINT32_C(0xffc00000))==UINT32_C(0x64400000);
}

static bool vpn_peer_ip(uint32_t ip)
{
    return ip>UINT32_C(0x64400000) && ip<UINT32_C(0x647fffff) && ip!=UINT32_C(0x64646464);
}

static bool stopped(desk_vpn_state_t state) { return state==DV_OFF || state==DV_REAUTH; }
static bool pending(desk_vpn_state_t state) { return state==DV_WIFI || state==DV_CONNECTING || state==DV_LOGIN; }

void desk_set_vpn(desk_t *d,const desk_vpn_port_t *port)
{
    if (d->vpn!=port) {
        desk_drop_vpn(d,NULL);
        if (d->view.route>=VPN_STATUS) d->view.route=LIST;
        d->vpn=port;
        d->next_refresh=0;
    }
}

void desk_vpn_status(desk_t *d)
{
    remote_clear(&d->view,sizeof(d->view));
    d->view.route=VPN_STATUS;
}

void desk_vpn_leave(desk_t *d)
{
    desk_vpn_status_t s=d->vpn->status();
    if (s.clock!=DT_IDLE || pending(s.state)) d->vpn->action(DV_CANCEL,0);
}

void desk_drop_vpn(desk_t *d,const char *reason)
{
    if (d->vpn_link) desk_disconnect(d,d->vpn_link->slot,d->vpn_link->service,reason);
    if (d->view.vpn.peer.ticket) desk_vpn_status(d);
}

static bool unique(desk_t *d,unsigned slot,uint32_t ip)
{
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i)
        if (i!=slot && d->hosts[i].meta.port && ipv4(d->hosts[i].meta.address)==ip) return false;
    return true;
}

static bool current_peer(desk_t *d,uint32_t ip,desk_vpn_peer_t *peer)
{
    static const uint8_t empty[32];
    desk_vpn_status_t status=d->vpn->status();
    return status.state==DV_CONNECTED && status.trusted && status.ticket &&
        d->vpn->peer(ip,peer) && peer->ticket==status.ticket && peer->ip==ip &&
        memcmp(peer->key,empty,sizeof(empty)) && desk_permitted(d);
}

bool desk_vpn_valid(desk_t *d,unsigned slot,const desk_vpn_binding_t *bound)
{
    const desk_vpn_peer_t *expected=&bound->peer;
    desk_vpn_peer_t peer={0};
    return d->vault && !d->storage_fault && expected->ticket &&
        app_vault_slot_version(d->vault,slot)==bound->version && unique(d,slot,expected->ip) &&
        current_peer(d,expected->ip,&peer) && peer.ticket==expected->ticket &&
        !memcmp(peer.key,expected->key,sizeof(peer.key));
}

// Check the exact saved public identity as well as the revision. Reviews use the
// vault inventory, but open may not substitute a newly saved account or pin.
typedef struct { const app_vault_host_t *expected; bool matched; } saved_t;
static void saved_host(void *context,const app_vault_host_t *h,const char *key)
{
    (void)key;
    saved_t *s=context;
    const app_vault_host_t *e=s->expected;
    s->matched=h->port==e->port && !strcmp(h->address,e->address) && !strcmp(h->user,e->user) &&
        !strcmp(h->public_key,e->public_key) && !memcmp(h->pin,e->pin,sizeof(h->pin));
}

static bool saved(desk_t *d,unsigned slot,const app_vault_host_t *expected)
{
    saved_t s={.expected=expected};
    return app_vault_read(d->vault,slot,saved_host,&s)==APP_VAULT_OK && s.matched;
}

bool desk_vpn_open_route(desk_t *d,desk_link_t *link)
{
    const selection_t *v=&d->view;
    if (d->vpn_link || link->service==CODEX || desk_connected(&d->hosts[link->slot]) ||
        !saved(d,link->slot,&v->host) || !desk_vpn_valid(d,link->slot,&v->vpn) ||
        !d->vpn->open(&v->vpn.peer,link->slot,&v->host)) return false;
    d->vpn_route=v->vpn;
    d->vpn_link=link;
    return true;
}

static void pick_peer(desk_t *d,unsigned start)
{
    static const uint8_t empty[32];
    desk_vpn_status(d);
    selection_t *v=&d->view;
    v->route=VPN_PEER;
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
        unsigned slot=(i+start)%APP_VAULT_CAPACITY;
        station_t *s=&d->hosts[slot];
        uint32_t ip=ipv4(s->meta.address);
        desk_vpn_peer_t peer={0};
        if (!*s->label || !vpn_peer_ip(ip) || desk_connected(s) || !memcmp(s->meta.pin,empty,sizeof(empty)) ||
            !unique(d,slot,ip) || !current_peer(d,ip,&peer) || !saved(d,slot,&s->meta)) continue;
        v->slot=slot;
        v->host=s->meta;
        v->vpn=(desk_vpn_binding_t){.peer=peer,.version=app_vault_slot_version(d->vault,slot)};
        return;
    }
}

static bool leap(unsigned y) { return y%4==0 && (y%100!=0 || y%400==0); }
static unsigned days(unsigned y,unsigned m)
{
    static const unsigned month[]={31,28,31,30,31,30,31,31,30,31,30,31};
    return month[m-1]+(m==2 && leap(y));
}

static bool digits(const char *s,unsigned width,unsigned *value)
{
    unsigned n=0;
    for (unsigned i=0;i<width;++i) {
        if (s[i]<'0' || s[i]>'9') return false;
        n=n*10+(unsigned)(s[i]-'0');
    }
    *value=n;
    return true;
}

static bool date(selection_t *v,const char *s)
{
    unsigned y,m,d;
    if (strlen(s)!=10 || s[4]!='-' || s[7]!='-' || !digits(s,4,&y) || !digits(s+5,2,&m) || !digits(s+8,2,&d) ||
        y<2025 || y>2099 || !m || m>12 || !d || d>days(y,m)) return false;
    v->utc_year=y; v->utc_month=m; v->utc_day=d;
    return true;
}

static bool time_of_day(selection_t *v,const char *s)
{
    unsigned h,m,sec;
    if (strlen(s)!=8 || s[2]!=':' || s[5]!=':' || !digits(s,2,&h) || !digits(s+3,2,&m) || !digits(s+6,2,&sec) ||
        h>23 || m>59 || sec>59) return false;
    int64_t elapsed=v->utc_day-1;
    for (unsigned y=1970;y<v->utc_year;++y) elapsed+=365+leap(y);
    for (unsigned mo=1;mo<v->utc_month;++mo) elapsed+=days(v->utc_year,mo);
    v->utc=elapsed*86400+h*3600+m*60+sec;
    return true;
}

static const char *state_label(desk_vpn_state_t state)
{
    switch (state) {
    case DV_OFF: return "Offline";
    case DV_WIFI: return "Waiting for Wi-Fi";
    case DV_CONNECTING: return "Connecting";
    case DV_LOGIN: return "Approval needed";
    case DV_RECONNECTING: return "Reconnecting";
    case DV_CONNECTED: return "Connected";
    case DV_REAUTH: return "Reauthorize";
    case DV_DRAIN: return "Stopping";
    case DV_STORAGE: return "Storage unverified";
    }
    return "Unavailable";
}

void desk_vpn_row(desk_t *d,panel_row_t *row)
{
    desk_vpn_status_t s=d->vpn->status();
    strcpy(row->title,"Tailscale");
    strcpy(row->origin,s.state==DV_OFF ? (s.trusted ? "Connect or enroll" : "Set UTC to begin") : state_label(s.state));
    row->status=s.state==DV_CONNECTED ? REMOTE_READY : s.state==DV_REAUTH || s.state==DV_STORAGE ? REMOTE_REVIEW :
        s.state==DV_OFF ? REMOTE_OFFLINE : REMOTE_WORKING;
}

static void status_panel(desk_t *d,panel_t *o,desk_vpn_status_t s)
{
    if (s.clock!=DT_IDLE) {
        strcpy(o->secondary,"Manual");
        if (s.clock==DT_FETCHING) {
            o->network_pending=true;
            strcpy(o->subject,"Fetching UTC");
            strcpy(o->body,"Using saved Wi-Fi to ask Cloudflare for the time.");
            strcpy(o->foot,"Back cancels this lookup");
        } else if (s.clock==DT_REVIEW) {
            time_t seconds=(time_t)s.suggestion;
            struct tm utc;
            o->kind=PANEL_REVIEW;
            o->ticking_utc=true;
            strcpy(o->subject,"Check UTC");
            if (gmtime_r(&seconds,&utc) && strftime(o->body,sizeof(o->body),
                "%Y-%m-%d\n%H:%M:%S UTC\n\nCompare with UTC on\nyour phone first.",&utc))
                strcpy(o->primary,"Confirm");
            else strcpy(o->body,"Cannot display UTC. Enter it manually.");
        } else {
            strcpy(o->subject,"UTC unavailable");
            snprintf(o->body,sizeof(o->body),"%s. Try again or enter UTC manually.",
                s.notice ? s.notice : "No time reply");
            strcpy(o->primary,"Retry");
            o->network_start=true;
        }
        return;
    }
    strcpy(o->subject,state_label(s.state));
    o->network_pending=pending(s.state);
    if (s.state==DV_LOGIN && s.qr_id && s.qr_deadline>d->now) {
        o->kind=PANEL_LOGIN_QR;
        o->qr_id=s.qr_id; o->qr_deadline=s.qr_deadline;
        strcpy(o->heading,"Scan to sign in");
        return;
    }
    if (pending(s.state)) {
        strcpy(o->primary,"Cancel");
        strcpy(o->foot,"Back cancels this attempt");
    } else if (stopped(s.state)) {
        strcpy(o->primary,s.trusted ? "Connect" : "Set UTC");
        o->network_start=!s.trusted;
        strcpy(o->secondary,"Settings");
    } else if (s.state==DV_STORAGE) strcpy(o->secondary,"Settings");
    else if (s.state==DV_CONNECTED) {
        if (!d->vpn_link && s.trusted) strcpy(o->primary,"SSH peers");
        strcpy(o->secondary,"Disconnect");
    } else if (s.state==DV_RECONNECTING) strcpy(o->secondary,"Disconnect");
    const char *guidance=s.state==DV_DRAIN ? "Wait for shutdown." :
        s.state==DV_STORAGE ? "Storage was not verified. Use Settings to retry local Forget." :
        s.state==DV_REAUTH ? "Go to Settings to review enrollment. Forget the local identity first if it still exists." :
        stopped(s.state) && !s.trusted ? "Confirm UTC before connecting." :
        s.state==DV_OFF ? "Connect resumes a\nsaved identity.\n\nFirst time? Open\nSettings > Identity\nand choose Enroll." :
        s.state==DV_CONNECTED && d->vpn_link ? "One pinned SSH service is active or connecting." :
        s.state==DV_CONNECTED ? "Choose a saved numeric SSH peer." : "";
    snprintf(o->body,sizeof(o->body),"%s%s%s",d->view.error ? d->view.error : s.notice ? s.notice : "",
        (d->view.error || s.notice) && *guidance ? "\n" : "",guidance);
}

void desk_vpn_panel(desk_t *d,panel_t *o)
{
    const selection_t *v=&d->view;
    desk_vpn_status_t s=d->vpn->status();
    bool idle=stopped(s.state);
    bool valid=false;
    o->kind=PANEL_DETAIL;
    strcpy(o->heading,"Tailscale");
    switch (v->route) {
    case VPN_STATUS: status_panel(d,o,s); break;
    case VPN_SETTINGS:
        strcpy(o->subject,"VPN settings");
        strcpy(o->body,"Clock and local identity. SSH records are separate.");
        if (idle) { strcpy(o->primary,"Set UTC"); o->network_start=true; }
        if (idle || s.state==DV_STORAGE) strcpy(o->secondary,"Identity");
        break;
    case VPN_IDENTITY:
        strcpy(o->subject,"Local VPN identity");
        strcpy(o->body,"Enroll only if no saved VPN identity exists. Forget does not revoke the remote node.");
        if (idle || s.state==DV_STORAGE) strcpy(o->primary,"Forget");
        if (idle && s.trusted) strcpy(o->secondary,"Enroll");
        break;
    case VPN_DATE: case VPN_TIME:
        o->kind=PANEL_INPUT;
        strcpy(o->subject,v->route==VPN_DATE ? "UTC date" : "UTC time (24h)");
        strcpy(o->foot,v->error ? v->error : v->route==VPN_DATE ? "YYYY-MM-DD / 2025 through 2099" : "HH:MM:SS / from a trusted clock");
        break;
    case VPN_CLOCK_REVIEW:
        o->kind=PANEL_REVIEW;
        strcpy(o->subject,"Check UTC");
        snprintf(o->body,sizeof(o->body),"%04u-%02u-%02u %02u:%02u:%02u UTC\nCompare to your trusted clock before setting.",
            v->utc_year,v->utc_month,v->utc_day,(unsigned)(v->utc%86400)/3600,(unsigned)(v->utc%3600)/60,(unsigned)(v->utc%60));
        if (idle) strcpy(o->primary,"Set UTC");
        break;
    case VPN_ENROLL_REVIEW:
        o->kind=PANEL_REVIEW;
        strcpy(o->subject,"Review enrollment");
        strcpy(o->body,"Use a trusted phone.\nKeep the QR private.\nScan and verify:\nlogin.tailscale.com\nThen approve in\nyour browser.");
        if (idle && s.trusted) {
            o->network_start=true;
            strcpy(o->primary,"Start login");
        }
        break;
    case VPN_RESUME_REVIEW:
        o->kind=PANEL_REVIEW;
        strcpy(o->subject,"Resume saved identity");
        strcpy(o->body,"Resume takes over the saved identity. Only a clean stop after approval saves it again. No new login starts.");
        if (idle && s.trusted) {
            o->network_start=true;
            strcpy(o->primary,"Resume");
        }
        break;
    case VPN_FORGET_REVIEW:
        o->kind=PANEL_REVIEW;
        strcpy(o->subject,"Forget local identity?");
        strcpy(o->body,"Removes VPN identity only.\nSSH keys and hosts stay.\nAsk your admin to revoke the remote Tailscale node.");
        if (idle || s.state==DV_STORAGE) strcpy(o->primary,"Forget local");
        break;
    case VPN_PEER: case VPN_SERVICES:
        valid=!d->vpn_link && desk_vpn_valid(d,v->slot,&v->vpn);
        strcpy(o->subject,v->route==VPN_PEER ? "Review SSH peer" : "Choose a service");
        if (valid) {
            strcpy(o->destination,d->hosts[v->slot].label);
            if (v->route==VPN_PEER) {
                o->kind=PANEL_REVIEW;
                char pin[65];
                for (unsigned i=0;i<sizeof(v->host.pin);++i) snprintf(pin+2*i,3,"%02x",v->host.pin[i]);
                snprintf(o->body,sizeof(o->body),"Saved SSH slot %u\nTrusted SHA-256 pin:\n%s",v->slot+1,pin);
                strcpy(o->primary,"Use peer"); strcpy(o->secondary,"Next peer");
            } else {
                strcpy(o->body,"One service via pinned SSH.\nNo fallback to local Wi-Fi.");
                strcpy(o->primary,"Herdr"); strcpy(o->secondary,"Hermes");
            }
        } else {
            strcpy(o->body,v->vpn.peer.ticket ? "Peer or saved SSH record changed. Select again." :
                "No eligible peers. In Hosts, use Add SSH host to save an online numeric Tailscale IPv4 and verify its pin.");
            if (v->route==VPN_PEER && s.state==DV_CONNECTED && !d->vpn_link) strcpy(o->secondary,"Find peer");
        }
        break;
    default: break;
    }
}

bool desk_vpn_input(desk_t *d,const panel_input_t *in)
{
    selection_t *v=&d->view;
    if (v->route==HOST && in->key==PANEL_PRIMARY && desk_vpn_address(d->hosts[v->slot].meta.address)) {
        if (d->vpn) desk_vpn_status(d);
        return true;
    }
    if (v->route<VPN_STATUS) {
        if (v->vpn.peer.ticket && in->key==PANEL_BACK) {
            remote_clear(&v->policy,sizeof(v->policy));
            v->route=VPN_SERVICES;
            return true;
        }
        return false;
    }
    desk_vpn_status_t s=d->vpn->status();
    bool idle=stopped(s.state);
    bool first=in->key==PANEL_PRIMARY;
    v->error=NULL;
    if (in->key==PANEL_BACK) {
        switch (v->route) {
        case VPN_STATUS: desk_vpn_leave(d); v->route=LIST; break;
        case VPN_DATE: case VPN_IDENTITY: v->route=VPN_SETTINGS; break;
        case VPN_TIME: v->route=VPN_DATE; break;
        case VPN_CLOCK_REVIEW: v->route=VPN_TIME; break;
        case VPN_ENROLL_REVIEW: case VPN_FORGET_REVIEW: v->route=VPN_IDENTITY; break;
        case VPN_SERVICES: v->route=VPN_PEER; break;
        default: desk_vpn_status(d); break;
        }
        return true;
    }
    if (s.ticket!=d->vpn_frame_ticket) return true;
    if (in->key==PANEL_TEXT && idle) {
        if (v->route==VPN_DATE && date(v,in->text)) v->route=VPN_TIME;
        else if (v->route==VPN_TIME && time_of_day(v,in->text)) v->route=VPN_CLOCK_REVIEW;
        else v->error="Invalid UTC entry. Try again.";
        return true;
    }
    if (!first && in->key!=PANEL_SECONDARY) return true;
    switch (v->route) {
    case VPN_STATUS:
        if (s.clock!=DT_IDLE) {
            if (!first) {
                d->vpn->action(DV_CANCEL,0);
                v->route=VPN_DATE;
            } else if (s.clock==DT_REVIEW) d->vpn->action(DV_CONFIRM_TIME,0);
            else if (s.clock==DT_FAILED) d->vpn->action(DV_FETCH_TIME,0);
        } else if (first && pending(s.state)) d->vpn->action(DV_CANCEL,0);
        else if (!first && (s.state==DV_CONNECTED || s.state==DV_RECONNECTING)) {
            desk_drop_vpn(d,NULL);
            d->vpn->action(DV_DISCONNECT,0);
        } else if (first && idle && s.trusted) v->route=VPN_RESUME_REVIEW;
        else if (first && idle) d->vpn->action(DV_FETCH_TIME,0);
        else if (!first && (idle || s.state==DV_STORAGE)) v->route=VPN_SETTINGS;
        else if (first && s.state==DV_CONNECTED && s.trusted && !d->vpn_link) pick_peer(d,0);
        break;
    case VPN_SETTINGS:
        if (first && idle) {
            desk_vpn_status(d);
            d->vpn->action(DV_FETCH_TIME,0);
        }
        else if (!first && (idle || s.state==DV_STORAGE)) v->route=VPN_IDENTITY;
        break;
    case VPN_IDENTITY:
        if (first && (idle || s.state==DV_STORAGE)) v->route=VPN_FORGET_REVIEW;
        else if (!first && idle && s.trusted) v->route=VPN_ENROLL_REVIEW;
        break;
    case VPN_CLOCK_REVIEW:
        if (first && idle) { d->vpn->action(DV_SET_TIME,v->utc); desk_vpn_status(d); }
        break;
    case VPN_ENROLL_REVIEW: case VPN_RESUME_REVIEW:
        if (first && idle && s.trusted) {
            d->vpn->action(v->route==VPN_ENROLL_REVIEW ? DV_ENROLL : DV_RESUME,0);
            desk_vpn_status(d);
        }
        break;
    case VPN_FORGET_REVIEW:
        if (first && (idle || s.state==DV_STORAGE)) {
            desk_drop_vpn(d,NULL);
            d->vpn->action(DV_FORGET,0);
            desk_vpn_status(d);
        }
        break;
    case VPN_PEER:
        if (first && !d->vpn_link && desk_vpn_valid(d,v->slot,&v->vpn)) v->route=VPN_SERVICES;
        else if (!first && s.state==DV_CONNECTED && !d->vpn_link) pick_peer(d,v->vpn.peer.ticket ? v->slot+1 : 0);
        break;
    case VPN_SERVICES:
        if (!d->vpn_link && desk_vpn_valid(d,v->slot,&v->vpn)) {
            v->service=first ? CORE : HERMES;
            v->route=first ? CORE_ID : CONNECT;
        }
        break;
    default: break;
    }
    return true;
}
#endif
