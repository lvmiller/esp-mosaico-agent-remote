// SPDX-License-Identifier: Apache-2.0
#include "desk_internal.h"
#include "codex_policy.h"
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char names[]="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
static const char hex[]="0123456789abcdef";

static void metadata(void *ctx,const app_vault_host_t *host,const char *private_key)
{
    (void)private_key;
    *(app_vault_host_t *)ctx=*host;
}

static bool username(const char *s)
{
    return *s && *s!='-' && strlen(s)<=20 && strspn(s,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.")==strlen(s);
}

static bool load(desk_t *d,unsigned slot)
{
    station_t *s=&d->hosts[slot];
    app_vault_host_t h={0};
    app_vault_result_t rc=app_vault_read(d->vault,slot,metadata,&h);
    if (rc!=APP_VAULT_OK && rc!=APP_VAULT_MISSING) return false;
    // A parked SSH session may only resume against its unchanged vault record.
    if (desk_connected(s)) {
        if (strcmp(h.address,s->meta.address) || strcmp(h.user,s->meta.user) || h.port!=s->meta.port ||
            memcmp(h.pin,s->meta.pin,sizeof(h.pin)) || strcmp(h.public_key,s->meta.public_key)) return false;
    }
    s->meta=h;
    if (h.port && app_vault_address_valid(h.address) && username(h.user)) {
        snprintf(s->label,sizeof(s->label),"%.20s@%.45s:%u",h.user,h.address,h.port);
    } else *s->label=0;
    return true;
}

bool desk_inventory(desk_t *d)
{
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) if (!load(d,i)) return false;
    return true;
}

static void save(desk_t *d)
{
    selection_t *v=&d->view;
    station_t *s=&d->hosts[v->slot];
    if (desk_connected(s)) return;
    if (v->route==ENROLL ? s->meta.port!=0 : !s->meta.port) return;
    app_vault_result_t rc;
    if (v->route==FORGET) rc=app_vault_forget(d->vault,v->slot);
    else {
        app_ssh_keypair_t pair={0};
        if (!app_ssh_generate(&pair)) {
            app_ssh_clear_keypair(&pair);
            desk_notice(d,"Could not generate a device key. No change.");
            return;
        }
        if (v->route==ROTATE) v->host=s->meta;
        strcpy(v->host.public_key,pair.public_key);
        if (!desk_permitted(d)) { app_ssh_clear_keypair(&pair); return; }
        rc=app_vault_put(d->vault,v->slot,&v->host,pair.private_key);
        app_ssh_clear_keypair(&pair);
    }
    desk_clear_checkpoint(s);
    remote_clear(s,sizeof(*s));
    if (rc!=APP_VAULT_OK || !load(d,v->slot)) {
        d->storage_fault=true;
        desk_notice(d,"Save not verified. Lock and reopen the vault before making changes.");
        return;
    }
    if (v->route==ENROLL && *v->policy.core) strcpy(s->scanned_core,v->policy.core);
    unsigned slot=v->slot;
    remote_clear(v,sizeof(*v));
    v->slot=slot;
    if (s->meta.port) v->route=KEY;
    else desk_notice(d,"Host forgotten. Revoke its old public key on the computer too.");
}

static bool pin_bytes(const char *text,uint8_t *out)
{
    if (strlen(text)!=64 || strspn(text,hex)!=64) return false;
    unsigned any=0;
    for (unsigned i=0;i<32;++i) {
        out[i]=(uint8_t)((strchr(hex,text[i*2])-hex)*16+(strchr(hex,text[i*2+1])-hex));
        any|=out[i];
    }
    return any!=0;
}

static bool enter(selection_t *v,const char *text)
{
    policy_t *p=&v->policy;
    size_t len=strlen(text);
    switch (v->route) {
    case ADDRESS:
        if (!app_vault_address_valid(text)) return false;
        strcpy(v->host.address,text); v->route=USERNAME; break;
    case USERNAME:
        if (!username(text)) return false;
        strcpy(v->host.user,text); v->route=PORT; break;
    case PORT: {
        if (len>5 || strspn(text,"0123456789")!=len) return false;
        unsigned port=len ? (unsigned)atoi(text) : 22;
        if (!port || port>65535) return false;
        v->host.port=(uint16_t)port; v->route=PIN; break;
    }
    case PIN:
        if (!pin_bytes(text,v->host.pin)) return false;
        v->route=ENROLL; break;
    case CORE_ID:
        if (!len || len>=sizeof(p->core)) return false;
        strcpy(p->core,text); v->route=CONNECT; break;
    case EXECUTABLE:
        if (!len) { v->route=TEMPLATE; break; }
        if (*text!='/' || strpbrk(text," \"'`$;|&")) return false;
        strcpy(p->path,text); v->route=AGENT; break;
    case AGENT:
        if (!len || len>=sizeof(p->app)) return false;
        strcpy(p->app,text); v->route=TEMPLATE; break;
    case TEMPLATE:
        if (len>=sizeof(p->name) || strspn(text,names)!=len) return false;
        strcpy(p->name,text); v->route=len ? COMMAND : CONNECT; break;
    case COMMAND:
        if (!len) return false;
        strcpy(p->command,text); v->route=CONNECT; break;
    case PROFILE:
        if (len>=sizeof(p->profile) || strpbrk(text,"\"\\")) return false;
        strcpy(p->profile,text); v->route=CONNECT; break;
    case WORKSPACE:
        if (!cx_workspace(text)) return false;
        strcpy(p->path,text); v->route=CONNECT; break;
    default: return false;
    }
    return true;
}

void desk_set_scanner(desk_t *d,const desk_scanner_t *scanner)
{
    d->scanner=scanner;
}

void desk_scan_start(desk_t *d)
{
    if (!d->scanner->begin()) {
        desk_notice(d,"Camera unavailable. Check the left slot or use Add SSH host.");
        return;
    }
    d->view.route=SCANNING;
    d->scan_deadline=d->now+45000;
}

void desk_scan_stop(desk_t *d)
{
    if (!d->scan_deadline) return;
    d->scanner->cancel();
    d->scan_deadline=0;
}

// MOSAICO1|host|port|user|pin|core. Use exactly the manual field validators;
// a code cannot choose a slot, replace a saved key or authorize any action.
static bool parse_code(selection_t *v,char *text)
{
    char *field[6]={text};
    for (unsigned i=1;i<6;++i) {
        char *sep=strchr(field[i-1],'|');
        if (!sep) return false;
        *sep=0;
        field[i]=sep+1;
    }
    const char *core=field[5];
    if (strcmp(field[0],"MOSAICO1") || !*field[2] || *field[2]=='0' ||
        (*core && (strlen(core)!=32 || strspn(core,hex)!=32))) return false;
    v->route=ADDRESS;
    if (!enter(v,field[1]) || !enter(v,field[3]) || !enter(v,field[2]) || !enter(v,field[4]))
        return false;
    strcpy(v->policy.core,core);
    return true;
}

// A bare name and that name with ".local" use the same mDNS question.
static bool same_endpoint(const app_vault_host_t *a,const app_vault_host_t *b)
{
    if (!a->port || a->port!=b->port) return false;
    if (!strcasecmp(a->address,b->address)) return true;
    const char *bare=a->address,*fqdn=b->address;
    if (strchr(bare,'.')) { bare=b->address; fqdn=a->address; }
    size_t n=strlen(bare);
    return !strchr(bare,'.') && !strncasecmp(bare,fqdn,n) && !strcasecmp(fqdn+n,".local");
}

static bool pin_accepted(desk_t *d)
{
    const app_vault_host_t *incoming=&d->view.host;
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
        const app_vault_host_t *h=&d->hosts[i].meta;
        if (same_endpoint(h,incoming) && memcmp(h->pin,incoming->pin,sizeof(h->pin))) {
            desk_notice(d,"Host pin changed. Pairing blocked.");
            return false;
        }
    }
    return true;
}

void desk_scan_step(desk_t *d)
{
    if (d->now>=d->scan_deadline) {
        desk_notice(d,"Scan timed out. Try again or use Add SSH host.");
        return;
    }
    char text[APP_SCAN_MAX+1]={0};
    app_scan_result_t state=d->scanner->poll(text);
    if (state==APP_SCAN_WAIT) return;
    desk_scan_stop(d);
    selection_t *v=&d->view;
    bool valid=state==APP_SCAN_FOUND && parse_code(v,text);
    remote_clear(text,sizeof(text));
    if (!valid) {
        desk_notice(d,state==APP_SCAN_UNAVAILABLE ? "Camera unavailable. Check the left slot or use Add SSH host." :
                    "Not a valid pairing code. Show one computer QR at a time.");
        return;
    }
    if (!pin_accepted(d)) return;
    v->slot=APP_VAULT_CAPACITY;
    for (unsigned i=0;i<APP_VAULT_CAPACITY;++i) {
        const app_vault_host_t *h=&d->hosts[i].meta;
        if (!h->port && v->slot==APP_VAULT_CAPACITY) v->slot=i;
        if (!same_endpoint(h,&v->host) || strcmp(h->user,v->host.user)) continue;
        if (!*v->policy.core) desk_notice(d,"Host already saved. Open it in Hosts.");
        else { v->slot=i; v->route=CORE_RESCAN; }
        return;
    }
    if (v->slot==APP_VAULT_CAPACITY) desk_notice(d,"No free host slots. No change.");
}

void desk_host_input(desk_t *d,const panel_input_t *in)
{
    selection_t *v=&d->view;
    station_t *s=&d->hosts[v->slot];
    bool first=in->key==PANEL_PRIMARY;
    v->error=NULL;
    if (in->key==PANEL_BACK) {
        desk_scan_stop(d);
        route_t to=v->route==KEY_QR ? KEY :
                   v->service==CODEX || v->route==HOST || v->route==SCANNING || v->route==CORE_RESCAN ||
                   (v->route>=ADDRESS && v->route<=ENROLL) ? LIST :
                   v->route==KEY || v->route==SERVICES ? HOST : v->route==MANAGE ? KEY :
                   v->route==ROTATE || v->route==FORGET ? MANAGE : SERVICES;
        unsigned slot=v->slot;
        remote_clear(v,sizeof(*v)); v->route=to; v->slot=slot;
    } else if (in->key==PANEL_TEXT) {
        if (!enter(v,in->text)) v->error="Invalid entry. Check and try again.";
        else if (v->route==ENROLL) pin_accepted(d);
    } else if (first || in->key==PANEL_SECONDARY) {
        switch (v->route) {
        case HOST: v->route=first ? SERVICES : KEY; break;
        case KEY: v->route=first ? KEY_QR : MANAGE; break;
        case CORE_RESCAN:
            strcpy(s->scanned_core,v->policy.core);
            remote_clear(&v->policy,sizeof(v->policy));
            v->route=HOST;
            break;
        case MANAGE: v->route=first ? ROTATE : FORGET; break;
        case ROTATE: case FORGET: case ENROLL: save(d); break;
        case SERVICES:
            remote_clear(&v->policy,sizeof(v->policy));
            v->service=first ? CORE : HERMES;
            v->route=s->links[v->service] ? DISCONNECT : first ? CORE_ID : CONNECT;
            break;
        case DISCONNECT:
            desk_disconnect(d,v->slot,v->service,NULL);
            v->route=v->service==CODEX ? LIST : SERVICES; break;
        case CONNECT:
            if (first) {
                desk_connect(d);
#ifdef AGENT_REMOTE_MICROLINK_LIVE
                if (v->vpn.peer.ticket) {
                    const char *error=s->links[v->service] ? NULL : s->status[v->service];
                    desk_vpn_status(d);
                    v->error=error;
                    break;
                }
#endif
                remote_clear(&v->policy,sizeof(v->policy));
                v->route=v->service==CODEX ? LIST : SERVICES;
            } else if (v->service==CORE) {
                *v->policy.path=*v->policy.app=*v->policy.name=*v->policy.command=0;
                v->route=EXECUTABLE;
            } else if (s->status[HERMES] && !strcmp(s->status[HERMES],"Gateway absent")) {
                v->policy.allow_start=!v->policy.allow_start;
            } else v->route=PROFILE;
            break;
        default: break;
        }
    }
}

static void key_panel(const app_vault_host_t *h,panel_t *o)
{
    char fingerprint[65];
    for (unsigned i=0;i<32;++i) snprintf(fingerprint+2*i,3,"%02x",h->pin[i]);
    snprintf(o->body,sizeof(o->body),"%s@%s:%u\nSSH host SHA-256:\n%s\n%s",h->user,h->address,h->port,fingerprint,
             o->kind==PANEL_REVIEW ? "Verify the entire pin independently. Generate and save a new device key?" : h->public_key);
}

void desk_host_panel(desk_t *d,panel_t *o)
{
    static const char *const prompts[][2]={
        [ADDRESS]={"Computer name or IP","Name, name.local or IPv4 on local Wi-Fi"},
        [USERNAME]={"SSH username","Dedicated account / 1-20 characters"},
        [PORT]={"SSH port","1-65535 / blank for 22"},
        [PIN]={"Trusted host SHA-256","64 lowercase hex digits / verify offline"},
        [CORE_ID]={"Trusted Core ID","Exact Core ID from the computer"},
        [EXECUTABLE]={"Direct agent path","No shell / blank for view only"},
        [AGENT]={"Reported agent app","Trusted status app / 1-47 characters"},
        [TEMPLATE]={"Trusted template","Exact name / blank to skip"},
        [COMMAND]={"Template command","Exact trusted command for comparison"},
        [PROFILE]={"New session profile","Exact profile / blank for no preset"},
        [WORKSPACE]={"Codex workspace","Absolute path to an isolated directory"}
    };
    selection_t *v=&d->view;
    station_t *s=&d->hosts[v->slot];
    policy_t *p=&v->policy;
    const char *service=v->service==CORE ? "Herdr" : v->service==CODEX ? "Codex" : "Hermes";
    o->kind=PANEL_DETAIL;
    strcpy(o->heading,"SSH host");
    strcpy(o->destination,s->label);
    switch (v->route) {
    case HOST: case SERVICES:
        strcpy(o->subject,v->route==HOST ? "Host settings" : "Choose a service");
        snprintf(o->body,sizeof(o->body),"%sHerdr: %s\nHermes: %s\nCodex: %s\nOpen Models for Codex.",
                 *s->label ? "" : "Unsupported address or login\n",
                 s->status[CORE] ? s->status[CORE] : "Offline",s->status[HERMES] ? s->status[HERMES] : "Offline",
                 s->status[CODEX] ? s->status[CODEX] : "Offline");
        if (v->route==HOST) {
            if (*s->label) strcpy(o->primary,"Services");
#ifdef AGENT_REMOTE_MICROLINK_LIVE
            if (desk_vpn_address(s->meta.address)) {
                if (d->vpn) strcpy(o->primary,"Tailscale");
                else *o->primary=0;
            }
#endif
            strcpy(o->secondary,"Public key");
        } else {
            strcpy(o->primary,"Herdr"); strcpy(o->secondary,"Hermes");
            strcpy(o->foot,"Select to connect or disconnect");
        }
        break;
    case KEY:
        strcpy(o->subject,"SSH public key"); key_panel(&s->meta,o);
        strcpy(o->foot,"Install public key on host manually");
        strcpy(o->primary,"Show QR"); strcpy(o->secondary,"Manage"); break;
    case KEY_QR:
        o->kind=PANEL_QR;
        strcpy(o->heading,"SSH public key");
        strcpy(o->body,s->meta.public_key);
        break;
    case SCANNING:
        o->kind=PANEL_SCAN;
        strcpy(o->heading,"Scan QR");
        strcpy(o->subject,"Starting left camera...");
        *o->destination=0;
        strcpy(o->body,"Point the left camera at the code on your trusted computer.\nKeep one code in view.");
        strcpy(o->foot,"Back stops the camera. No photos saved.");
        break;
    case MANAGE:
        strcpy(o->subject,"Device identity");
        if (desk_connected(s)) strcpy(o->body,"Disconnect all services before changing this host.");
        else {
            strcpy(o->body,"Rotate replaces this device key. Forget removes the local record. Neither revokes access on the host.");
            strcpy(o->primary,"Rotate"); strcpy(o->secondary,"Forget");
        }
        break;
    case FORGET: case ROTATE:
        o->kind=PANEL_REVIEW;
        strcpy(o->subject,"Change device key");
        strcpy(o->primary,v->route==FORGET ? "Forget" : "Rotate");
        snprintf(o->body,sizeof(o->body),"%s %s@%s:%u?\nThe old private key will be lost. Revoke its public key on the computer.",
                 o->primary,s->meta.user,s->meta.address,s->meta.port);
        break;
    case ENROLL: case CORE_RESCAN:
        o->kind=PANEL_REVIEW; strcpy(o->subject,"Check host pin");
        key_panel(&v->host,o);
        if (v->route==CORE_RESCAN) {
            char pin[65];
            for (unsigned i=0;i<32;++i) snprintf(pin+2*i,3,"%02x",s->meta.pin[i]);
            snprintf(o->body,sizeof(o->body),"%s\nSSH host SHA-256:\n%s\nKeep existing device key.",s->label,pin);
        }
        if (*p->core) {
            size_t used=strlen(o->body);
            snprintf(o->body+used,sizeof(o->body)-used,"\nHerdr Core ID for this unlock:\n%s",p->core);
        }
        strcpy(o->primary,v->route==ENROLL ? "Save key" : "Use Core ID"); break;
    case DISCONNECT:
        o->kind=PANEL_REVIEW; strcpy(o->subject,service);
        if (s->links[v->service] && s->links[v->service]->retained) {
            strcpy(o->primary,"Dismiss");
            snprintf(o->body,sizeof(o->body),"Clear the Codex result from %s on this device?",s->label);
            break;
        }
        strcpy(o->primary,"Disconnect");
        snprintf(o->body,sizeof(o->body),"Disconnect %s from %s? Remote jobs may continue.",service,s->label);
        break;
    case CONNECT:
        o->kind=PANEL_REVIEW; strcpy(o->subject,service);
        if (v->service==CORE) {
            snprintf(o->body,sizeof(o->body),"Connect Herdr on %s\nCore: %s\nReply and stop: %s\n%s\nTemplate: %s\n%s\nOnly trust a dedicated agent that cannot return to a shell.",
                     s->label,p->core,*p->path ? p->path : "Disabled",p->app,*p->name ? p->name : "Disabled",p->command);
            strcpy(o->primary,"Connect"); strcpy(o->secondary,"Set policy");
        } else if (v->service==CODEX) {
            snprintf(o->body,sizeof(o->body),"Connect Codex on\n%s\nRead account mode and available models. No prompt yet.\n"
                     "Approved workspace:\n%s\nUse an isolated directory and dedicated account. No secrets, hooks or external tools.",
                     s->label,p->path);
            strcpy(o->primary,"Connect");
        } else {
            snprintf(o->body,sizeof(o->body),"%s Hermes Gateway on %s. Read authorized profiles and session lists.\nNew CLI preset: %s%s",
                     p->allow_start ? "Start or attach to" : "Attach to",s->label,*p->profile ? p->profile : "None",
                     s->checkpoint ? "\nCheck prior delivery without resending." : "");
            strcpy(o->primary,p->allow_start ? "Start/attach" : "Attach");
            strcpy(o->secondary,s->status[HERMES] && !strcmp(s->status[HERMES],"Gateway absent") ?
                   (p->allow_start ? "Attach only" : "Allow start") : "Set preset");
        }
        strcpy(o->foot,"Uses saved Wi-Fi and pinned SSH");
#ifdef AGENT_REMOTE_MICROLINK_LIVE
        if (v->vpn.peer.ticket) {
            strcpy(o->foot,"Tailscale / pinned SSH");
            if (!desk_vpn_valid(d,v->slot,&v->vpn) || d->vpn_link || desk_connected(s)) {
                *o->primary=*o->secondary=0;
                strcpy(o->foot,"Peer or saved SSH record changed");
            }
        } else if (desk_vpn_address(s->meta.address)) {
            *o->primary=0;
            strcpy(o->foot,"Use Hosts / Tailscale for this address");
        }
#endif
        break;
    default:
        o->kind=PANEL_INPUT;
        strcpy(o->subject,prompts[v->route][0]);
        if (v->route==CORE_ID) strcpy(o->body,s->scanned_core);
        strcpy(o->foot,v->error ? v->error : prompts[v->route][1]);
        break;
    }
}
