// SPDX-License-Identifier: Apache-2.0
#include "gateway_auth.h"
#include <string.h>

static bool eq(const char *s, const char *v) { return s && !strcmp(s,v); }
static bool one(const json_t *v) { uint64_t n; return number(v,&n) && n == 1; }

void gateway_auth_init(gateway_auth_t *a, bool start, uint64_t now)
{
    memset(a,0,sizeof(*a));
    a->start=start;
    a->since=now;
    a->state=GW_PROBE;
    a->command=APP_SSH_PROBE;
}

static gateway_status_t refusal(const char *code)
{
    if (eq(code,"absent")) return GW_ABSENT;
    if (eq(code,"starting") || eq(code,"draining")) return GW_BUSY;
    if (eq(code,"incompatible") || eq(code,"unsupported_purpose")) return GW_INCOMPATIBLE;
    if (eq(code,"conflict")) return GW_REPLACED;
    return GW_DENIED;
}

static bool endpoint(gateway_auth_t *a, const json_t *e, const char *url)
{
    const char *origin=string(field(e,"api_origin")), *id=string(field(e,"instance_id"));
    const char *profile=string(field(e,"profile_id"));
    if (!one(field(e,"runtime_protocol")) || !number(field(e,"authority_epoch"),&a->scope.epoch) ||
        !id || !*id || strlen(id)>=sizeof(a->scope.instance) || !profile || !*profile ||
        strlen(profile)>=sizeof(a->scope.primary) || !origin || strncmp(origin,"http://",7) ||
        !url || strncmp(url,"ws://",5)) return false;
    const char *host=origin+7;
    size_t n=strlen(host);
    if (n>=sizeof(a->authority) || strncmp(url+5,host,n) || strcmp(url+5+n,"/api/ws")) return false;
    const char *p;
    if (!strncmp(host,"127.0.0.1:",10)) { a->loopback="127.0.0.1"; p=host+10; }
    else if (!strncmp(host,"[::1]:",6)) { a->loopback="::1"; p=host+6; }
    else return false;
    if (!*p || *p=='0') return false;
    unsigned port=0;
    while (*p) {
        if (*p<'0' || *p>'9') return false;
        port=10*port+(unsigned)(*p++-'0');
        if (port>UINT16_MAX) return false;
    }
    a->port=(uint16_t)port;
    strcpy(a->authority,host);
    strcpy(a->scope.instance,id);
    strcpy(a->scope.primary,profile);
    return true;
}

bool gateway_ticket_valid(const char *s)
{
    return s && *s && strlen(s)<sizeof(((gateway_auth_t *)0)->ticket) &&
        !s[strspn(s,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")];
}

static bool ticket(gateway_auth_t *a, const char *s)
{
    if (!gateway_ticket_valid(s)) return false;
    strcpy(a->ticket,s);
    return true;
}

gateway_status_t gateway_auth_serve(const gateway_auth_t *a, const json_t *r)
{
    if (field(r,"error")) return refusal(string(field(field(r,"error"),"code")));
    const json_t *e=field(r,"endpoint");
    if (!eq(string(field(r,"type")),"hello") || !one(field(r,"protocol")) || !one(field(e,"runtime_protocol")))
        return GW_INCOMPATIBLE;
    const char *origin=string(field(e,"api_origin"));
    uint64_t epoch;
    if (!eq(string(field(e,"instance_id")),a->scope.instance) || !eq(string(field(e,"profile_id")),a->scope.primary) ||
        !number(field(e,"authority_epoch"),&epoch) || epoch!=a->scope.epoch || !origin ||
        strncmp(origin,"http://",7) || !eq(origin+7,a->authority)) return GW_REPLACED;
    return GW_SERVE;
}

static gateway_status_t advance(gateway_auth_t *a, const json_t *r, uint64_t now)
{
    const json_t *e=field(r,"endpoint");
    if (field(r,"error")) return refusal(string(field(field(r,"error"),"code")));
    switch (a->state) {
    case GW_PROBE: {
        const json_t *purposes=field(r,"purposes"), *service=field(r,"windows_service_session");
        if (!one(field(r,"protocol")) || !is(purposes,'[') || (service && !is(service,'t') && !is(service,'f')))
            return GW_INCOMPATIBLE;
        EACH_VALUE(v,purposes) {
            if (!string(v)) return GW_INCOMPATIBLE;
            if (eq(string(v),"interactive")) a->scope.interactive=true;
            if (eq(string(v),"native-http")) a->native_http=true;
        }
        a->command=a->start && !is(service,'t') ? APP_SSH_ATTACH_START : APP_SSH_ATTACH;
        return GW_ATTACH;
    }
    case GW_ATTACH: {
        const char *state=string(field(r,"state"));
        if (!eq(state,"ready")) return refusal(state);
        if (!eq(string(field(r,"protocol")),"hermes-gateway-v1") || !endpoint(a,e,string(field(r,"url"))))
            return GW_INCOMPATIBLE;
        if (!a->scope.interactive && !ticket(a,string(field(r,"ticket")))) return GW_INCOMPATIBLE;
        a->expires=now+30000;
        a->command=APP_SSH_TICKETS;
        return GW_SERVE;
    }
    case GW_SERVE: {
        gateway_status_t found=gateway_auth_serve(a,r);
        if (found!=GW_SERVE) return found;
        if (a->scope.interactive) return GW_MINT;
        return now<a->expires ? GW_DIAL : GW_EXPIRED;
    }
    case GW_MINT: {
        uint64_t seconds;
        if (!one(field(r,"id")) || !is(field(r,"ok"),'t')) return GW_DENIED;
        if (!number(field(r,"expires_in"),&seconds) || !seconds || seconds>300) return GW_EXPIRED;
        a->expires=a->since+seconds*1000; // start at request time, not after network delay
        if (now>=a->expires) return GW_EXPIRED;
        return ticket(a,string(field(r,"ticket"))) ? GW_DIAL : GW_INCOMPATIBLE;
    }
    default: return GW_INCOMPATIBLE;
    }
}

gateway_status_t gateway_auth_line(gateway_auth_t *a, char *line, uint64_t now)
{
    if (a->state>=GW_DIAL) return a->state;
    a->state=json_parse_line(line,a->tokens,512) ? advance(a,a->tokens,now) : GW_INCOMPATIBLE;
    if (a->state>GW_DIAL) remote_clear(a->ticket,sizeof(a->ticket));
    a->since=now;
    return a->state;
}
