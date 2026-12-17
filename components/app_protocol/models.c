// SPDX-License-Identifier: Apache-2.0
#include "hermes_internal.h"
#include <psa/crypto.h>
#include <stdlib.h>
#include <strings.h>

static bool alnum_ascii(char c)
{
    return (c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9');
}

static bool id(const char *s,size_t size,const char *punctuation)
{
    if (!s || !alnum_ascii(*s)) return false;
    for (size_t i=0;i<size;++i) {
        if (!s[i]) return true;
        if (!alnum_ascii(s[i]) && !strchr(punctuation,s[i])) return false;
    }
    return false;
}

const char *hm_billing_label(hm_billing_t billing)
{
    switch (billing) {
    case HM_BILL_API: return "API key (provider charges may apply)";
    case HM_BILL_CHATGPT: return "ChatGPT sign-in (Codex plan limits)";
    case HM_BILL_GROK: return "Grok sign-in (subscription limits)";
    case HM_BILL_NOUS: return "Nous subscription allowance";
    default: return "Billing mode unverified";
    }
}

const char *hm_model_label(hm_model_state_t state)
{
    switch (state) {
    case HM_MODEL_READY: return "Configured on this profile";
    case HM_MODEL_SIGN_IN: return "Sign in or set up on the computer";
    case HM_MODEL_LIMITED: return "Quota, cooldown or plan restriction";
    case HM_MODEL_AMBIGUOUS: return "Ambiguous route; cannot start";
    default: return "Authentication or billing unverified";
    }
}

typedef struct { const char *slug; hm_billing_t billing; unsigned rank; } provider_t;
// Only installed canonical slugs with a known, dedicated credential class.
// In particular, `openai` is NOT the API route and `gemini` is not OAuth.
static const provider_t routes[]={
    {"openai-api", HM_BILL_API, 0}, {"anthropic", HM_BILL_API, 1},
    {"gemini", HM_BILL_API, 2}, {"xai", HM_BILL_API, 3},
    {"openai-codex", HM_BILL_CHATGPT, 4}, {"xai-oauth", HM_BILL_GROK, 5},
    {"nous", HM_BILL_NOUS, 6}, {"deepseek", HM_BILL_API, 7},
    {"nvidia", HM_BILL_API, 7}, {"ai-gateway", HM_BILL_API, 7}
};
enum { OTHER_ROUTE=8, PROVIDER_LIMIT=96 };

static const provider_t *known(const char *slug)
{
    for (size_t i=0;i<sizeof(routes)/sizeof(routes[0]);++i)
        if (same_text(routes[i].slug,slug)) return &routes[i];
    return NULL;
}

static bool stamp_value(uint8_t *stamp,const char *value)
{
    size_t n;
    return psa_hash_compute(PSA_ALG_SHA_256,(const uint8_t *)value,strlen(value),stamp,32,&n)==PSA_SUCCESS && n==32;
}

static bool stamp_endpoint(uint8_t *stamp,const char *url)
{
    if (!hm_token(url,1025) || strncmp(url,"https://",8) || !alnum_ascii(url[8]) ||
        strpbrk(url+8,"@?# ")) return false;
    return stamp_value(stamp,url);
}

static hm_billing_t billing(const json_t *p,const char *slug,const provider_t *r,uint8_t *endpoint)
{
    const char *type=str(p,"auth_type"), *source=str(p,"source");
    const json_t *custom=field(p,"is_user_defined");
    if ((field(p,"auth_type") && !type) || (custom && !boolean(custom)) || is(field(p,"free_tier"),'t'))
        return HM_BILL_UNKNOWN;
    if (is(field(p,"is_user_defined"),'t')) {
        // Configured alone does not prove a credential. Do not infer API from a
        // reachable endpoint, a display label, or the default hint on skeletons.
        if (!strncmp(slug,"custom:",7) && id(slug+7,HM_PROVIDER_ID-7,"-_.") &&
            same_text(source,"user-config") && same_text(type,"api_key") &&
            !is(field(p,"native_catalog_empty"),'t') && stamp_endpoint(endpoint,str(p,"api_url"))) return HM_BILL_API;
        return HM_BILL_UNKNOWN;
    }
    if (!r || !(same_text(source,"built-in") || same_text(source,"hermes") || same_text(source,"canonical")))
        return HM_BILL_UNKNOWN;
    if (same_text(slug,"anthropic")) {
        // This one registry entry can supply Claude Code OAuth, even though its
        // registry auth_type is api_key. Never accept a generic hint alone.
        const char *env=str(p,"key_env");
        if (!same_text(type,"api_key") || !(same_text(env,"ANTHROPIC_API_KEY") || same_text(env,"ANTHROPIC_TOKEN")))
            return HM_BILL_UNKNOWN;
    }
    // These pools can also contain manually supplied API keys. The provider
    // name and an authenticated flag alone do not prove subscription billing.
    if ((r->billing==HM_BILL_CHATGPT || r->billing==HM_BILL_GROK) && !type) return HM_BILL_UNKNOWN;
    const char *expected=r->billing==HM_BILL_API ? "api_key" : r->billing==HM_BILL_NOUS ? "oauth_device_code" : "oauth_external";
    return !type || same_text(type,expected) ? r->billing : HM_BILL_UNKNOWN;
}

static bool percent(const json_t *v,double upper,double *out)
{
    if (!is(v,'#')) return false;
    char *end;
    double n=strtod(v->text,&end);
    if (end!=v->text+v->length || !(n>=0.0 && n<=upper)) return false;
    *out=n;
    return true;
}

static hm_model_state_t windows(const json_t *list)
{
    if (!is(list,'[')) return HM_MODEL_UNVERIFIED;
    EACH_VALUE(w,list) {
        double spent;
        if (!percent(field(w,"used_percent"),100.0,&spent)) return HM_MODEL_UNVERIFIED;
        // This projection may omit the model ID of a model-scoped window.
        // Do not select a potentially exhausted model when it cannot be mapped.
        if (spent>=100.0) return HM_MODEL_LIMITED;
    }
    return HM_MODEL_READY;
}

static hm_model_state_t usage(const json_t *v,uint8_t *stamp)
{
    if (!v) return HM_MODEL_READY; // Auth/config known, quota not guaranteed by this RPC.
    if (!is(v,'{')) return HM_MODEL_UNVERIFIED;
    const json_t *accounts=field(v,"accounts"), *gauges=field(v,"windows");
    if (!accounts) return windows(gauges);
    if (!is(accounts,'[') || accounts->width==1 || gauges) return HM_MODEL_UNVERIFIED;
    unsigned count=0;
    bool all_limited=true;
    EACH_VALUE(a,accounts) {
        ++count;
        const char *state=str(a,"state");
        hm_model_state_t window=windows(field(a,"windows"));
        bool limited=same_text(state,"limited") || window==HM_MODEL_LIMITED;
        all_limited &= limited;
        if (count==1 && a+a->width==accounts+accounts->width && !limited) {
            const char *identity=str(a,"id");
            return same_text(state,"ready") && hm_plain(identity,1025,false) && stamp_value(stamp,identity) ?
                   window : HM_MODEL_UNVERIFIED;
        }
    }
    // Account selection is not a native option. Don't choose from a pool
    // with a known mixture of account states or customer identities.
    return all_limited ? HM_MODEL_LIMITED : HM_MODEL_AMBIGUOUS;
}

static hm_model_state_t quota(const json_t *p,const char *model,hm_billing_t mode)
{
    const json_t *limit=field(p,"limit"), *blocked=field(p,"unavailable_models"), *plan=field(p,"plan_usage");
    if (limit && !is(limit,'n')) {
        const char *scope=str(limit,"scope");
        const json_t *models=field(limit,"models");
        if (same_text(scope,"account") || field(models,model)) return HM_MODEL_LIMITED;
        if (!same_text(scope,"models") || !is(models,'{')) return HM_MODEL_UNVERIFIED;
    }
    if (blocked && !is(blocked,'[')) return HM_MODEL_UNVERIFIED;
    if (has(blocked,model)) return HM_MODEL_LIMITED;
    if (mode!=HM_BILL_NOUS) return plan ? HM_MODEL_UNVERIFIED : HM_MODEL_READY;
    // The Nous slug also serves guest and credits routes. Only a proven
    // in-plan model with no automatic credit overage is labeled subscription.
    if (present(field(plan,"paused_reason"))) return HM_MODEL_LIMITED;
    const json_t *gauges=field(plan,"gauges");
    if (!same_text(str(plan,"kind"),"usage_window") || !is(gauges,'[') || gauges->width==1 ||
        !has(field(plan,"subscription_model_ids"),model)) return HM_MODEL_UNVERIFIED;
    // Validate the metadata, but subscription-billed models don't draw
    // on the usage allowances, even exhausted top-tier windows.
    EACH_VALUE(g,gauges) {
        double left;
        if (!percent(field(g,"left_fraction"),1.0,&left)) return HM_MODEL_UNVERIFIED;
    }
    return is(field(plan,"credits_pay"),'f') ? HM_MODEL_READY : HM_MODEL_UNVERIFIED;
}

static bool aliases(const json_t *provider,const char *slug)
{
    const json_t *list=field(provider,"aliases");
    if (is(list,'[')) EACH_VALUE(a,list) {
        const char *name=string(a);
        if (name && !strcasecmp(name,slug)) return true;
    }
    return false;
}

static bool ambiguous(const json_t *all,const json_t *row,const char *slug)
{
    EACH_VALUE(other,all) {
        if (other==row) continue;
        const char *peer=str(other,"slug");
        if (peer && (!strcasecmp(peer,slug) || aliases(other,slug) || aliases(row,peer))) return true;
    }
    return false;
}

static unsigned occurrences(const json_t *models,const char *model)
{
    unsigned n=0;
    EACH_VALUE(v,models) if (same_text(string(v),model) && ++n==2) break;
    return n;
}

static void models_for(hm_models_t *out,const json_t *all,const json_t *p,unsigned rank,bool ready)
{
    const char *slug=str(p,"slug");
    const provider_t *r=known(slug);
    if ((r ? r->rank : OTHER_ROUTE)!=rank) return;
    if (!id(slug,HM_PROVIDER_ID,"-_.:")) { out->partial=true; return; }
    const json_t *models=field(p,"models");
    hm_model_t row={0};
    strcpy(row.provider,slug);
    hm_billing_t mode=billing(p,slug,r,row.endpoint);
    hm_model_state_t base=ambiguous(all,p,slug) ? HM_MODEL_AMBIGUOUS :
        is(field(p,"authenticated"),'f') ? HM_MODEL_SIGN_IN :
        !is(field(p,"authenticated"),'t') || mode==HM_BILL_UNKNOWN ? HM_MODEL_UNVERIFIED : HM_MODEL_READY;
    if (base==HM_MODEL_READY) base=usage(field(p,"usage"),row.account);
    unsigned shown=0;
    EACH_VALUE(v,models) {
        ++shown;
        const char *model=string(v);
        if (!id(model,HM_MODEL_ID,"-_.:/@+")) { out->partial=true; continue; }
        row.state=base;
        if (row.state==HM_MODEL_READY) row.state=quota(p,model,mode);
        if (ready && row.state!=HM_MODEL_READY) continue;
        // Check the full wire row, including duplicates beyond the displayed cap.
        if (row.state==HM_MODEL_READY && occurrences(models,model)>1) row.state=HM_MODEL_AMBIGUOUS;
        if ((row.state==HM_MODEL_READY)!=ready) continue;
        if (out->count==HM_MODEL_CAPACITY) { out->partial=true; break; }
        strcpy(row.model,model);
        row.billing=row.state==HM_MODEL_UNVERIFIED ? HM_BILL_UNKNOWN : mode;
        out->rows[out->count++]=row;
    }
    uint64_t total;
    if (number(field(p,"total_models"),&total) && total>shown) out->partial=true;
    if (shown==0 && !ready) {
        row.state=base==HM_MODEL_READY ? HM_MODEL_UNVERIFIED : base;
        if (out->count<HM_MODEL_CAPACITY) out->rows[out->count++]=row;
        else out->partial=true;
    }
}

bool hm_parse_models(hm_models_t *out,const json_t *result)
{
    const json_t *list=field(result,"providers");
    if (!is(list,'[')) return false;
    unsigned count=0;
    EACH_VALUE(p,list) {
        if (!is(field(p,"models"),'[') || !str(p,"slug")) return false;
        if (++count>PROVIDER_LIMIT) { out->partial=true; return true; }
    }
    // Reserve the limited cache for actionable routes first, in priority
    // order. No fallthrough to a different provider on a refusal or failure.
    for (unsigned pass=0;pass<2;++pass)
        for (unsigned rank=0;rank<=OTHER_ROUTE;++rank)
            EACH_VALUE(p,list) models_for(out,list,p,rank,pass==0);
    return true;
}

bool hm_same_model(const hm_model_t *a,const hm_model_t *b)
{
    return a->state==HM_MODEL_READY && b->state==HM_MODEL_READY && a->billing==b->billing &&
        same_text(a->provider,b->provider) && same_text(a->model,b->model) &&
        !memcmp(a->endpoint,b->endpoint,sizeof(a->endpoint)) && !memcmp(a->account,b->account,sizeof(a->account));
}
