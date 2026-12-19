// SPDX-License-Identifier: Apache-2.0
#include "desk_vpn.h"
#include "vault_storage.h"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"desk VPN %d: %s\n",__LINE__,#x); exit(1); } } while (0)
static desk_t *desk;
static app_vault_t *vault;
static desk_vpn_status_t status;
static unsigned actions[DV_FORGET+1], opens, steps, closes, lan;
static bool online, loan, drop_peer_during_step;
static app_ssh_client_t *borrowed;
static uint8_t node;
static uint64_t now=100;
static int64_t utc;
static app_ssh_result_t result;

static desk_vpn_status_t get_status(void) { return status; }
static bool wifi(void) { ++lan; return true; }
static desk_net_t local(const char *address) { (void)address; ++lan; return DESK_LOCAL; }
static unsigned lookups;
static desk_net_t resolve(const char *name,uint32_t *ticket,char ip[16])
{
    CHECK(!*ticket && !strcmp(name,"test.local"));
    ++lookups;
    strcpy(ip,"100.64.0.1");
    return DESK_LOCAL;
}
static void cancel_resolve(uint32_t ticket) { CHECK(!ticket); }
static const desk_network_t net={.start=wifi,.stop=wifi,.local=local,.resolve=resolve,.cancel_resolve=cancel_resolve};
static void action(desk_vpn_action_t which,int64_t time)
{
    ++actions[which];
    switch (which) {
    case DV_SET_TIME: utc=time; status.trusted=true; break;
    case DV_FETCH_TIME: status.clock=DT_FETCHING; break;
    case DV_CONFIRM_TIME: status.clock=DT_IDLE; status.trusted=true; break;
    case DV_ENROLL: case DV_RESUME:
        ++status.ticket; status.state=DV_WIFI; break;
    case DV_CANCEL: case DV_DISCONNECT: case DV_FORGET:
        CHECK(!loan);
        status.state=DV_OFF;
        status.clock=DT_IDLE;
        status.qr_id=status.qr_deadline=0;
        break;
    }
}
static bool peer(uint32_t ip,desk_vpn_peer_t *out)
{
    if (!online || ip!=UINT32_C(0x64400001)) return false;
    *out=(desk_vpn_peer_t){.ip=ip,.ticket=status.ticket,.key={node}};
    return true;
}
static void allocate_client(void *context,const app_vault_host_t *host,const char *key)
{
    (void)context;
    // Allocate an idle client for the loan; the synthetic port never dials.
    borrowed=app_ssh_start(host->address,host->port,host->user,host->pin,key,1000);
    CHECK(borrowed);
}
static bool open_route(const desk_vpn_peer_t *p,unsigned slot,const app_vault_host_t *h)
{
    CHECK(!loan && slot==0 && p->ticket==status.ticket && p->ip==UINT32_C(0x64400001));
    CHECK(p->key[0]==node && h->port==2222 && h->pin[0]==42 && !strcmp(h->user,"fixture"));
    CHECK(app_vault_read(vault,slot,allocate_client,NULL)==APP_VAULT_OK);
    loan=true;
    ++opens;
    return true;
}
static app_ssh_result_t step_route(app_ssh_client_t **ssh)
{
    CHECK(loan);
    *ssh=result==APP_SSH_READY ? borrowed : NULL;
    ++steps;
    if (drop_peer_during_step) { online=false; drop_peer_during_step=false; }
    return result;
}
static void close_route(void)
{
    CHECK(loan);
    app_ssh_free(borrowed);
    borrowed=NULL;
    loan=false;
    ++closes;
}
static const desk_vpn_port_t port={get_status,action,peer,open_route,step_route,close_route};
static void check_host(void *context,const app_vault_host_t *host,const char *key)
{
    (void)context; (void)key;
    CHECK(host->pin[0]==42 && !strcmp(host->address,"100.64.0.1"));
}
static const panel_t *screen(void) { return desk_panel(desk); }
static panel_input_t input(panel_key_t key,unsigned value)
{
    return (panel_input_t){.epoch=screen()->epoch,.token=screen()->token,.key=key,.value=value};
}
static void press(panel_key_t key,unsigned value,const char *text)
{
    panel_input_t in=input(key,value);
    if (text) strcpy(in.text,text);
    desk_step(desk,++now,&in);
}
#define tap(k) press(PANEL_##k,0,NULL)
#define text(s) press(PANEL_TEXT,0,s)
#define tab(t) press(PANEL_TAB,REMOTE_##t,NULL)
#define row(i) press(PANEL_SELECT,(i),NULL)
static void poll(void) { now+=200; desk_step(desk,now,NULL); }
static void hosts(void)
{
    tab(HOSTS);
    CHECK(screen()->kind==PANEL_LIST && screen()->rows[0].id.host==0 && strstr(screen()->rows[0].title,"Tailscale"));
    row(0);
}
static void key_named(const char *label)
{
    if (!strcmp(screen()->primary,label)) tap(PRIMARY);
    else { CHECK(!strcmp(screen()->secondary,label)); tap(SECONDARY); }
}
static void save_host(unsigned slot,const char *address,uint8_t pin)
{
    app_ssh_keypair_t pair={0};
    CHECK(app_ssh_generate(&pair));
    app_vault_host_t h={.user="fixture",.port=2222,.pin={pin}};
    strcpy(h.address,address);
    strcpy(h.public_key,pair.public_key);
    CHECK(app_vault_put(vault,slot,&h,pair.private_key)==APP_VAULT_OK);
    app_ssh_clear_keypair(&pair);
}

static void time_and_login(void)
{
    hosts();
    CHECK(!strcmp(screen()->primary,"Set UTC") && screen()->network_start);
    key_named("Settings"); key_named("Identity");
    CHECK(!*screen()->secondary);
    tap(BACK); tap(BACK);
    CHECK(!actions[DV_RESUME] && !actions[DV_ENROLL]);
    tap(PRIMARY);
    CHECK(!strcmp(screen()->secondary,"Manual") && !*screen()->primary);
    panel_input_t stale=input(PANEL_PRIMARY,0);
    status.clock=DT_REVIEW;
    status.suggestion=INT64_C(1835481599);
    desk_step(desk,++now,&stale);
    CHECK(!actions[DV_CONFIRM_TIME] && !actions[DV_SET_TIME] && !status.trusted);
    CHECK(strstr(screen()->body,"2028-02-29") && strstr(screen()->body,"23:59:59"));
    ++status.suggestion; poll();
    CHECK(strstr(screen()->body,"2028-03-01") && strstr(screen()->body,"00:00:00"));
    // The worker can publish another second before the UI posts the displayed tap.
    panel_input_t displayed=input(PANEL_PRIMARY,0);
    ++status.suggestion; poll();
    desk_step(desk,++now,&displayed);
    CHECK(status.trusted && actions[DV_CONFIRM_TIME]==1 && !actions[DV_ENROLL] && !actions[DV_RESUME]);
    key_named("Settings"); key_named("Set UTC");
    CHECK(status.clock==DT_FETCHING && screen()->network_pending);
    status.clock=DT_REVIEW;
    poll();
    desk_step(desk,++now,&displayed); // A different review cannot reuse the older tap.
    CHECK(status.clock==DT_REVIEW && actions[DV_CONFIRM_TIME]==1);
    tap(BACK);
    CHECK(status.clock==DT_IDLE && status.trusted);
    hosts(); key_named("Settings"); key_named("Set UTC");
    tab(HOME);
    CHECK(status.clock==DT_IDLE);
    hosts(); key_named("Settings"); key_named("Set UTC");
    status.clock=DT_FAILED; poll();
    key_named("Retry");
    CHECK(status.clock==DT_FETCHING);
    key_named("Manual");
    CHECK(status.clock==DT_IDLE && screen()->kind==PANEL_INPUT);
    unsigned prior_cancel=actions[DV_CANCEL];
    text("2025-02-29");
    CHECK(screen()->kind==PANEL_INPUT && strstr(screen()->foot,"Invalid"));
    text("2028-02-29");
    text("24:00:00");
    CHECK(screen()->kind==PANEL_INPUT && strstr(screen()->foot,"Invalid"));
    text("23:59:59");
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,"2028-02-29") && strstr(screen()->body,"23:59:59"));
    CHECK(!actions[DV_SET_TIME]);
    tap(PRIMARY);
    CHECK(utc==INT64_C(1835481599) && actions[DV_SET_TIME]==1);
    key_named("Settings"); key_named("Identity"); key_named("Enroll");
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,"login.tailscale.com") && !actions[DV_ENROLL]);
    tap(BACK);
    CHECK(!actions[DV_ENROLL]);
    key_named("Enroll");
    key_named("Start login");
    CHECK(actions[DV_ENROLL]==1 && !*screen()->secondary);
    status.state=DV_LOGIN;
    status.qr_id=7;
    status.qr_deadline=now+4000;
    poll();
    CHECK(desk_panel(desk)->kind==PANEL_LOGIN_QR && screen()->qr_id==7 && screen()->qr_deadline==status.qr_deadline);
    CHECK(!strstr(screen()->body,"http") && !strstr(screen()->subject,"http") && !strstr(screen()->destination,"http"));
    // Back will also be stale against the replacement frame, but still dismisses the displayed login.
    ++status.qr_id;
    tap(BACK);
    CHECK(actions[DV_CANCEL]==prior_cancel+1 && screen()->kind!=PANEL_LOGIN_QR && !screen()->qr_id);
    hosts();
    key_named("Connect");
    CHECK(screen()->kind==PANEL_REVIEW && screen()->network_start && !actions[DV_RESUME]);
    key_named("Resume");
    CHECK(actions[DV_RESUME]==1);
    CHECK(screen()->network_pending && !strcmp(screen()->primary,"Cancel"));
    tab(HOME);
    CHECK(actions[DV_CANCEL]==prior_cancel+2 && screen()->kind==PANEL_LIST && !screen()->qr_id);
    hosts();
    key_named("Settings"); key_named("Identity"); key_named("Enroll"); key_named("Start login");
    status.state=DV_LOGIN;
    status.qr_id=10;
    status.qr_deadline=now+2000;
    poll();
    CHECK(screen()->kind==PANEL_LOGIN_QR);
    tab(HOME);
    CHECK(actions[DV_CANCEL]==prior_cancel+3 && !screen()->qr_id && screen()->kind==PANEL_LIST);
    hosts();
    key_named("Settings"); key_named("Identity"); key_named("Forget");
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,"SSH") && !actions[DV_FORGET]);
    key_named("Forget local");
    CHECK(actions[DV_FORGET]==1 && app_vault_read(vault,0,check_host,NULL)==APP_VAULT_OK);
}

static void choose_herdr(void)
{
    key_named("Use peer");
    key_named("Herdr");
    CHECK(screen()->kind==PANEL_INPUT && strstr(screen()->subject,"Core ID"));
    text("synthetic-core");
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->body,"synthetic-core"));
}
static void choose_hermes(void)
{
    key_named("SSH peers"); key_named("Use peer"); key_named("Hermes");
}
static void routes(void)
{
    status.state=DV_CONNECTED;
    ++status.ticket;
    hosts();
    key_named("SSH peers");
    CHECK(!*screen()->primary && !opens);
    online=true;
    key_named("Find peer");
    choose_herdr();
    panel_input_t stale=input(PANEL_PRIMARY,0);
    ++node;
    desk_step(desk,++now,&stale);
    CHECK(!opens);
    hosts(); key_named("SSH peers"); choose_herdr();
    key_named("Connect");
    CHECK(opens==1 && !lan);
    poll(); CHECK(steps==1 && !closes);
    status.state=DV_RECONNECTING;
    poll(); CHECK(steps==1 && closes==1);
    status.state=DV_CONNECTED;
    poll(); CHECK(opens==1 && !lan);

    hosts(); choose_hermes();
    CHECK(screen()->kind==PANEL_REVIEW && strstr(screen()->subject,"Hermes"));
    key_named("Attach");
    CHECK(opens==2);
    result=APP_SSH_PIN_MISMATCH;
    poll(); CHECK(closes==2 && !lan);
    result=APP_SSH_AGAIN;

    hosts(); choose_hermes(); key_named("Attach");
    CHECK(opens==3);
    key_named("Disconnect");
    CHECK(closes==3 && actions[DV_DISCONNECT]==1);

    status.state=DV_CONNECTED;
    hosts(); choose_hermes(); key_named("Attach");
    CHECK(opens==4);
    result=APP_SSH_READY;
    poll(); CHECK(closes==3 && screen()->online==1);
    drop_peer_during_step=true;
    unsigned authenticated_steps=steps;
    poll(); CHECK(steps==authenticated_steps+1 && closes==4 && !lan && !screen()->online);
    online=true;
    result=APP_SSH_AGAIN;

    hosts(); choose_hermes(); key_named("Attach");
    CHECK(opens==5);
    desk_idle(desk);
    CHECK(closes==5 && !screen() && !lan);
    CHECK(desk_resume(desk,vault,2,now));

    hosts(); choose_hermes();
    CHECK(app_vault_forget(vault,0)==APP_VAULT_OK);
    save_host(0,"100.64.0.1",43);
    tap(PRIMARY);
    CHECK(opens==5 && closes==5 && !lan);
}

int main(void)
{
    char pass[]="synthetic desk VPN";
    CHECK(app_ssh_init());
    CHECK(app_vault_open(&vault,test_store(),true,pass,strlen(pass))==APP_VAULT_OK);
    save_host(0,"100.64.0.1",42);
    desk=desk_new(vault,&net,1,now);
    CHECK(desk);
    desk_set_vpn(desk,&port);
    result=APP_SSH_AGAIN;
    node=1;
    time_and_login();
    routes();
    tab(HOSTS);
    row(1); // The saved overlay host still offers SSH key management, not a LAN route.
    CHECK(!strcmp(screen()->secondary,"Public key") && !strcmp(screen()->primary,"Tailscale"));
    tap(PRIMARY);
    CHECK(!lan);
    desk_idle(desk);
    // Even at capacity, two saved matches must not select the first slot.
    for (unsigned i=1;i<APP_VAULT_CAPACITY;++i) save_host(i,"100.64.0.1",42);
    CHECK(desk_resume(desk,vault,3,now));
    hosts();
    key_named("SSH peers");
    CHECK(!*screen()->primary && *screen()->secondary);
    tap(SECONDARY);
    CHECK(!*screen()->primary && opens==5 && !lan);

    // A successful LAN lookup must not let an overlay address reach SSH.
    desk_idle(desk);
    save_host(0,"test.local",43);
    CHECK(desk_resume(desk,vault,4,now));
    tab(HOSTS); row(1); tap(PRIMARY); tap(PRIMARY); text("local"); tap(PRIMARY);
    poll(); poll();
    CHECK(lookups==1 && lan==2 && opens==5 && !screen()->online);
    CHECK(strstr(screen()->body,"numeric Tailscale"));
    desk_free(desk);
    app_vault_close(&vault);
    CHECK(closes==opens && !loan);
    return 0;
}
