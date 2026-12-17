// SPDX-License-Identifier: Apache-2.0
#include "gateway.h"
#include <psa/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"Hermes SSH %d: %s\n",__LINE__,#x); exit(1); } } while (0)
static uint64_t now(void)
{
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC,&t));
    return (uint64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static remote_state_t ui;
static const uint8_t wav[32044]={ 'R','I','F','F',0x24,0x7d,0,0,'W','A','V','E',
    'f','m','t',' ',16,0,0,0,1,0,1,0,0x80,0x3e,0,0,0,0x7d,0,0,2,0,16,0,
    'd','a','t','a',0,0x7d,0,0, 1,2,3,4, [32042]=0x7f,0x80 };
int main(int argc,char **argv)
{
    CHECK(argc==3 && strlen(argv[2])==64 && psa_crypto_init()==PSA_SUCCESS && app_ssh_init());
    uint8_t pin[32];
    for (unsigned i=0;i<sizeof(pin);++i) CHECK(sscanf(argv[2]+2*i,"%2hhx",&pin[i])==1);
    app_ssh_keypair_t key={0};
    CHECK(app_ssh_generate(&key));
    puts(key.public_key);
    fflush(stdout);
    CHECK(getchar()=='+');
    app_ssh_client_t *client=app_ssh_start("127.0.0.1",atoi(argv[1]),"tester",pin,key.private_key,5000);
    app_ssh_clear_keypair(&key);
    CHECK(client);
    const struct timespec delay={.tv_nsec=1000000};
    app_ssh_result_t rc;
    while ((rc=app_ssh_connect_step(client))==APP_SSH_AGAIN) nanosleep(&delay,NULL);
    CHECK(rc==APP_SSH_READY);
    CHECK(remote_apply(&ui,&(remote_event_t){.kind=REMOTE_UNLOCK,.now=now()}));
    hm_config_t cfg={.host=10,.connection=1,.label="Fixture",.owner=&ui};
    for (;cfg.connection<=2;++cfg.connection) {
        gateway_t *link=gateway_open(client,&cfg,false,now());
        CHECK(link);
        uint64_t end=now()+7000;
        gateway_status_t state=GW_PROBE;
        do {
            state=gateway_step(link,now());
            if (state>GW_CONNECTED || (state==GW_CONNECTED && hm_idle(gateway_sessions(link)))) break;
            nanosleep(&delay,NULL);
        } while (now()<end);
        if (cfg.connection==1) CHECK(state==GW_DENIED && !gateway_sessions(link));
        else {
            if (state!=GW_CONNECTED) fprintf(stderr,"Gateway state: %d\n",state);
            hermes_t *h=gateway_sessions(link);
            CHECK(hm_idle(h) && hm_profile_count(h)==1 && hm_profile(h,0)->status==HM_AVAILABLE);
            const hermes_catalog_t *cat=hm_catalog(h,0);
            CHECK(hermes_catalog_count(cat)==36 && !hermes_catalog_find(cat,"not-offered"));
            for (unsigned i=0;i<36;++i) {
                char id[24];
                snprintf(id,sizeof(id),"case-%02u",i);
                const hermes_row_t *row=hermes_catalog_find(cat,id);
                CHECK(row && row->stored);
            }
            CHECK(gateway_can_transcribe(link,0) && !gateway_can_transcribe(link,1));
            CHECK(gateway_transcribe(link,0,wav,sizeof(wav),now()));
            CHECK(!gateway_transcribe(link,0,wav,sizeof(wav),now()));
            stt_status_t stt;
            stt_result_t result;
            end=now()+4000;
            do {
                uint64_t tick=now();
                CHECK(gateway_step(link,tick)==GW_CONNECTED);
                stt=gateway_transcribe_step(link,tick,&result);
                if (stt!=STT_BUSY) break;
                nanosleep(&delay,NULL);
            } while (now()<end);
            CHECK(stt==STT_OK && !strcmp(result.text,"Review sample draft") && !strcmp(result.provider,"fixture"));
            CHECK(hm_idle(gateway_sessions(link)));
            gateway_transcribe_cancel(link);
            CHECK(remote_apply(&ui,&(remote_event_t){.kind=REMOTE_LOCK}));
            CHECK(!gateway_can_transcribe(link,0) && !gateway_transcribe(link,0,wav,sizeof(wav),now()));
            CHECK(gateway_step(link,now())==GW_LOST && !gateway_sessions(link));
        }
        gateway_close(link);
    }
    app_ssh_free(client);
    puts("SSH: refusal, fresh dial, 36 authorized sessions, concurrent profile-scoped dictation and lock cleanup passed");
}
