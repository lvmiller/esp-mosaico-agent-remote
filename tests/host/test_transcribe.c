// SPDX-License-Identifier: Apache-2.0
#include "transcribe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"transcribe:%d: %s\n",__LINE__,#x); exit(1); } } while (0)

// Scripted SSH boundary; the production state machine still owns all framing,
// partial progress, validation, deadlines and decisions to open/close streams.
static const char hello[] = "{\"type\":\"hello\",\"protocol\":1,\"endpoint\":{\"runtime_protocol\":1,"
    "\"instance_id\":\"gw\",\"profile_id\":\"/lab\",\"api_origin\":\"http://127.0.0.1:4321\",\"authority_epoch\":4}}\n";
static const char mint[] = "{\"id\":1,\"purpose\":\"native-http\",\"profile\":\"review\"}\n";
static const char ticket[] = "{\"id\":1,\"ok\":true,\"ticket\":\"http-only\",\"expires_in\":30}\n";
static const char request_start[] = "POST /api/audio/transcribe?profile=review HTTP/1.1\r\n";
static const char draft[] = "{\"ok\":true,\"transcript\":\"Approve once\",\"provider\":\"fixture\"}";

struct app_ssh_client { unsigned unused; };
struct app_ssh_stream {
    app_ssh_receive_fn receive;
    void *context;
    size_t written, received;
    bool live, prioritized;
};
static app_ssh_client_t client;
static app_ssh_stream_t cmd, tcp;
static unsigned execs, forwards;
static char wire[642048], http[5000];
static size_t expected_upload, write_limit, reply_chunk;
static bool reject_early, no_reply, broken;
static const char *hello_reply, *ticket_reply;

app_ssh_stream_t *app_ssh_exec(app_ssh_client_t *c, app_ssh_command_t command, uint32_t timeout,
                               app_ssh_receive_fn receive, void *context)
{
    CHECK(c==&client && command==APP_SSH_TICKETS && timeout && !cmd.live);
    ++execs;
    cmd=(app_ssh_stream_t){.receive=receive,.context=context,.live=true};
    return &cmd;
}
app_ssh_stream_t *app_ssh_forward(app_ssh_client_t *c, const char *loopback, uint16_t port, uint32_t timeout,
                                  app_ssh_receive_fn receive, void *context)
{
    CHECK(c==&client && !strcmp(loopback,"127.0.0.1") && port==4321 && timeout && !tcp.live);
    ++forwards;
    tcp=(app_ssh_stream_t){.receive=receive,.context=context,.live=true};
    return &tcp;
}
void app_ssh_prioritize_reads(app_ssh_stream_t *s) { s->prioritized=true; }
void app_ssh_stream_free(app_ssh_stream_t *s) { if(s) s->live=false; }
app_ssh_result_t app_ssh_pump(app_ssh_stream_t *s, const void *input, size_t size, bool finish, size_t *written)
{
    CHECK(s->live && s->prioritized && !finish);
    *written=0;
    if (broken) return APP_SSH_ERROR;
    bool command=s==&cmd;
    size_t hello_len=strlen(hello_reply);
    const char *response=NULL;
    if (command && s->received<hello_len) response=hello_reply+s->received;
    else if (command && s->written==sizeof(mint)-1 && s->received-hello_len<strlen(ticket_reply))
        response=ticket_reply+(s->received-hello_len);
    else if (!command && !no_reply && (reject_early ? strstr(wire,"\r\n\r\n")!=NULL : s->written>=expected_upload) &&
             s->received<strlen(http)) response=http+s->received;
    if (response) {
        size_t n=strlen(response);
        if (n>reply_chunk) n=reply_chunk;
        s->receive(s->context,false,(const uint8_t *)response,n);
        s->received+=n;
        return APP_SSH_AGAIN;
    }
    if (size) {
        size_t n=size>write_limit ? write_limit : size;
        if (command) {
            CHECK(s->written+n<sizeof(mint) && !memcmp(input,mint+s->written,n));
        } else {
            CHECK(s->written+n<sizeof(wire));
            memcpy(wire+s->written,input,n);
            wire[s->written+n]=0;
            const char *body=strstr(wire,"\r\n\r\n");
            const char *length=strstr(wire,"Content-Length: ");
            if (body && length) expected_upload=(size_t)(body+4-wire)+strtoul(length+16,NULL,10);
        }
        *written=n;
        s->written+=n;
    }
    return APP_SSH_AGAIN;
}

static const gateway_auth_t auth = {.scope={.instance="gw",.primary="/lab",.epoch=4},
    .authority="127.0.0.1:4321",.loopback="127.0.0.1",.port=4321,.native_http=true};
static const hm_profile_t profile = {.name="review",.id="/lab/profiles/review",.epoch=6,.status=HM_AVAILABLE};
// Canonical 15-second PCM header, then synthetic PCM. The full-size upload
// requires ~157 4-KiB writes, not one small write for each base64 quantum.
static uint8_t wav[480044] = {0x52,0x49,0x46,0x46,0x24,0x53,0x07,0x00,0x57,0x41,0x56,0x45,
    0x66,0x6d,0x74,0x20,0x10,0,0,0,1,0,1,0,0x80,0x3e,0,0,0,0x7d,0,0,2,0,16,0,
    0x64,0x61,0x74,0x61,0,0x53,7,0,0x7f,0xff,0xa4,
    [3069]='A','B','C','D','E','F'};
static void response(int code, const char *extra, const char *body)
{
    CHECK(snprintf(http,sizeof(http),"HTTP/1.1 %d Fixture\r\nContent-Type: application/json\r\n"
                   "Content-Length: %zu\r\n%s\r\n%s",code,strlen(body),extra,body)<(int)sizeof(http));
}
static stt_job_t *begin(void)
{
    CHECK(!cmd.live && !tcp.live);
    cmd=(app_ssh_stream_t){0};
    tcp=(app_ssh_stream_t){0};
    execs=forwards=0;
    write_limit=4096;
    reply_chunk=13;
    expected_upload=SIZE_MAX;
    wire[0]=0;
    reject_early=no_reply=broken=false;
    hello_reply=hello;
    ticket_reply=ticket;
    response(200,"",draft);
    stt_job_t *j=stt_new(&auth,&profile,wav,sizeof(wav),0);
    CHECK(j);
    return j;
}
static unsigned turns;
static stt_status_t run(stt_job_t *j, stt_result_t *out)
{
    stt_status_t result=STT_BUSY;
    for(turns=0; result==STT_BUSY && turns<6000; ++turns)
        result=stt_step(j,&client,20u*turns,out);
    CHECK(result!=STT_BUSY);
    stt_free(j);
    CHECK(!cmd.live && !tcp.live);
    return result;
}

int main(void)
{
    stt_result_t out;
    stt_job_t *j=begin();
    CHECK(run(j,&out)==STT_OK && !strcmp(out.text,"Approve once") && !strcmp(out.provider,"fixture"));
    CHECK(turns<220 && execs==1 && forwards==1 && !strncmp(wire,request_start,strlen(request_start)));
    CHECK(strstr(wire,"\r\nX-Hermes-Gateway-Ticket: http-only\r\n") && !strstr(wire,"Origin:"));
    const char *body=strstr(wire,"\r\n\r\n");
    const char prefix[]="{\"mime_type\":\"audio/wav\",\"data_url\":\"data:audio/wav;base64,UklGRiRTBwBXQVZF";
    CHECK(body && !strncmp(body+4,prefix,sizeof(prefix)-1));
    CHECK(strlen(body+4)==640121 && !strcmp(wire+strlen(wire)-6,"AAA=\"}"));
    const char *base64=strstr(body,";base64,")+8;
    CHECK(!strncmp(base64+4092,"QUJDREVG",8));
    j=begin(); write_limit=911; reply_chunk=1;
    CHECK(run(j,&out)==STT_OK && !strcmp(out.text,"Approve once"));

    const struct { int code; const char *extra, *body; stt_status_t want; } cases[] = {
        {200,"","{\"ok\":true,\"transcript\":\"\",\"provider\":null}",STT_SILENT},
        {200,"","{\"ok\":true,\"transcript\":\"\\u00e9\",\"provider\":\"fixture\"}",STT_INVALID},
        {200,"","{\"ok\":true,\"transcript\":\"answer\\nnext\",\"provider\":\"fixture\"}",STT_INVALID},
        {200,"","{\"ok\":false,\"transcript\":\"hello\",\"provider\":\"fixture\"}",STT_INVALID},
        {200,"","{\"ok\":true,\"error\":{},\"transcript\":\"hello\",\"provider\":\"fixture\"}",STT_INVALID},
        {200,"","{\"ok\":true,\"transcript\":\"hello\",\"provider\":null}",STT_INVALID},
        {200,"Transfer-Encoding: chunked\r\n",draft,STT_INVALID},
        {200,"Content-Length: 31\r\n",draft,STT_INVALID},
        {307,"Location: http://127.0.0.1:9/\r\n","",STT_INVALID},
    };
    for (size_t i=0;i<sizeof(cases)/sizeof(*cases);++i) {
        j=begin(); response(cases[i].code,cases[i].extra,cases[i].body);
        CHECK(run(j,&out)==cases[i].want && !*out.text && !*out.provider && execs==1 && forwards==1);
    }
    char long_text[256], json[384];
    memset(long_text,'x',129); long_text[129]=0;
    snprintf(json,sizeof(json),"{\"ok\":true,\"transcript\":\"%s\",\"provider\":\"fixture\"}",long_text);
    j=begin(); response(200,"",json);
    CHECK(run(j,&out)==STT_INVALID && !*out.text);
    long_text[128]=0;
    snprintf(json,sizeof(json),"{\"ok\":true,\"transcript\":\"%s\",\"provider\":\"fixture\"}",long_text);
    j=begin(); response(200,"",json);
    CHECK(run(j,&out)==STT_OK && !strcmp(out.text,long_text));

    j=begin(); reject_early=true; response(403,"","");
    CHECK(run(j,&out)==STT_DENIED && tcp.written<8192 && forwards==1 && execs==1);
    j=begin(); ticket_reply="{\"id\":1,\"ok\":false,\"error\":{\"code\":\"profile_not_served\"}}\n";
    CHECK(run(j,&out)==STT_DENIED && !forwards && execs==1);
    j=begin(); ticket_reply="{\"id\":1,\"ok\":true,\"ticket\":\"fixture\",\"expires_in\":30,"
                            "\"error\":{\"code\":\"profile_not_served\"}}\n";
    CHECK(run(j,&out)==STT_DENIED && !forwards && !*out.text);
    j=begin(); ticket_reply="{\"id\":1,\"ok\":true,\"ticket\":\"expired\",\"expires_in\":0}\n";
    CHECK(run(j,&out)==STT_EXPIRED && !forwards && execs==1);
    j=begin(); ticket_reply="{\"id\":1,\"ok\":true,\"ticket\":\"expiring\",\"expires_in\":1}\n";
    for (unsigned i=0;i<40 && cmd.received!=strlen(hello_reply)+strlen(ticket_reply);++i)
        CHECK(stt_step(j,&client,i*20u,&out)==STT_BUSY);
    CHECK(cmd.received==strlen(hello_reply)+strlen(ticket_reply) && !forwards);
    CHECK(stt_step(j,&client,2000,&out)==STT_EXPIRED && !forwards);
    stt_free(j);
    j=begin(); ticket_reply="{\"id\":1,\"ok\":true,\"ticket\":\"expires-mid-upload\",\"expires_in\":1}\n";
    CHECK(run(j,&out)==STT_EXPIRED && tcp.written>4096 && tcp.written<expected_upload);
    j=begin(); ticket_reply="{\"id\":1,\"ok\":true,\"ticket\":\"bad\\r\\nX:\",\"expires_in\":30}\n";
    CHECK(run(j,&out)==STT_INVALID && !forwards);
    j=begin(); hello_reply="{\"type\":\"hello\",\"protocol\":1,\"endpoint\":{\"runtime_protocol\":1,"
        "\"instance_id\":\"other\",\"profile_id\":\"/lab\",\"api_origin\":\"http://127.0.0.1:4321\",\"authority_epoch\":4}}\n";
    CHECK(run(j,&out)==STT_LOST && !forwards && !cmd.written);
    j=begin(); broken=true;
    CHECK(run(j,&out)==STT_LOST && !forwards && execs==1);
    j=begin(); no_reply=true;
    CHECK(run(j,&out)==STT_TIMEOUT && forwards==1 && execs==1);

    j=begin();
    for(unsigned i=0; i<200 && tcp.written==0; ++i) CHECK(stt_step(j,&client,i*20u,&out)==STT_BUSY);
    CHECK(tcp.live && tcp.written>0 && tcp.written<expected_upload);
    hm_profile_t changed=profile;
    strcpy(changed.id,"/other");
    CHECK(!stt_matches(j,&changed));
    stt_free(j);
    CHECK(!cmd.live && !tcp.live);
    changed=profile;
    strcpy(changed.name,"a&profile=default");
    CHECK(!stt_new(&auth,&changed,wav,sizeof(wav),0));
    strcpy(changed.name,"-not-a-profile");
    CHECK(!stt_new(&auth,&changed,wav,sizeof(wav),0));
    gateway_auth_t unsupported=auth;
    unsupported.native_http=false;
    CHECK(!stt_new(&unsupported,&profile,wav,sizeof(wav),0));
    CHECK(!stt_new(&auth,&profile,wav,sizeof(wav)-2,0));
    puts("Dictation: bounded streaming, single-use scope, refusal, expiry, timeout, cancellation and reviewed text passed");
}
