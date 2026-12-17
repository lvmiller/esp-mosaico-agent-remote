// SPDX-License-Identifier: Apache-2.0
#include "transcribe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char json_prefix[]="{\"mime_type\":\"audio/wav\",\"data_url\":\"data:audio/wav;base64,";
static const char json_suffix[]="\"}";

enum { WAV_HEADER=44, PCM_BYTES_PER_SECOND=32000, MIN_PCM=PCM_BYTES_PER_SECOND*3/10,
    MAX_PCM=PCM_BYTES_PER_SECOND*15, IO_BYTES=4096, JOB_MS=90000 };
typedef enum { HELLO, MINT, HTTP } phase_t;
typedef enum { HEADER, PREFIX, AUDIO, SUFFIX, WRITTEN } part_t;

struct stt_job {
    const gateway_auth_t *auth;
    app_ssh_stream_t *channel;
    const uint8_t *wav;
    size_t bytes, encoded, used, sent, pending, body, content_length;
    uint64_t began, last, mint_at, ttl, profile_epoch;
    phase_t phase;
    part_t part;
    bool line_ready, invalid;
    char profile[65], profile_id[513];
    char tx[IO_BYTES], rx[IO_BYTES+1];
};

bool stt_profile_valid(const hm_profile_t *profile)
{
    if (!profile || profile->status!=HM_AVAILABLE || !profile->id[0]) return false;
    const char *name=profile->name;
    // 'current' is an implicit home selector, not an explicit profile route.
    return *name && *name!='-' && *name!='_' && strcmp(name,"current") &&
        !name[strspn(name,"abcdefghijklmnopqrstuvwxyz0123456789-_")];
}

bool stt_matches(const stt_job_t *j, const hm_profile_t *p)
{
    return stt_profile_valid(p) && j->profile_epoch==p->epoch &&
        !strcmp(j->profile,p->name) && !strcmp(j->profile_id,p->id);
}

static uint32_t le32(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}

static bool canonical_wav(const uint8_t *wav, size_t bytes)
{
    static const uint8_t format[]={ 'W','A','V','E','f','m','t',' ',16,0,0,0,1,0,1,0,
        0x80,0x3e,0,0,0,0x7d,0,0,2,0,16,0,'d','a','t','a' };
    return wav && bytes>=WAV_HEADER+MIN_PCM && bytes<=WAV_HEADER+MAX_PCM && !(bytes&1) &&
        !memcmp(wav,"RIFF",4) && le32(wav+4)==bytes-8 && !memcmp(wav+8,format,sizeof(format)) &&
        le32(wav+40)==bytes-WAV_HEADER;
}

stt_job_t *stt_new(const gateway_auth_t *auth, const hm_profile_t *p,
                   const uint8_t *wav, size_t bytes, uint64_t now)
{
    if (!auth->native_http || !stt_profile_valid(p) || !canonical_wav(wav,bytes)) return NULL;
    stt_job_t *j=calloc(1,sizeof(*j));
    if (j) {
        j->auth=auth;
        j->wav=wav;
        j->bytes=bytes;
        j->began=j->last=now;
        j->profile_epoch=p->epoch;
        strcpy(j->profile,p->name);
        strcpy(j->profile_id,p->id);
    }
    return j;
}

void stt_free(stt_job_t *j)
{
    if (!j) return;
    app_ssh_stream_free(j->channel);
    remote_clear(j,sizeof(*j));
    free(j);
}

static void receive(void *ctx, bool diagnostic, const uint8_t *p, size_t n)
{
    stt_job_t *j=ctx;
    if (diagnostic || j->invalid) return;
    if (n>IO_BYTES-j->used || memchr(p,0,n)) { j->invalid=true; return; }
    if (j->phase!=HTTP) {
        const uint8_t *lf=memchr(p,'\n',n);
        if ((lf && lf!=p+n-1) || j->line_ready || (j->phase==MINT && j->sent!=j->pending)) {
            j->invalid=true;
            return;
        }
        if (lf) { --n; j->line_ready=true; }
    }
    memcpy(j->rx+j->used,p,n);
    j->used+=n;
    j->rx[j->used]=0;
}

static stt_status_t stream_status(app_ssh_result_t rc)
{
    if (rc==APP_SSH_AGAIN) return STT_BUSY;
    if (rc==APP_SSH_DENIED) return STT_DENIED;
    if (rc==APP_SSH_TIMEOUT) return STT_TIMEOUT;
    return STT_LOST;
}

static stt_status_t auth_reply(stt_job_t *j, const json_t *reply, uint64_t now)
{
    int n;
    if (j->phase==HELLO) {
        gateway_status_t status=gateway_auth_serve(j->auth,reply);
        if (status!=GW_SERVE) return status==GW_DENIED ? STT_DENIED :
            status==GW_INCOMPATIBLE ? STT_INVALID : STT_LOST;
        n=snprintf(j->tx,sizeof(j->tx),"{\"id\":1,\"purpose\":\"native-http\",\"profile\":\"%s\"}\n",j->profile);
        j->phase=MINT;
    } else {
        uint64_t id, seconds;
        if (!number(field(reply,"id"),&id) || id!=1) return STT_INVALID;
        const json_t *ok=field(reply,"ok");
        if (is(ok,'f') || field(reply,"error")) return STT_DENIED;
        if (!is(ok,'t') || !number(field(reply,"expires_in"),&seconds) || seconds>300) return STT_INVALID;
        if (!seconds || now-j->mint_at>=seconds*1000) return STT_EXPIRED;
        j->ttl=seconds*1000;
        const char *ticket=string(field(reply,"ticket"));
        if (!gateway_ticket_valid(ticket)) return STT_INVALID;
        size_t length=sizeof(json_prefix)-1+4*((j->bytes+2)/3)+sizeof(json_suffix)-1;
        n=snprintf(j->tx,sizeof(j->tx),"POST /api/audio/transcribe?profile=%s HTTP/1.1\r\n"
                   "Host: %s\r\nX-Hermes-Gateway-Ticket: %s\r\nContent-Type: application/json\r\n"
                   "Content-Length: %zu\r\nConnection: close\r\n\r\n",j->profile,j->auth->authority,ticket,length);
        app_ssh_stream_free(j->channel);
        j->channel=NULL;
        j->phase=HTTP;
    }
    if (n<=0 || (size_t)n>=sizeof(j->tx)) return STT_INVALID;
    j->sent=0;
    j->pending=(size_t)n;
    return STT_BUSY;
}

static stt_status_t authorize(stt_job_t *j, app_ssh_client_t *client, uint64_t now)
{
    if (!j->channel) {
        j->channel=app_ssh_exec(client,APP_SSH_TICKETS,JOB_MS,receive,j);
        if (!j->channel) return STT_LOST;
        app_ssh_prioritize_reads(j->channel);
    }
    size_t wrote=0;
    app_ssh_result_t rc=app_ssh_pump(j->channel,j->tx+j->sent,j->pending-j->sent,false,&wrote);
    if (wrote && !j->sent) j->mint_at=now;
    j->sent+=wrote;
    if (j->invalid) return STT_INVALID;
    if (rc!=APP_SSH_AGAIN && rc!=APP_SSH_EOF && rc!=APP_SSH_READ_EOF) return stream_status(rc);
    if (!j->line_ready) return stream_status(rc);
    json_t tokens[128];
    stt_status_t status=json_parse_line(j->rx,tokens,sizeof(tokens)/sizeof(*tokens)) ?
        auth_reply(j,tokens,now) : STT_INVALID;
    remote_clear(tokens,sizeof(tokens));
    remote_clear(j->rx,j->used);
    j->used=0;
    j->line_ready=false;
    // A closing command may provide its final ticket, but not just its hello.
    return rc!=APP_SSH_AGAIN && j->phase==MINT && status==STT_BUSY ? STT_LOST : status;
}

static size_t encode(stt_job_t *j)
{
    static const char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const uint8_t *p=j->wav+j->encoded;
    size_t left=j->bytes-j->encoded;
    size_t take=sizeof(j->tx)/4*3;
    if (take>left) take=left;
    j->encoded+=take;
    size_t n=0;
    while (take>=3) {
        j->tx[n++]=alphabet[p[0]>>2];
        j->tx[n++]=alphabet[((p[0]&3)<<4)|(p[1]>>4)];
        j->tx[n++]=alphabet[((p[1]&15)<<2)|(p[2]>>6)];
        j->tx[n++]=alphabet[p[2]&63];
        p+=3;
        take-=3;
    }
    if (take) {
        unsigned b=take==2 ? p[1] : 0;
        j->tx[n++]=alphabet[p[0]>>2];
        j->tx[n++]=alphabet[((p[0]&3)<<4)|(b>>4)];
        j->tx[n++]=take==2 ? alphabet[(b&15)<<2] : '=';
        j->tx[n++]='=';
    }
    return n;
}

static void stage(stt_job_t *j)
{
    if (j->pending) return;
    switch (j->part) {
    case PREFIX:
        j->pending=sizeof(json_prefix)-1;
        memcpy(j->tx,json_prefix,j->pending);
        break;
    case AUDIO: j->pending=encode(j); break;
    case SUFFIX:
        j->pending=sizeof(json_suffix)-1;
        memcpy(j->tx,json_suffix,j->pending);
        break;
    case HEADER: case WRITTEN: break;
    }
}

static bool ascii_text(const char *s, size_t cap)
{
    if (!s || strlen(s)>=cap) return false;
    for (;*s;++s) if ((unsigned char)*s<32 || (unsigned char)*s>=127) return false;
    return true;
}

static stt_status_t parse_result(char *body, stt_result_t *out)
{
    json_t t[32];
    stt_status_t status=STT_INVALID;
    if (json_parse_line(body,t,sizeof(t)/sizeof(*t)) && !field(t,"error") && is(field(t,"ok"),'t')) {
        const char *text=string(field(t,"transcript"));
        const json_t *value=field(t,"provider");
        const char *provider=string(value);
        bool provided=ascii_text(provider,sizeof(out->provider)) && provider[strspn(provider," ")];
        if (ascii_text(text,sizeof(out->text))) {
            if (!text[strspn(text," ")]) {
                if (provided || is(value,'n')) status=STT_SILENT;
            } else if (provided) {
                strcpy(out->text,text);
                strcpy(out->provider,provider);
                status=STT_OK;
            }
        }
    }
    remote_clear(t,sizeof(t));
    return status;
}

static bool same_header(const char *a, const char *b)
{
    for (;*a && *b;++a,++b) {
        unsigned char c=(unsigned char)*a;
        if (c>='A' && c<='Z') c+=(unsigned char)('a'-'A');
        if (c!=(unsigned char)*b) return false;
    }
    return !*a && !*b;
}

static bool decimal_length(const char *value, size_t *length)
{
    if (!*value) return false;
    size_t n=0;
    for (;*value;++value) {
        if (*value<'0' || *value>'9') return false;
        n=n*10+(size_t)(*value-'0');
        if (n>IO_BYTES) return false;
    }
    *length=n;
    return n!=0;
}

static stt_status_t parse_header(stt_job_t *j)
{
    char *line=strstr(j->rx,"\r\n");
    if (!line) return STT_BUSY;
    if (line-j->rx<12 || strncmp(j->rx,"HTTP/1.",7) ||
        (j->rx[7]!='0' && j->rx[7]!='1') || j->rx[8]!=' ' ||
        (line-j->rx>12 && j->rx[12]!=' ')) return STT_INVALID;
    for (unsigned i=9;i<12;++i) if (j->rx[i]<'0' || j->rx[i]>'9') return STT_INVALID;
    for (const char *p=j->rx+12;p<line;++p)
        if ((unsigned char)*p<32 || (unsigned char)*p>=127) return STT_INVALID;
    unsigned code=(unsigned)(j->rx[9]-'0')*100+(unsigned)(j->rx[10]-'0')*10+(unsigned)(j->rx[11]-'0');
    // Stop even on a partial denial response. 401 cannot distinguish server
    // rejection from expiry; only a locally proven TTL breach is EXPIRED.
    if (code==401 || code==403) return STT_DENIED;
    if (code==408 || code==504) return STT_TIMEOUT;
    if (code!=200 || j->part!=WRITTEN) return STT_INVALID;
    char *end=strstr(line,"\r\n\r\n");
    if (!end) return STT_BUSY;
    j->body=(size_t)(end+4-j->rx);
    bool json=false;
    for (char *header=line+2; header<end; ) {
        char *next=strstr(header,"\r\n");
        *next=0;
        char *value=strchr(header,':');
        if (!value || value==header) return STT_INVALID;
        *value++=0;
        for (const char *p=header;*p;++p)
            if (!((*p>='A' && *p<='Z') || (*p>='a' && *p<='z') ||
                  (*p>='0' && *p<='9') || *p=='-')) return STT_INVALID;
        value+=strspn(value," \t");
        char *tail=next;
        while (tail>value && (tail[-1]==' ' || tail[-1]=='\t')) *--tail=0;
        for (const char *p=value;*p;++p)
            if ((unsigned char)*p<32 || (unsigned char)*p>=127) return STT_INVALID;
        if (same_header(header,"content-type")) {
            if (json || (!same_header(value,"application/json") &&
                         !same_header(value,"application/json; charset=utf-8"))) return STT_INVALID;
            json=true;
        } else if (same_header(header,"content-length")) {
            if (j->content_length || !decimal_length(value,&j->content_length)) return STT_INVALID;
        } else if (same_header(header,"transfer-encoding") || same_header(header,"content-encoding")) {
            return STT_INVALID;
        }
        header=next+2;
    }
    return json && j->content_length && j->content_length<=IO_BYTES-j->body ? STT_BUSY : STT_INVALID;
}

static stt_status_t exchange(stt_job_t *j, app_ssh_client_t *client, uint64_t now, stt_result_t *out)
{
    // Don't keep disclosing audio on a stalled upload past the grant's TTL.
    // Once the entire request is written, inference may outlive that grant.
    if (j->part!=WRITTEN && now-j->mint_at>=j->ttl) return STT_EXPIRED;
    if (!j->channel) {
        j->channel=app_ssh_forward(client,j->auth->loopback,j->auth->port,JOB_MS,receive,j);
        if (!j->channel) return STT_LOST;
        app_ssh_prioritize_reads(j->channel);
    }
    // Do not send more audio after observing even the beginning of a response.
    if (!j->used) stage(j);
    size_t wrote=0, remaining=j->used ? 0 : j->pending-j->sent;
    app_ssh_result_t rc=app_ssh_pump(j->channel,j->tx+j->sent,remaining,false,&wrote);
    j->sent+=wrote;
    if (wrote && j->sent==j->pending) {
        remote_clear(j->tx,j->pending);
        j->sent=j->pending=0;
        if (j->part!=AUDIO || j->encoded==j->bytes) ++j->part;
    }
    if (j->invalid) return STT_INVALID;
    if (!j->body && j->used) {
        stt_status_t status=parse_header(j);
        if (status!=STT_BUSY) return status;
    }
    if (j->body && j->used-j->body>=j->content_length) {
        return j->used-j->body==j->content_length ? parse_result(j->rx+j->body,out) : STT_INVALID;
    }
    return stream_status(rc);
}

stt_status_t stt_step(stt_job_t *j, app_ssh_client_t *client, uint64_t now, stt_result_t *out)
{
    remote_clear(out,sizeof(*out));
    if (now<j->last) return STT_LOST;
    if (now-j->began>=JOB_MS) return STT_TIMEOUT;
    j->last=now;
    return j->phase==HTTP ? exchange(j,client,now,out) : authorize(j,client,now);
}
