// SPDX-License-Identifier: Apache-2.0
#include "wifi_dns.h"
#include <string.h>

enum { HEADER=12, MAX_NAME=255, A=1, IN=1, CNAME=5 };
typedef struct {
    uint8_t bytes[MAX_NAME]; // Expanded wire format retains label boundaries.
    size_t size;
} dns_name_t;

bool wifi_peer_allowed(uint32_t station,uint32_t mask,uint32_t peer)
{
#ifdef AGENT_REMOTE_MICROLINK
    // A Wi-Fi lease overlapping the overlay must never authorize a LAN dial.
    if ((peer & 0xffc00000u) == 0x64400000u) return false;
#endif
    uint32_t first=peer>>24, hosts=~mask;
    return mask && !(hosts&(hosts+1)) && first>0 && first!=127 && first<224 &&
           peer!=station && !((station^peer)&mask) && (peer&hosts) && (peer|mask)!=UINT32_MAX;
}

static uint8_t lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

static size_t encode(uint8_t *out,const char *text)
{
    size_t used=0;
    while (*text) {
        size_t len=strcspn(text,".");
        if (!len || len>63 || used+len+2>MAX_NAME) return 0;
        out[used++]=len;
        for (size_t i=0;i<len;++i) out[used++]=lower(text[i]);
        text+=len;
        if (*text && !*++text) return 0;
    }
    out[used++]=0;
    return used;
}

size_t wifi_dns_query(uint8_t packet[WIFI_DNS_PACKET],uint16_t id,const char *name,bool recurse)
{
    memset(packet,0,HEADER);
    packet[0]=id>>8;
    packet[1]=id;
    packet[2]=recurse;
    packet[5]=1;
    size_t n=encode(packet+HEADER,name);
    if (!n) return 0;
    memcpy(packet+HEADER+n,(uint8_t[]){0,A,0,IN},4);
    return HEADER+n+4;
}

static uint16_t word(const uint8_t *p)
{
    return (uint16_t)p[0]<<8 | p[1];
}

static bool read_name(const uint8_t *p,size_t len,size_t *at,dns_name_t *out)
{
    size_t pos=*at, used=0;
    unsigned jumps=0;
    while (pos<len) {
        size_t n=p[pos++];
        if ((n & 0xc0)==0xc0) {
            if (pos>=len || jumps==16) return false;
            size_t target=(n & 0x3f)<<8 | p[pos];
            if (target<HEADER || target>=pos-1) return false;
            if (!jumps++) *at=pos+1;
            pos=target;
            continue;
        }
        if (n>63 || n>len-pos || used+n>=MAX_NAME) return false;
        out->bytes[used++]=n;
        if (!n) {
            if (!jumps) *at=pos;
            out->size=used;
            return true;
        }
        while (n--) out->bytes[used++]=lower(p[pos++]);
    }
    return false;
}

static bool equal(const dns_name_t *a,const dns_name_t *b)
{
    return a->size==b->size && !memcmp(a->bytes,b->bytes,a->size);
}

wifi_dns_reply_t wifi_dns_reply(const uint8_t *p,size_t len,uint16_t id,
                                const char *name,uint32_t min_ttl,uint32_t *peer)
{
    if (len<2 || word(p)!=id) return WIFI_DNS_IGNORE;
    if (len<HEADER || len>WIFI_DNS_PACKET || word(p+4)!=1) return WIFI_DNS_REJECT;
    dns_name_t target, owner, alias;
    target.size=encode(target.bytes,name);
    size_t at=HEADER;
    if (!target.size || !read_name(p,len,&at,&owner) || len-at<4) return WIFI_DNS_REJECT;
    if (!equal(&target,&owner) || word(p+at)!=A || word(p+at+2)!=IN) return WIFI_DNS_IGNORE;
    if ((p[2]&0xfa)!=0x80 || (p[3]&0x4f)!=0) return WIFI_DNS_REJECT; // QR, opcode, TC, Z, RCODE

    const size_t start=at+4;
    const unsigned answers=word(p+6), total=answers+word(p+8)+word(p+10);
    // A recursive reply may include a CNAME chain. Read records independent
    // of order; don't accept extra A records as though they answered us.
    for (unsigned depth=0;depth<8;++depth) {
        bool have_alias=false, have_ip=false;
        uint32_t candidate=*peer;
        at=start;
        for (unsigned i=0;i<total;++i) {
            if (!read_name(p,len,&at,&owner) || len-at<10) return WIFI_DNS_REJECT;
            unsigned type=word(p+at), class=word(p+at+2), size=word(p+at+8);
            uint32_t ttl=((uint32_t)word(p+at+4)<<16) | word(p+at+6);
            at+=10;
            if (size>len-at) return WIFI_DNS_REJECT;
            if (i<answers && class==IN && equal(&target,&owner)) {
                if (type==A) {
                    if (ttl<min_ttl || size!=4 || !p[at] || p[at]>=224) return WIFI_DNS_REJECT;
                    uint32_t ip;
                    memcpy(&ip,p+at,sizeof(ip));
                    if (candidate && candidate!=ip) return WIFI_DNS_REJECT;
                    candidate=ip;
                    have_ip=true;
                } else if (type==CNAME) {
                    size_t pos=at;
                    dns_name_t next;
                    if (ttl<min_ttl || !read_name(p,len,&pos,&next) || pos!=at+size ||
                        (have_alias && !equal(&alias,&next))) return WIFI_DNS_REJECT;
                    memcpy(alias.bytes,next.bytes,next.size);
                    alias.size=next.size;
                    have_alias=true;
                }
            }
            at+=size;
        }
        if (at!=len || (have_ip && have_alias)) return WIFI_DNS_REJECT;
        if (have_ip) {
            *peer=candidate;
            return WIFI_DNS_MATCH;
        }
        if (!have_alias) return WIFI_DNS_REJECT;
        memcpy(target.bytes,alias.bytes,alias.size);
        target.size=alias.size;
    }
    return WIFI_DNS_REJECT;
}
