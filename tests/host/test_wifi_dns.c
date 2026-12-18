// SPDX-License-Identifier: Apache-2.0
#include "wifi_dns.h"
#include <assert.h>
#include <string.h>

// Both candidate IPs are on the local subnet. The resolver must never choose
// one merely because it was listed first, or forget an earlier mDNS reply.
static const uint8_t response[] = {
    0x12,0x34, 0x84,0, 0,1, 0,2, 0,0, 0,0,
    2,'P','C',5,'L','O','C','A','L',0, 0,1, 0,1,
    0xc0,12, 0,1, 0,1, 0,0,0,10, 0,4, 192,168,4,21,
    0xc0,12, 0,1, 0,1, 0,0,0,10, 0,4, 192,168,4,22,
};

static void alias(void)
{
    const uint8_t chained[] = {
        0x35,0x46, 0x81,0x80, 0,1, 0,2, 0,0, 0,0,
        2,'p','c',4,'h','o','m','e',0, 0,1, 0,1,
        3,'m','a','c',0xc0,15, 0,1, 0,1, 0,0,0,60, 0,4, 192,168,4,23,
        0xc0,12, 0,5, 0,1, 0,0,0,0, 0,2, 0xc0,25,
    };
    uint32_t ip=0;
    assert(wifi_dns_reply(chained,sizeof(chained),0x3546,"pc.home",0,&ip)==WIFI_DNS_MATCH);
    assert(!memcmp(&ip,"\xc0\xa8\x04\x17",4));
}

static void local_peers(void)
{
    const uint32_t station=0xc0a80202, mask=0xffffff00;
    assert(wifi_peer_allowed(station,mask,0xc0a802c2));
    assert(!wifi_peer_allowed(station,mask,station));
    assert(!wifi_peer_allowed(station,mask,0xc0a80200)); // Network
    assert(!wifi_peer_allowed(station,mask,0xc0a802ff)); // Broadcast
    assert(!wifi_peer_allowed(station,mask,0xc0a803c2)); // Different subnet
    assert(!wifi_peer_allowed(station,0xffffff80,0xc0a802c2));
    assert(!wifi_peer_allowed(station,0xff00ff00,0xc0a802c2));
    assert(!wifi_peer_allowed(station,0,0xc0a802c2));
    assert(!wifi_peer_allowed(0x7f000002,mask,0x7f000001)); // Loopback
    assert(!wifi_peer_allowed(0xe0000001,mask,0xe00000fb)); // Multicast
#ifdef AGENT_REMOTE_MICROLINK
    assert(!wifi_peer_allowed(0x64400101,mask,0x64400102)); // overlapping CGNAT Wi-Fi
#endif
}

int main(void)
{
    local_peers();
    alias();
    uint8_t request[WIFI_DNS_PACKET];
    const uint8_t query[] = {
        0x12,0x34, 0,0, 0,1, 0,0, 0,0, 0,0,
        2,'p','c',5,'l','o','c','a','l',0, 0,1, 0,1,
    };
    assert(wifi_dns_query(request,0x1234,"PC.LOCAL",false)==sizeof(query));
    assert(!memcmp(request,query,sizeof(query)));
    enum { FIRST = 26, SECOND = 42 };
    uint8_t pkt[sizeof(response)];
    uint32_t ip = 0;
    assert(wifi_dns_reply(response,sizeof(response),0x1234,"pc.local",1,&ip)==WIFI_DNS_REJECT);
    assert(!ip);
    assert(wifi_dns_reply(response,sizeof(response),0x1235,"pc.local",1,&ip)==WIFI_DNS_IGNORE);
    assert(wifi_dns_reply(response,sizeof(response),0x1234,"other.local",1,&ip)==WIFI_DNS_IGNORE);

    memcpy(pkt,response,sizeof(pkt));
    pkt[7]=1;
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_MATCH);
    assert(!memcmp(&ip,"\xc0\xa8\x04\x15",4));
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_MATCH);
    pkt[SECOND-1]=22;
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_REJECT);
    pkt[FIRST+9]=0; // goodbye / zero TTL, not a live mDNS address
    ip=0;
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_REJECT && !ip);
    // A zero TTL is valid for the current unicast transaction, not for caching.
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",0,&ip)==WIFI_DNS_MATCH);
    ip=0;
    pkt[FIRST+9]=1;
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",2,&ip)==WIFI_DNS_REJECT && !ip);

    memcpy(pkt,response,sizeof(pkt));
    pkt[7]=1;
    assert(wifi_dns_reply(pkt,SECOND-1,0x1234,"pc.local",1,&ip)==WIFI_DNS_REJECT);
    pkt[3]=3; // NXDOMAIN
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_REJECT);
    pkt[3]=0;
    pkt[2]|=2; // truncated, which could hide alternate candidates
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_REJECT);
    pkt[2]=0x84;
    pkt[FIRST+1]=FIRST; // points at itself
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_REJECT);
    pkt[FIRST+1]=12;
    pkt[23]=28; // response to an AAAA question, not this A question
    assert(wifi_dns_reply(pkt,SECOND,0x1234,"pc.local",1,&ip)==WIFI_DNS_IGNORE);
}
