// SPDX-License-Identifier: Apache-2.0
#include "app_wifi.h"
#include "wifi_dns.h"

#include "esp_event.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_wifi_default.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static esp_netif_t *station;
static bool initialized, started;
static atomic_uint generation;
static esp_event_handler_instance_t wifi_events, ip_events;

typedef struct {
    esp_netif_ip_info_t ip;
    uint8_t bssid[6];
    uint32_t generation;
} lease_t;

static struct {
    int fd;
    uint32_t ticket, peer, server;
    uint16_t id;
    bool multicast;
    int64_t end;
    lease_t lease;
    char name[52]; // Up to 45 stored characters plus ".local" and NUL.
} query={.fd=-1};
static uint32_t next_ticket;

uint32_t app_wifi_generation(void) { return atomic_load(&generation); }

static void changed(void *ctx,esp_event_base_t base,int32_t event,void *data)
{
    (void)ctx;
    if ((base==WIFI_EVENT && (event==WIFI_EVENT_STA_CONNECTED || event==WIFI_EVENT_STA_DISCONNECTED)) ||
        (base==IP_EVENT && (event==IP_EVENT_STA_LOST_IP ||
         (event==IP_EVENT_STA_GOT_IP && ((ip_event_got_ip_t *)data)->ip_changed)))) {
        atomic_fetch_add(&generation,1);
    }
}

static bool protected_mode(wifi_auth_mode_t mode)
{
    return mode == WIFI_AUTH_WPA2_PSK || mode == WIFI_AUTH_WPA3_PSK || mode == WIFI_AUTH_WPA2_WPA3_PSK;
}

static esp_err_t select_ap(const char *ssid, wifi_sta_config_t *sta)
{
    // IDF's WPA2 threshold alone also admits legacy WPA/WPA2 mixed networks.
    wifi_scan_config_t scan = {.ssid = (uint8_t *)ssid, .show_hidden = true};
    esp_err_t err = esp_wifi_scan_start(&scan, true);
    if (err != ESP_OK) return err;
    wifi_ap_record_t ap;
    while ((err = esp_wifi_scan_get_ap_record(&ap)) == ESP_OK) {
        if (protected_mode(ap.authmode) && !strcmp((const char *)ap.ssid, ssid)) {
            memcpy(sta->bssid, ap.bssid, sizeof(sta->bssid));
            sta->bssid_set = true;
            sta->channel = ap.primary;
            break;
        }
    }
    esp_wifi_clear_ap_list();
    return err == ESP_FAIL ? ESP_ERR_NOT_FOUND : err;
}

esp_err_t app_wifi_start(const char *ssid, const char *password)
{
    if (station || initialized) return ESP_ERR_INVALID_STATE;
    wifi_config_t config = {.sta = {
        .scan_method = WIFI_ALL_CHANNEL_SCAN,
        .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        .pmf_cfg.capable = true,
        .sae_pwe_h2e = WPA3_SAE_PWE_BOTH,
        .failure_retry_cnt = 1,
    }};
    size_t name = strlen(ssid), secret = strlen(password);
    if (!name || name > sizeof(config.sta.ssid) || secret < 8 || secret > sizeof(config.sta.password)) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = esp_netif_init();
    if (err != ESP_OK) return err;
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) return err;

    // The default convenience constructor aborts on allocation/attach failure.
    // An unavailable interface must not take USB recovery down with it.
    esp_netif_config_t netif = ESP_NETIF_DEFAULT_WIFI_STA();
    station = esp_netif_new(&netif);
    if (!station) return ESP_ERR_NO_MEM;
    err = esp_netif_attach_wifi_station(station);
    if (err != ESP_OK) return err;
    err = esp_wifi_set_default_wifi_sta_handlers();
    if (err != ESP_OK) return err;
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    init.nvs_enable = 0;
    err = esp_wifi_init(&init);
    if (err != ESP_OK) return err;
    initialized = true;
    err = esp_wifi_set_storage(WIFI_STORAGE_RAM);
    if (err != ESP_OK) return err;
    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK) return err;
    err = esp_wifi_start();
    if (err != ESP_OK) return err;
    started = true;
    err = select_ap(ssid, &config.sta);
    if (err != ESP_OK) return err;
    // IDF fields can be exactly full, without a trailing NUL.
    memcpy(config.sta.ssid, ssid, name);
    memcpy(config.sta.password, password, secret);
    err = esp_wifi_set_config(WIFI_IF_STA, &config);
    mbedtls_platform_zeroize(&config, sizeof(config));
    if (err != ESP_OK) return err;
    err=esp_event_handler_instance_register(WIFI_EVENT,ESP_EVENT_ANY_ID,changed,NULL,&wifi_events);
    if (err!=ESP_OK) return err;
    err=esp_event_handler_instance_register(IP_EVENT,ESP_EVENT_ANY_ID,changed,NULL,&ip_events);
    if (err!=ESP_OK) return err;
    return esp_wifi_connect();
}

static esp_err_t lease_read(lease_t *lease)
{
    if (!started) return ESP_ERR_INVALID_STATE;
    lease->generation=app_wifi_generation();
    if (!esp_netif_is_netif_up(station) || esp_netif_get_ip_info(station,&lease->ip)!=ESP_OK ||
        !lease->ip.ip.addr || !lease->ip.netmask.addr) return ESP_ERR_TIMEOUT;
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap)!=ESP_OK || !protected_mode(ap.authmode)) return ESP_ERR_NOT_SUPPORTED;
    memcpy(lease->bssid,ap.bssid,sizeof(lease->bssid));
    return lease->generation==app_wifi_generation() ? ESP_OK : ESP_ERR_TIMEOUT;
}

#ifdef AGENT_REMOTE_MICROLINK_LIVE
esp_err_t app_wifi_ready(void)
{
    lease_t lease;
    return lease_read(&lease);
}
#endif

static bool same_lease(const lease_t *a,const lease_t *b)
{
    return a->generation==b->generation && a->ip.ip.addr==b->ip.ip.addr &&
           a->ip.netmask.addr==b->ip.netmask.addr && a->ip.gw.addr==b->ip.gw.addr &&
           !memcmp(a->bssid,b->bssid,sizeof(a->bssid));
}

static bool on_subnet(const lease_t *lease,uint32_t peer)
{
    return wifi_peer_allowed(ntohl(lease->ip.ip.addr),ntohl(lease->ip.netmask.addr),ntohl(peer));
}

esp_err_t app_wifi_wait_local(const char *peer_ipv4,uint32_t timeout_ms)
{
    uint32_t peer;
    char canonical[16];
    if (inet_pton(AF_INET,peer_ipv4,&peer)!=1 ||
        !inet_ntop(AF_INET,&peer,canonical,sizeof(canonical)) || strcmp(canonical,peer_ipv4)) {
        return ESP_ERR_INVALID_ARG;
    }
    int64_t end=esp_timer_get_time()+(int64_t)timeout_ms*1000;
    do {
        lease_t lease;
        esp_err_t rc=lease_read(&lease);
        if (rc==ESP_OK) return on_subnet(&lease,peer) ? ESP_OK : ESP_ERR_INVALID_ARG;
        if (rc!=ESP_ERR_TIMEOUT || !timeout_ms) return rc;
        vTaskDelay(pdMS_TO_TICKS(100));
    } while (esp_timer_get_time()<end);
    return ESP_ERR_TIMEOUT;
}

static void close_query(void)
{
    if (query.fd>=0) close(query.fd);
    memset(&query,0,sizeof(query));
    query.fd=-1;
}

void app_wifi_cancel_resolve(uint32_t ticket)
{
    if (ticket && query.ticket==ticket) close_query();
}

static uint32_t dns_server(const lease_t *lease)
{
    esp_netif_dns_info_t dns;
    if (esp_netif_get_dns_info(station,ESP_NETIF_DNS_MAIN,&dns)!=ESP_OK ||
        dns.ip.type!=ESP_IPADDR_TYPE_V4 || !on_subnet(lease,dns.ip.u_addr.ip4.addr)) return 0;
    return dns.ip.u_addr.ip4.addr;
}

static esp_err_t begin_query(const char *name,const lease_t *lease)
{
    if (!name || !*name || strnlen(name,46)>=46) return ESP_ERR_INVALID_ARG;
    const char *suffix=strrchr(name,'.');
    query.multicast=!suffix || !strcasecmp(suffix,".local");
    strcpy(query.name,name);
    if (!suffix) strcat(query.name,".local");
    query.server=query.multicast ? htonl(0xe00000fb) : dns_server(lease);
    if (!query.server) return ESP_ERR_NOT_FOUND;
    query.fd=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);
    if (query.fd<0) return ESP_FAIL;
    struct ifreq iface={0};
    const struct sockaddr_in src={.sin_family=AF_INET,.sin_addr.s_addr=lease->ip.ip.addr};
    const struct sockaddr_in dst={
        .sin_family=AF_INET,.sin_port=htons(query.multicast ? 5353 : 53),.sin_addr.s_addr=query.server,
    };
    if (esp_netif_get_netif_impl_name(station,iface.ifr_name)!=ESP_OK ||
        setsockopt(query.fd,SOL_SOCKET,SO_BINDTODEVICE,&iface,sizeof(iface))<0 ||
        bind(query.fd,(const struct sockaddr *)&src,sizeof(src))<0) return ESP_FAIL;
    const uint8_t ttl=255;
    if (query.multicast && setsockopt(query.fd,IPPROTO_IP,IP_MULTICAST_TTL,&ttl,sizeof(ttl))<0) return ESP_FAIL;
    // RFC 6762 legacy-unicast lookup: source is an ephemeral port, not 5353.
    // Responders echo our transaction/question without a local mDNS service.
    query.id=(uint16_t)esp_random();
    uint8_t packet[WIFI_DNS_PACKET];
    size_t len=wifi_dns_query(packet,query.id,query.name,!query.multicast);
    if (!len || sendto(query.fd,packet,len,MSG_DONTWAIT,(const struct sockaddr *)&dst,sizeof(dst))!=(ssize_t)len) {
        return ESP_FAIL;
    }
    query.lease=*lease;
    query.end=esp_timer_get_time()+(query.multicast ? 1200000 : 2000000);
    if (!++next_ticket) ++next_ticket;
    query.ticket=next_ticket;
    return ESP_ERR_TIMEOUT;
}

static esp_err_t poll_query(const lease_t *lease,char peer[16])
{
    if (!same_lease(&query.lease,lease) || (!query.multicast && dns_server(lease)!=query.server)) {
        return ESP_ERR_INVALID_STATE;
    }
    int64_t now=esp_timer_get_time();
    int64_t cutoff=query.end+(query.multicast ? 250000 : 0);
    if (now>=cutoff) return ESP_ERR_NOT_FOUND;
    // mDNS records must survive the ambiguity window, including scheduler
    // slack. Ordinary DNS TTL 0 is usable for this one transaction only.
    uint32_t min_ttl=query.multicast ? 1+(cutoff-now)/1000000 : 0;
    // Limit processing per desk pump, while still detecting alternate
    // responders throughout the mDNS window. If the queue cannot be drained
    // before accepting a result, there may be ambiguity; fail closed.
    uint8_t packet[WIFI_DNS_PACKET+1];
    for (unsigned i=0;i<8;++i) {
        struct sockaddr_in src={0};
        socklen_t len=sizeof(src);
        ssize_t n=recvfrom(query.fd,packet,sizeof(packet),MSG_DONTWAIT,(struct sockaddr *)&src,&len);
        if (n<0) {
            if (errno!=EWOULDBLOCK && errno!=EAGAIN) return ESP_FAIL;
            if (esp_timer_get_time()<query.end && (query.multicast || !query.peer)) return ESP_ERR_TIMEOUT;
            if (!on_subnet(lease,query.peer)) return ESP_ERR_NOT_FOUND;
            return inet_ntop(AF_INET,&query.peer,peer,16) ? ESP_OK : ESP_FAIL;
        }
        if (src.sin_family!=AF_INET || (query.multicast ?
            (src.sin_port!=htons(5353) || !on_subnet(lease,src.sin_addr.s_addr)) :
            (src.sin_port!=htons(53) || src.sin_addr.s_addr!=query.server))) continue;
        if (wifi_dns_reply(packet,n,query.id,query.name,min_ttl,&query.peer)==WIFI_DNS_REJECT) {
            return ESP_ERR_INVALID_RESPONSE;
        }
    }
    return esp_timer_get_time()<query.end ? ESP_ERR_TIMEOUT : ESP_ERR_INVALID_RESPONSE;
}

esp_err_t app_wifi_resolve(const char *name,uint32_t *ticket,char peer[16])
{
    if (*ticket!=query.ticket) {
        if (!*ticket) return ESP_ERR_TIMEOUT; // Another link owns the socket.
        *ticket=0;
        return ESP_ERR_INVALID_STATE;
    }
    lease_t lease;
    esp_err_t rc=lease_read(&lease);
    if (*ticket) {
        rc=rc==ESP_OK ? poll_query(&lease,peer) : ESP_ERR_INVALID_STATE;
    } else if (rc==ESP_OK) {
        rc=begin_query(name,&lease);
        *ticket=query.ticket;
    }
    if (rc!=ESP_ERR_TIMEOUT) {
        close_query();
        *ticket=0;
    }
    return rc;
}

esp_err_t app_wifi_stop(void)
{
    close_query();
    atomic_fetch_add(&generation,1);
    if (started) {
        // Stopping also disconnects the station and stops the DHCP client.
        esp_err_t err = esp_wifi_stop();
        if (err != ESP_OK) return err;
        started = false;
    }
    if (initialized) {
        esp_err_t err = esp_wifi_deinit();
        if (err != ESP_OK) return err;
        initialized = false;
    }
    if (ip_events) {
        esp_err_t err=esp_event_handler_instance_unregister(IP_EVENT,ESP_EVENT_ANY_ID,ip_events);
        if (err!=ESP_OK) return err;
        ip_events=NULL;
    }
    if (wifi_events) {
        esp_err_t err=esp_event_handler_instance_unregister(WIFI_EVENT,ESP_EVENT_ANY_ID,wifi_events);
        if (err!=ESP_OK) return err;
        wifi_events=NULL;
    }
    if (station) {
        esp_netif_destroy_default_wifi(station);
        station = NULL;
    }
    // The default event loop and TCP/IP stack are process-wide IDF resources.
    return ESP_OK;
}
