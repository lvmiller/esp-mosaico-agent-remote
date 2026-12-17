// SPDX-License-Identifier: Apache-2.0
#include "gateway_auth.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "gateway: %d: %s\n", __LINE__, #x); exit(1); } } while (0)
#define ENDPOINT(id, host) "{\"instance_id\":\"" id "\",\"profile_id\":\"/lab\",\"api_origin\":\"http://" host "\",\"runtime_protocol\":1,\"authority_epoch\":4}"
#define ATTACH(host) "{\"state\":\"ready\",\"endpoint\":" ENDPOINT("gw",host) ",\"protocol\":\"hermes-gateway-v1\",\"url\":\"ws://" host "/api/ws\",\"ticket\":\"scope-one\"}"
#define HELLO(id,host) "{\"type\":\"hello\",\"protocol\":1,\"endpoint\":" ENDPOINT(id,host) "}"
#define ADDRESS "127.0.0.1:4212"
#define PROBE "{\"protocol\":1,\"purposes\":[\"native-http\",\"interactive\"]}"
#define OK "{\"ok\":true,\"id\":1,\"ticket\":\"all-served\",\"expires_in\":30}"

static gateway_auth_t auth;
static gateway_status_t line(const char *text)
{
    char buf[1024];
    CHECK(strlen(text) < sizeof(buf));
    strcpy(buf, text);
    return gateway_auth_line(&auth, buf, 100);
}
static void begin(bool start)
{
    gateway_auth_init(&auth, start, 100);
    CHECK(auth.command == APP_SSH_PROBE);
}
static void mint(void)
{
    begin(false);
    CHECK(line(PROBE) == GW_ATTACH && auth.command == APP_SSH_ATTACH);
    CHECK(line(ATTACH(ADDRESS)) == GW_SERVE && auth.command == APP_SSH_TICKETS && !*auth.ticket);
    CHECK(line(HELLO("gw", ADDRESS)) == GW_MINT);
    CHECK(!strstr(GATEWAY_MINT_LINE, "profile") && strstr(GATEWAY_MINT_LINE, "interactive"));
}
int main(void)
{
    begin(true);
    CHECK(line(PROBE) == GW_ATTACH && auth.command == APP_SSH_ATTACH_START);
    CHECK(line("{\"state\":\"absent\"}") == GW_ABSENT);
    begin(true);
    CHECK(line("{\"protocol\":1,\"purposes\":[\"native-http\"],\"windows_service_session\":true}") == GW_ATTACH);
    CHECK(auth.command == APP_SSH_ATTACH && !auth.scope.interactive);
    CHECK(line(ATTACH("[::1]:2444")) == GW_SERVE);
    CHECK(line(HELLO("gw","[::1]:2444")) == GW_DIAL && !strcmp(auth.ticket, "scope-one"));
    CHECK(auth.port == 2444 && !strcmp(auth.loopback, "::1"));
    begin(false);
    CHECK(line("{\"protocol\":2,\"purposes\":[]}") == GW_INCOMPATIBLE);
    begin(false);
    CHECK(line(PROBE) == GW_ATTACH && line("{\"state\":\"inaccessible\"}") == GW_DENIED);
    const char *unsafe[] = {ATTACH("localhost:80"), ATTACH("192.0.2.9:80"), ATTACH("127.0.0.1:0"),
        ATTACH("127.0.0.1:65536"), ATTACH("127.0.0.1:81@host:80"), ATTACH("127.0.0.1:80/a")};
    for (unsigned i=0; i<sizeof(unsafe)/sizeof(*unsafe); ++i) {
        begin(false);
        CHECK(line(PROBE) == GW_ATTACH && line(unsafe[i]) == GW_INCOMPATIBLE);
    }
    begin(false);
    CHECK(line(PROBE) == GW_ATTACH && line(ATTACH(ADDRESS)) == GW_SERVE);
    CHECK(line(HELLO("other", ADDRESS)) == GW_REPLACED);
    begin(false);
    CHECK(line(PROBE) == GW_ATTACH && line(ATTACH(ADDRESS)) == GW_SERVE);
    CHECK(line(HELLO("gw", "127.0.0.1:4213")) == GW_REPLACED);
    mint();
    CHECK(line("{\"id\":1,\"ok\":false,\"error\":{\"code\":\"profile_not_served\"}}") == GW_DENIED);
    CHECK(!*auth.ticket && line(OK) != GW_DIAL);
    mint();
    CHECK(line("{\"id\":1,\"ok\":true,\"ticket\":\"old\",\"expires_in\":0}") == GW_EXPIRED);
    mint();
    CHECK(line("{\"id\":1,\"ok\":true,\"ticket\":\"bad\\r\\nHeader\",\"expires_in\":30}") == GW_INCOMPATIBLE);
    mint();
    CHECK(line(OK) == GW_DIAL && !strcmp(auth.ticket, "all-served") && auth.scope.interactive);
    CHECK(auth.expires == 30100 && auth.port == 4212);
    puts("Gateway: exact loopback, attach-only scope, fresh ticket, refusal, expiry and replacement passed");
}
