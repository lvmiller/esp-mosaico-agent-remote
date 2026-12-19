// SPDX-License-Identifier: Apache-2.0
#include "vpn_time.h"
#include "vpn_clock.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { NTP_BYTES = 48 };
static int fd = -1;
static uint64_t request_tag;

void vpn_time_close(void)
{
    if (fd >= 0) close(fd);
    fd = -1;
    request_tag = 0;
}

bool vpn_time_send(const char *ipv4, uint16_t port, uint64_t nonce)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (fd >= 0 || !nonce || inet_pton(AF_INET, ipv4, &addr.sin_addr) != 1) return false;
    fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) return false;
    // The server echoes the transmit field as its origin timestamp. Use an
    // opaque tag instead of an untrusted local date. This is not authentication.
    uint8_t request[NTP_BYTES] = {0x23}; // NTPv4 client
    memcpy(request + 40, &nonce, sizeof nonce);
    if (fcntl(fd, F_SETFL, O_NONBLOCK) || connect(fd, (struct sockaddr *)&addr, sizeof addr) ||
        send(fd, request, sizeof request, 0) != sizeof request) {
        vpn_time_close();
        return false;
    }
    request_tag = nonce;
    return true;
}

static uint32_t word(const uint8_t *p)
{
    uint32_t value;
    memcpy(&value, p, sizeof value);
    return ntohl(value);
}

int64_t vpn_time_read(void)
{
    // Connected UDP filters by IP and port. One extra byte detects truncation.
    uint8_t reply[NTP_BYTES + 1];
    ssize_t count = recv(fd, reply, sizeof reply, 0);
    if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    if (count != NTP_BYTES || (reply[0] & 0x3f) != 0x24 || (reply[0] >> 6) == 3 ||
        !reply[1] || reply[1] > 15 || memcmp(reply + 24, &request_tag, sizeof request_tag) ||
        !(word(reply + 32) | word(reply + 36)) || !(word(reply + 40) | word(reply + 44))) return -1;
    // Unsigned subtraction unfolds the 2036 NTP rollover into 1970–2106.
    uint32_t seconds = word(reply + 40) - UINT32_C(2208988800);
    if (!vpn_clock_sane(seconds)) return -1;
    return (int64_t)seconds * 1000 + (((int64_t)word(reply + 44) * 1000) >> 32);
}
