#include "ml_endpoint.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#else
#include <arpa/inet.h>
#endif

static const uint8_t V4_PREFIX[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

ml_ep_t ml_ep_from_v4(uint32_t ip, uint16_t port) {
    ml_ep_t ep = { .port = port };
    memcpy(ep.ip, V4_PREFIX, 12);
    ep.ip[12] = (uint8_t)(ip >> 24);
    ep.ip[13] = (uint8_t)(ip >> 16);
    ep.ip[14] = (uint8_t)(ip >> 8);
    ep.ip[15] = (uint8_t)ip;
    return ep;
}

ml_ep_t ml_ep_from_v6(const uint8_t ip[16], uint16_t port) {
    ml_ep_t ep = { .port = port };
    memcpy(ep.ip, ip, 16);
    return ep;
}

bool ml_ep_is_v4(const ml_ep_t *ep) { return memcmp(ep->ip, V4_PREFIX, 12) == 0; }

uint32_t ml_ep_v4(const ml_ep_t *ep) {
    if (!ml_ep_is_v4(ep)) return 0;
    return ((uint32_t)ep->ip[12] << 24) | ((uint32_t)ep->ip[13] << 16) | ((uint32_t)ep->ip[14] << 8) | ep->ip[15];
}

bool ml_ep_is_set(const ml_ep_t *ep) {
    static const uint8_t zero[16] = { 0 };
    if (ep->port == 0 || memcmp(ep->ip, zero, 16) == 0) return false;
    return !ml_ep_is_v4(ep) || ml_ep_v4(ep) != 0;
}

bool ml_ep_eq(const ml_ep_t *a, const ml_ep_t *b) {
    return a->port == b->port && memcmp(a->ip, b->ip, 16) == 0;
}

bool ml_ep_is_private(const ml_ep_t *ep) {
    if (!ml_ep_is_v4(ep)) return (ep->ip[0] & 0xfe) == 0xfc;
    uint32_t ip = ml_ep_v4(ep);
    return (ip >> 24) == 10 || (ip >> 16) == 0xC0A8 || (ip >> 20) == 0xAC1;
}

static bool parse_port(const char *s, uint16_t *out) {
    uint32_t v = 0;
    int n = 0;
    for (; s[n] >= '0' && s[n] <= '9' && n < 6; n++) v = v * 10 + (uint32_t)(s[n] - '0');
    if (n == 0 || s[n] != '\0' || v == 0 || v > 65535) return false;
    *out = (uint16_t)v;
    return true;
}

bool ml_ep_parse(const char *s, ml_ep_t *out) {
    if (!s) return false;
    bool v6 = s[0] == '[';
    const char *start = v6 ? s + 1 : s;
    const char *end = strchr(start, v6 ? ']' : ':');
    char host[46];
    if (!end || (v6 && end[1] != ':') || end == start || (size_t)(end - start) >= sizeof(host)) return false;
    memcpy(host, start, (size_t)(end - start));
    host[end - start] = '\0';
    uint16_t port;
    if (!parse_port(end + (v6 ? 2 : 1), &port)) return false;
    uint8_t a[16];
    if (inet_pton(v6 ? AF_INET6 : AF_INET, host, a) != 1) return false;
    *out = v6 ? ml_ep_from_v6(a, port)
              : ml_ep_from_v4(((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) | ((uint32_t)a[2] << 8) | a[3], port);
    return true;
}

const char *ml_ep_format(const ml_ep_t *ep, char buf[ML_EP_STRLEN]) {
    if (ml_ep_is_v4(ep)) {
        snprintf(buf, ML_EP_STRLEN, "%u.%u.%u.%u:%u", ep->ip[12], ep->ip[13], ep->ip[14], ep->ip[15], ep->port);
    } else {
        char a[46] = "?";
        inet_ntop(AF_INET6, ep->ip, a, sizeof(a));
        snprintf(buf, ML_EP_STRLEN, "[%s]:%u", a, ep->port);
    }
    return buf;
}

bool ml_ep_better(const ml_ep_t *a, uint32_t a_rtt, const ml_ep_t *b, uint32_t b_rtt, uint32_t rtt_noise) {
    int pa = 0, pb = 0;
    if (ml_ep_is_private(a)) pa += 20;
    if (ml_ep_is_private(b)) pb += 20;
    if (!ml_ep_is_v4(a)) pa += 10;
    if (!ml_ep_is_v4(b)) pb += 10;
    if (a_rtt + rtt_noise <= b_rtt) {
        pa += 100 - (int)(((uint64_t)a_rtt * 100) / b_rtt);
    } else if (b_rtt + rtt_noise <= a_rtt) {
        pb += 100 - (int)(((uint64_t)b_rtt * 100) / a_rtt);
    }
    if (pa <= 1 && pb == 0) return false;
    return pa > pb;
}
