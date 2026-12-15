/*
 * ml_endpoint: a peer's UDP address (IPv4 or IPv6) and port.
 *
 * Kept like DISCO sends it: 16 bytes, IPv4 as ::ffff:a.b.c.d. Pure C, so it
 * can be unit-tested on a PC.
 */
#ifndef ML_ENDPOINT_H
#define ML_ENDPOINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t ip[16];
    uint16_t port;          /* 0 = no endpoint */
} ml_ep_t;

#define ML_EP_STRLEN 56     /* "[ipv6]:port" and the NUL */

ml_ep_t ml_ep_from_v4(uint32_t ip_host_order, uint16_t port);
ml_ep_t ml_ep_from_v6(const uint8_t ip[16], uint16_t port);

bool ml_ep_is_set(const ml_ep_t *ep);
bool ml_ep_is_v4(const ml_ep_t *ep);
/* Host byte order; 0 if it isn't IPv4 */
uint32_t ml_ep_v4(const ml_ep_t *ep);
bool ml_ep_eq(const ml_ep_t *a, const ml_ep_t *b);

/* RFC 1918 or a unique local IPv6 address (fc00::/7) */
bool ml_ep_is_private(const ml_ep_t *ep);

/* "1.2.3.4:5" or "[2001:db8::1]:5" */
bool ml_ep_parse(const char *s, ml_ep_t *out);
/* Returns buf, for logging */
const char *ml_ep_format(const ml_ep_t *ep, char buf[ML_EP_STRLEN]);

/*
 * Is path a (round trip a_rtt ms) better than the current best b? Modelled
 * on Tailscale's betterAddr() (endpoint.go): a private address earns 20
 * points, IPv6 10, and the faster path its relative latency gain in percent.
 * Equal scores, gains of a point or less and latency differences below
 * rtt_noise keep the current path, so two equivalent addresses don't take
 * turns being "best".
 */
bool ml_ep_better(const ml_ep_t *a, uint32_t a_rtt, const ml_ep_t *b, uint32_t b_rtt, uint32_t rtt_noise);

#ifdef __cplusplus
}
#endif

#endif /* ML_ENDPOINT_H */
