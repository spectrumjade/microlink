/*
 * ml_portmap_proto: messages of the three ways to ask a router for a port:
 * PCP (RFC 6887), NAT-PMP (RFC 6886) and UPnP IGD. Pure C: building and
 * parsing only, so it can be unit-tested on a PC. ml_portmap.c does the
 * networking. Everything parsed here comes from the network: no input is
 * trusted to be well formed. Addresses are IPv4 in host byte order.
 */
#ifndef ML_PORTMAP_PROTO_H
#define ML_PORTMAP_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ML_PORTMAP_PORT         5351    /* router's port, PCP and NAT-PMP */
#define ML_PCP_MAP_LEN          60
#define ML_PCP_NONCE_LEN        12
#define ML_PMP_ADDR_LEN         2
#define ML_PMP_MAP_LEN          12

/* A granted mapping. ip is 0 in NAT-PMP's mapping answer, which has none. */
typedef struct {
    uint32_t ip;
    uint16_t port;
    uint32_t lifetime_s;
} ml_portmap_grant_t;

/* Can peers on the internet reach this address? False for private, shared
 * (100.64/10: the router is behind another NAT) and other special ones. */
bool ml_portmap_ip_is_public(uint32_t ip);

/* PCP: map a UDP port. The same nonce must be used to renew a mapping, or to
 * remove it: external port and lifetime 0, also for NAT-PMP. */
void ml_pcp_build_map(uint8_t out[ML_PCP_MAP_LEN], uint32_t client_ip, const uint8_t nonce[ML_PCP_NONCE_LEN],
                      uint16_t internal_port, uint16_t external_port, uint32_t lifetime_s);
/* The *_parse_* functions return -1 if the packet isn't the answer to our
 * request (ignore it), else the router's result code: 0 = granted. */
int ml_pcp_parse_map(const uint8_t *p, size_t len, const uint8_t nonce[ML_PCP_NONCE_LEN],
                     uint16_t internal_port, ml_portmap_grant_t *out);

/* NAT-PMP: ask for the external address, map a UDP port */
void ml_pmp_build_addr(uint8_t out[ML_PMP_ADDR_LEN]);
int ml_pmp_parse_addr(const uint8_t *p, size_t len, uint32_t *ip);
void ml_pmp_build_map(uint8_t out[ML_PMP_MAP_LEN], uint16_t internal_port, uint16_t external_port,
                      uint32_t lifetime_s);
int ml_pmp_parse_map(const uint8_t *p, size_t len, uint16_t internal_port, ml_portmap_grant_t *out);

/* UPnP */
#define ML_UPNP_PATH_MAX        128
#define ML_UPNP_TYPE_MAX        80

typedef struct {
    uint32_t ip;
    uint16_t port;
    char path[ML_UPNP_PATH_MAX];
} ml_upnp_url_t;

/* "http://1.2.3.4[:port][/path]"; host names are refused */
bool ml_upnp_parse_url(const char *s, size_t len, ml_upnp_url_t *out);

/* The LOCATION of a discovery answer */
bool ml_upnp_parse_discovery(const char *msg, size_t len, ml_upnp_url_t *out);

/* The index-th WANIPConnection or WANPPPConnection service in the router's
 * description: its type and control URL (relative to base). A control URL on
 * another host is skipped. */
bool ml_upnp_parse_description(const char *xml, size_t len, int index, const ml_upnp_url_t *base,
                               char type[ML_UPNP_TYPE_MAX], ml_upnp_url_t *control);

/* Whole HTTP requests. Return the length, 0 if it doesn't fit. */
size_t ml_upnp_build_get(char *out, size_t size, const ml_upnp_url_t *url);
size_t ml_upnp_build_get_ip(char *out, size_t size, const ml_upnp_url_t *control, const char *type);
size_t ml_upnp_build_add(char *out, size_t size, const ml_upnp_url_t *control, const char *type,
                         uint32_t client_ip, uint16_t internal_port, uint16_t external_port,
                         uint32_t lifetime_s);

size_t ml_upnp_build_delete(char *out, size_t size, const ml_upnp_url_t *control, const char *type,
                            uint16_t external_port);

/* HTTP status of an answer (0 = malformed); body points past the headers */
int ml_upnp_http_status(const char *msg, size_t len, const char **body);
bool ml_upnp_parse_external_ip(const char *xml, size_t len, uint32_t *ip);
/* errorCode of a SOAP fault, 0 if there is none */
int ml_upnp_parse_error(const char *xml, size_t len);
/* Is this error about the external port we asked for, so another may do? */
bool ml_upnp_error_is_conflict(int error);

#ifdef __cplusplus
}
#endif

#endif /* ML_PORTMAP_PROTO_H */
