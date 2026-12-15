/* See ml_portmap_proto.h */
#include "ml_portmap_proto.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xFF; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v & 0xFFFF); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }

static void put_mapped(uint8_t *p, uint32_t ip) {
    memset(p, 0, 10);
    p[10] = p[11] = 0xFF;
    put32(p + 12, ip);
}

bool ml_portmap_ip_is_public(uint32_t ip) {
    uint8_t a = ip >> 24, b = (ip >> 16) & 0xFF, c = (ip >> 8) & 0xFF;
    if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
    if (a == 100 && (b & 0xC0) == 64) return false;
    if (a == 169 && b == 254) return false;
    if (a == 172 && (b & 0xF0) == 16) return false;
    if (a == 192 && b == 168) return false;
    if (a == 192 && b == 0 && c == 0) return false;
    return true;
}

/* ---- PCP ---- */

void ml_pcp_build_map(uint8_t out[ML_PCP_MAP_LEN], uint32_t client_ip, const uint8_t nonce[ML_PCP_NONCE_LEN],
                      uint16_t internal_port, uint16_t external_port, uint32_t lifetime_s) {
    memset(out, 0, ML_PCP_MAP_LEN);
    out[0] = 2;                         /* version */
    out[1] = 1;                         /* request, MAP */
    put32(out + 4, lifetime_s);
    put_mapped(out + 8, client_ip);
    memcpy(out + 24, nonce, ML_PCP_NONCE_LEN);
    out[36] = 17;                       /* UDP */
    put16(out + 40, internal_port);
    put16(out + 42, external_port);     /* suggested */
    put_mapped(out + 44, 0);            /* any external IPv4 address */
}

int ml_pcp_parse_map(const uint8_t *p, size_t len, const uint8_t nonce[ML_PCP_NONCE_LEN],
                     uint16_t internal_port, ml_portmap_grant_t *out) {
    static const uint8_t v4_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    /* A NAT-PMP-only router answers in version 0: unsupported version */
    if (len >= 4 && p[0] == 0 && (p[1] & 0x80)) return get16(p + 2) ? get16(p + 2) : -1;
    if (len < 24 || p[0] != 2 || p[1] != 0x81) return -1;
    if (len < ML_PCP_MAP_LEN) return p[3] ? p[3] : -1;   /* an error may lack the MAP part */
    if (memcmp(p + 24, nonce, ML_PCP_NONCE_LEN) != 0 || p[36] != 17 || get16(p + 40) != internal_port) return -1;
    if (p[3] != 0) return p[3];
    if (memcmp(p + 44, v4_prefix, sizeof(v4_prefix)) != 0) return -1;
    out->lifetime_s = get32(p + 4);
    out->port = get16(p + 42);
    out->ip = get32(p + 56);
    return 0;
}

/* ---- NAT-PMP ---- */

void ml_pmp_build_addr(uint8_t out[ML_PMP_ADDR_LEN]) {
    out[0] = out[1] = 0;
}

int ml_pmp_parse_addr(const uint8_t *p, size_t len, uint32_t *ip) {
    if (len < 8 || p[0] != 0 || p[1] != 0x80) return -1;
    if (get16(p + 2) != 0) return get16(p + 2);
    if (len < 12) return -1;
    *ip = get32(p + 8);
    return 0;
}

void ml_pmp_build_map(uint8_t out[ML_PMP_MAP_LEN], uint16_t internal_port, uint16_t external_port,
                      uint32_t lifetime_s) {
    memset(out, 0, ML_PMP_MAP_LEN);
    out[1] = 1;                         /* map UDP */
    put16(out + 4, internal_port);
    put16(out + 6, external_port);
    put32(out + 8, lifetime_s);
}

int ml_pmp_parse_map(const uint8_t *p, size_t len, uint16_t internal_port, ml_portmap_grant_t *out) {
    if (len < 8 || p[0] != 0 || p[1] != 0x81) return -1;
    if (get16(p + 2) != 0) return get16(p + 2);
    if (len < 16 || get16(p + 8) != internal_port) return -1;
    out->ip = 0;
    out->port = get16(p + 10);
    out->lifetime_s = get32(p + 12);
    return 0;
}

/* ---- UPnP ---- */

/* strstr() on a buffer that isn't NUL-terminated, ignoring case */
static const char *find(const char *s, const char *end, const char *what) {
    size_t n = strlen(what);
    for (; s && (size_t)(end - s) >= n; s++) {
        if (strncasecmp(s, what, n) == 0) return s;
    }
    return NULL;
}

/* Text of the first <tag>..</tag> (any attributes), without outer spaces */
static bool tag_text(const char *s, const char *end, const char *tag, const char **text, size_t *len) {
    char open[40], close[40];
    snprintf(open, sizeof(open), "<%s", tag);
    snprintf(close, sizeof(close), "</%s>", tag);
    for (const char *p = s; (p = find(p, end, open)) != NULL; p++) {
        const char *q = p + strlen(open);
        if (q >= end || (*q != '>' && *q != ' ' && *q != '\t')) continue;   /* a longer name */
        while (q < end && *q != '>') q++;
        if (q >= end) return false;
        q++;
        const char *e = find(q, end, close);
        if (!e) return false;
        while (q < e && (unsigned char)*q <= ' ') q++;
        while (e > q && (unsigned char)e[-1] <= ' ') e--;
        *text = q;
        *len = (size_t)(e - q);
        return true;
    }
    return false;
}

/* Decimal number at *p, up to max; moves *p past it */
static bool number(const char **p, const char *end, uint32_t max, uint32_t *out) {
    const char *s = *p;
    uint32_t v = 0;
    while (s < end && *s >= '0' && *s <= '9') {
        v = v * 10 + (uint32_t)(*s++ - '0');
        if (v > max) return false;
    }
    if (s == *p) return false;
    *p = s;
    *out = v;
    return true;
}

static bool ipv4(const char **p, const char *end, uint32_t *ip) {
    uint32_t v = 0, n;
    for (int i = 0; i < 4; i++) {
        if (i && (*p >= end || *(*p)++ != '.')) return false;
        if (!number(p, end, 255, &n)) return false;
        v = v << 8 | n;
    }
    *ip = v;
    return true;
}

/* Copy a URL path that goes into our request line: no spaces or controls */
static bool copy_path(char out[ML_UPNP_PATH_MAX], const char *s, size_t len) {
    size_t n = 0;
    if (len == 0 || *s != '/') out[n++] = '/';
    if (n + len >= ML_UPNP_PATH_MAX) return false;
    for (size_t i = 0; i < len; i++) {
        if ((unsigned char)s[i] <= ' ' || (unsigned char)s[i] >= 0x7F) return false;
        out[n++] = s[i];
    }
    out[n] = '\0';
    return true;
}

bool ml_upnp_parse_url(const char *s, size_t len, ml_upnp_url_t *out) {
    const char *end = s + len, *p = s + 7;
    uint32_t port = 80;
    if (len < 7 || strncasecmp(s, "http://", 7) != 0) return false;
    if (!ipv4(&p, end, &out->ip)) return false;
    if (p < end && *p == ':') {
        p++;
        if (!number(&p, end, 65535, &port) || port == 0) return false;
    }
    if (p < end && *p != '/') return false;
    out->port = (uint16_t)port;
    return copy_path(out->path, p, (size_t)(end - p));
}

bool ml_upnp_parse_discovery(const char *msg, size_t len, ml_upnp_url_t *out) {
    const char *end = msg + len, *body;
    if (ml_upnp_http_status(msg, len, &body) != 200) return false;
    for (const char *line = msg; line < end;) {
        const char *eol = memchr(line, '\n', (size_t)(end - line));
        if (!eol) eol = end;
        if (eol - line > 9 && strncasecmp(line, "location:", 9) == 0) {
            const char *v = line + 9, *e = eol;
            while (v < e && (unsigned char)*v <= ' ') v++;
            while (e > v && (unsigned char)e[-1] <= ' ') e--;
            return ml_upnp_parse_url(v, (size_t)(e - v), out);
        }
        line = eol + 1;
    }
    return false;
}

bool ml_upnp_parse_description(const char *xml, size_t len, int index, const ml_upnp_url_t *base,
                               char type[ML_UPNP_TYPE_MAX], ml_upnp_url_t *control) {
    const char *end = xml + len;
    for (const char *p = xml; (p = find(p, end, "<service>")) != NULL;) {
        const char *e = find(p, end, "</service>");
        if (!e) return false;
        const char *t, *u;
        size_t tl, ul;
        bool ok = tag_text(p, e, "serviceType", &t, &tl) && tag_text(p, e, "controlURL", &u, &ul) &&
                  tl < ML_UPNP_TYPE_MAX && ul > 0 &&
                  (find(t, t + tl, ":service:WANIPConnection:") || find(t, t + tl, ":service:WANPPPConnection:"));
        /* The type goes into our headers and XML */
        for (size_t i = 0; ok && i < tl; i++) {
            char c = t[i];
            ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                 c == ':' || c == '-' || c == '.' || c == '_';
        }
        if (ok) {
            if (ul >= 7 && strncasecmp(u, "http://", 7) == 0) {
                ok = ml_upnp_parse_url(u, ul, control) && control->ip == base->ip;
            } else {
                control->ip = base->ip;
                control->port = base->port;
                ok = copy_path(control->path, u, ul);
            }
        }
        if (ok && index-- == 0) {
            memcpy(type, t, tl);
            type[tl] = '\0';
            return true;
        }
        p = e;
    }
    return false;
}

#define IP_FMT "%u.%u.%u.%u"
#define IP_ARG(ip) (unsigned)((ip) >> 24), (unsigned)(((ip) >> 16) & 0xFF), (unsigned)(((ip) >> 8) & 0xFF), \
                   (unsigned)((ip) & 0xFF)

static size_t fits(int n, size_t size) {
    return n > 0 && (size_t)n < size ? (size_t)n : 0;
}

/* HTTP/1.0: the answer then can't be chunked */
size_t ml_upnp_build_get(char *out, size_t size, const ml_upnp_url_t *url) {
    return fits(snprintf(out, size, "GET %s HTTP/1.0\r\nHost: " IP_FMT ":%u\r\nConnection: close\r\n\r\n",
                         url->path, IP_ARG(url->ip), url->port), size);
}

static size_t build_soap(char *out, size_t size, const ml_upnp_url_t *c, const char *type,
                         const char *action, const char *args) {
    static const char head[] = "<?xml version=\"1.0\"?>\r\n"
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>";
    static const char tail[] = "</s:Body></s:Envelope>\r\n";
    /* <u:ACTION xmlns:u="TYPE">ARGS</u:ACTION> */
    size_t body = strlen(head) + strlen(tail) + 2 * strlen(action) + strlen(type) + strlen(args) + 20;
    return fits(snprintf(out, size,
                         "POST %s HTTP/1.0\r\nHost: " IP_FMT ":%u\r\nConnection: close\r\n"
                         "Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"%s#%s\"\r\n"
                         "Content-Length: %u\r\n\r\n%s<u:%s xmlns:u=\"%s\">%s</u:%s>%s",
                         c->path, IP_ARG(c->ip), c->port, type, action, (unsigned)body,
                         head, action, type, args, action, tail), size);
}

size_t ml_upnp_build_get_ip(char *out, size_t size, const ml_upnp_url_t *control, const char *type) {
    return build_soap(out, size, control, type, "GetExternalIPAddress", "");
}

size_t ml_upnp_build_add(char *out, size_t size, const ml_upnp_url_t *control, const char *type,
                         uint32_t client_ip, uint16_t internal_port, uint16_t external_port,
                         uint32_t lifetime_s) {
    char args[512];
    int n = snprintf(args, sizeof(args),
                     "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
                     "<NewProtocol>UDP</NewProtocol><NewInternalPort>%u</NewInternalPort>"
                     "<NewInternalClient>" IP_FMT "</NewInternalClient><NewEnabled>1</NewEnabled>"
                     "<NewPortMappingDescription>MicroLink</NewPortMappingDescription>"
                     "<NewLeaseDuration>%lu</NewLeaseDuration>",
                     external_port, internal_port, IP_ARG(client_ip), (unsigned long)lifetime_s);
    if (!fits(n, sizeof(args))) return 0;
    return build_soap(out, size, control, type, "AddPortMapping", args);
}

size_t ml_upnp_build_delete(char *out, size_t size, const ml_upnp_url_t *control, const char *type,
                            uint16_t external_port) {
    char args[160];
    int n = snprintf(args, sizeof(args), "<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort>"
                     "<NewProtocol>UDP</NewProtocol>", external_port);
    return fits(n, sizeof(args)) ? build_soap(out, size, control, type, "DeletePortMapping", args) : 0;
}

int ml_upnp_http_status(const char *msg, size_t len, const char **body) {
    const char *end = msg + len, *p = msg + 9;
    uint32_t status;
    *body = end;
    if (len < 12 || strncmp(msg, "HTTP/1.", 7) != 0 || msg[8] != ' ') return 0;
    if (!number(&p, end, 999, &status)) return 0;
    const char *b = find(msg, end, "\r\n\r\n");
    if (b) *body = b + 4;
    return (int)status;
}

bool ml_upnp_parse_external_ip(const char *xml, size_t len, uint32_t *ip) {
    const char *t;
    size_t tl;
    if (!tag_text(xml, xml + len, "NewExternalIPAddress", &t, &tl)) return false;
    const char *p = t;
    return ipv4(&p, t + tl, ip) && p == t + tl;
}

bool ml_upnp_error_is_conflict(int error) {
    return error == 718 ||      /* ConflictInMappingEntry: another device has it */
           error == 729;        /* ConflictWithOtherMechanisms: e.g. the router uses it itself */
}

int ml_upnp_parse_error(const char *xml, size_t len) {
    const char *t;
    size_t tl;
    uint32_t v;
    if (!tag_text(xml, xml + len, "errorCode", &t, &tl)) return 0;
    return number(&t, t + tl, 99999, &v) ? (int)v : 0;
}
