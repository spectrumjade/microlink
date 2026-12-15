/*
 * ml_portmap: asks the router to forward a UDP port to the DISCO/WireGuard
 * socket, so that peers can connect directly although the NAT is one that
 * hole punching can't get through. Tries PCP, NAT-PMP, then UPnP IGD, as
 * Tailscale does, and advertises the result as an endpoint.
 *
 * Runs in its own low-priority task because UPnP needs blocking HTTP. The
 * stack is in PSRAM if there is some. Only the default gateway is asked and
 * believed. Mappings are leases: removed on stop, and if that isn't possible
 * (power cut, other network) they run out.
 */
#include "microlink_internal.h"
#include "ml_portmap_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "freertos/idf_additions.h"
#include "lwip/sockets.h"
#include "crypto.h"

static const char *TAG = "ml_portmap";

#define LEASE_S             7200
#define RENEW_MAX_MS        (15 * 60 * 1000)    /* a restarted router forgets its mappings */
#define RETRY_SOON_MS       (60 * 1000)
#define RETRY_MS            (10 * 60 * 1000)
#define HTTP_TIMEOUT_MS     4000                /* a whole exchange */
#define HTTP_MAX            (24 * 1024)
#define STACK_BYTES         (6 * 1024)

enum { M_NONE, M_PCP, M_PMP, M_UPNP };
static const char *const METHOD_NAME[] = { "none", "PCP", "NAT-PMP", "UPnP" };

typedef struct {
    uint32_t ip, gw;        /* host byte order */
    uint16_t port;          /* our socket's */
} net_t;

/* ip and port belong together; readers are in other tasks */
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

bool ml_portmap_get(const microlink_t *ml, ml_ep_t *out, const char **method) {
    portENTER_CRITICAL(&s_mux);
    uint32_t ip = ml->portmap.ip;
    uint16_t port = ml->portmap.port;
    uint8_t m = ml->portmap.method;
    portEXIT_CRITICAL(&s_mux);
    if (ip == 0 || port == 0) return false;
    if (out) *out = ml_ep_from_v4(ip, port);
    if (method) *method = METHOD_NAME[m];
    return true;
}

static void publish(microlink_t *ml, uint32_t ip, uint16_t port, uint8_t method) {
    portENTER_CRITICAL(&s_mux);
    bool changed = ip != ml->portmap.ip || port != ml->portmap.port;
    ml->portmap.ip = ip;
    ml->portmap.port = port;
    ml->portmap.method = method;
    portEXIT_CRITICAL(&s_mux);
    if (!changed) return;
    __atomic_fetch_add(&ml->portmap.generation, 1, __ATOMIC_RELEASE);
    if (ip) {
        char b[ML_EP_STRLEN];
        ml_ep_t ep = ml_ep_from_v4(ip, port);
        ESP_LOGI(TAG, "Router forwards %s to us (%s)", ml_ep_format(&ep, b), METHOD_NAME[method]);
    } else {
        ESP_LOGI(TAG, "Port mapping gone");
    }
}

/* The router's UPnP service that granted the mapping */
typedef struct {
    ml_upnp_url_t control;
    char type[ML_UPNP_TYPE_MAX];
} upnp_t;

/* ml is NULL while releasing the mapping on shutdown: then nothing aborts */
static bool aborted(const microlink_t *ml) {
    return ml && ml_shutdown_requested(ml);
}

static bool current_net(const microlink_t *ml, net_t *n) {
    esp_netif_ip_info_t info;
    if (!ml_lan_ip_info(&info) || info.gw.addr == 0) return false;
    n->ip = ntohl(info.ip.addr);
    n->gw = ntohl(info.gw.addr);
    n->port = ml->disco_local_port;
    return n->port != 0;
}

static struct sockaddr_in addr_of(uint32_t ip, uint16_t port) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(ip) };
    return a;
}

static void recv_timeout(int s, uint32_t ms) {
    struct timeval tv = { .tv_sec = ms / 1000, .tv_usec = (ms % 1000) * 1000 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

/* ---- PCP and NAT-PMP: one datagram each way ---- */

typedef int (*parse_fn)(const uint8_t *p, size_t len, void *arg);

/* Send req until parse() accepts an answer (>= 0: the router's result code).
 * -1 = no answer. */
static int ask(microlink_t *ml, int s, const void *req, size_t req_len, parse_fn parse, void *arg) {
    uint8_t buf[128];
    for (uint32_t wait = 250; wait <= 1000 && !ml_shutdown_requested(ml); wait *= 2) {
        if (send(s, req, req_len, 0) < 0 && errno == ECONNREFUSED) return -1;
        uint64_t end = ml_get_time_ms() + wait;
        for (uint64_t now; (now = ml_get_time_ms()) < end;) {
            recv_timeout(s, (uint32_t)(end - now));
            int n = recv(s, buf, sizeof(buf), 0);
            if (n < 0) {
                if (errno == ECONNREFUSED) return -1;
                break;
            }
            int r = parse(buf, (size_t)n, arg);
            if (r >= 0) return r;
        }
    }
    return -1;
}

typedef struct {
    uint8_t nonce[ML_PCP_NONCE_LEN];
    uint16_t port;
    uint32_t ip;
    ml_portmap_grant_t grant;
} ask_t;

static int parse_pcp(const uint8_t *p, size_t n, void *a) {
    ask_t *q = a;
    return ml_pcp_parse_map(p, n, q->nonce, q->port, &q->grant);
}
static int parse_pmp_addr(const uint8_t *p, size_t n, void *a) { return ml_pmp_parse_addr(p, n, &((ask_t *)a)->ip); }
static int parse_pmp_map(const uint8_t *p, size_t n, void *a) {
    ask_t *q = a;
    return ml_pmp_parse_map(p, n, q->port, &q->grant);
}

/* The router only lets the same nonce touch a mapping again, also after we
 * restarted, so derive it from the node's key instead of drawing a new one. */
static void pcp_nonce(const microlink_t *ml, uint8_t out[ML_PCP_NONCE_LEN]) {
    static const char label[] = "microlink pcp nonce";
    wireguard_blake2s(out, ML_PCP_NONCE_LEN, ml->wg_private_key, 32, label, sizeof(label) - 1);
}

static bool try_datagram(microlink_t *ml, int method, const net_t *n, uint16_t want, ml_portmap_grant_t *out) {
    struct sockaddr_in gw = addr_of(n->gw, ML_PORTMAP_PORT);
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return false;
    ask_t q = { .port = n->port };
    int r = -1;
    if (connect(s, (struct sockaddr *)&gw, sizeof(gw)) == 0) {     /* from now on only the router can answer */
        if (method == M_PCP) {
            uint8_t req[ML_PCP_MAP_LEN];
            pcp_nonce(ml, q.nonce);
            ml_pcp_build_map(req, n->ip, q.nonce, n->port, want, LEASE_S);
            r = ask(ml, s, req, sizeof(req), parse_pcp, &q);
        } else {
            uint8_t req[ML_PMP_MAP_LEN];
            ml_pmp_build_addr(req);
            r = ask(ml, s, req, ML_PMP_ADDR_LEN, parse_pmp_addr, &q);
            if (r == 0 && ml_portmap_ip_is_public(q.ip)) {
                ml_pmp_build_map(req, n->port, want, LEASE_S);
                r = ask(ml, s, req, ML_PMP_MAP_LEN, parse_pmp_map, &q);
            }
            q.grant.ip = q.ip;
        }
    }
    close(s);
    if (r > 0) ESP_LOGD(TAG, "%s: router answered with error %d", METHOD_NAME[method], r);
    *out = q.grant;
    return r == 0;
}

/* ---- UPnP: discovery, the router's description, then SOAP over HTTP ---- */

/* One request, one answer. buf holds the request and receives the answer.
 * Returns the HTTP status (0 = failed), and the body. */
static int http(const microlink_t *ml, const ml_upnp_url_t *url, char *buf, size_t req_len, const char **body, size_t *body_len) {
    if (req_len == 0 || aborted(ml)) return 0;
    struct sockaddr_in to = addr_of(url->ip, url->port);
    uint64_t end = ml_get_time_ms() + HTTP_TIMEOUT_MS;
    int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP), status = 0;
    if (s < 0) return 0;

    fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
    if (connect(s, (struct sockaddr *)&to, sizeof(to)) != 0) {
        fd_set w;
        struct timeval tv = { .tv_sec = 2 };
        int err = 0;
        socklen_t l = sizeof(err);
        FD_ZERO(&w);
        FD_SET(s, &w);
        if (errno != EINPROGRESS || select(s + 1, NULL, &w, NULL, &tv) != 1 ||
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l) != 0 || err != 0) goto out;
    }
    fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) & ~O_NONBLOCK);
    struct timeval stv = { .tv_sec = 2 };
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
    for (size_t sent = 0; sent < req_len;) {
        int n = send(s, buf + sent, req_len - sent, 0);
        if (n <= 0) goto out;
        sent += (size_t)n;
    }

    size_t len = 0;
    for (uint64_t now; len < HTTP_MAX && (now = ml_get_time_ms()) < end && !aborted(ml);) {
        recv_timeout(s, (uint32_t)(end - now));
        int n = recv(s, buf + len, HTTP_MAX - len, 0);
        if (n <= 0) break;      /* we asked for Connection: close */
        len += (size_t)n;
    }
    status = ml_upnp_http_status(buf, len, body);
    *body_len = (size_t)(buf + len - *body);
out:
    close(s);
    return status;
}

static bool upnp_discover(microlink_t *ml, const net_t *n, char *buf, ml_upnp_url_t *desc) {
    static const char search[] = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n\r\n";
    struct sockaddr_in gw = addr_of(n->gw, 1900), group = addr_of(0xEFFFFFFA, 1900);
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return false;
    struct in_addr ifc = { .s_addr = htonl(n->ip) };
    setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, &ifc, sizeof(ifc));

    bool found = false;
    for (int round = 0; round < 2 && !found && !ml_shutdown_requested(ml); round++) {
        /* Some routers answer only one of the two */
        sendto(s, search, sizeof(search) - 1, 0, (struct sockaddr *)&gw, sizeof(gw));
        sendto(s, search, sizeof(search) - 1, 0, (struct sockaddr *)&group, sizeof(group));
        uint64_t end = ml_get_time_ms() + 1500;
        for (uint64_t now; !found && (now = ml_get_time_ms()) < end;) {
            struct sockaddr_in from;
            socklen_t fl = sizeof(from);
            recv_timeout(s, (uint32_t)(end - now));
            int r = recvfrom(s, buf, HTTP_MAX, 0, (struct sockaddr *)&from, &fl);
            if (r < 0) break;
            /* Anyone on the LAN can answer, and could name any address */
            if (from.sin_addr.s_addr != gw.sin_addr.s_addr) continue;
            found = ml_upnp_parse_discovery(buf, (size_t)r, desc) && desc->ip == n->gw;
        }
    }
    close(s);
    return found;
}

static bool try_upnp(microlink_t *ml, const net_t *n, uint16_t want, upnp_t *u, ml_portmap_grant_t *out) {
    bool ok = false;
    ml_upnp_url_t desc;
    const char *body;
    size_t len;
    char *buf = ml_psram_malloc(HTTP_MAX);
    if (!buf || !upnp_discover(ml, n, buf, &desc)) goto out;

    /* A router can list several WAN connections, of which one is in use */
    for (int i = 0; i < 4 && !ok && !ml_shutdown_requested(ml); i++) {
        if (http(ml, &desc, buf, ml_upnp_build_get(buf, HTTP_MAX, &desc), &body, &len) != 200 ||
            !ml_upnp_parse_description(body, len, i, &desc, u->type, &u->control)) break;
        if (http(ml, &u->control, buf, ml_upnp_build_get_ip(buf, HTTP_MAX, &u->control, u->type), &body, &len) != 200 ||
            !ml_upnp_parse_external_ip(body, len, &out->ip) || !ml_portmap_ip_is_public(out->ip)) continue;

        /* If the port is taken, try the next ones (so that we end up with the
         * same one after a restart), then any */
        for (int t = 0; t < 6 && !ok; t++) {
            uint16_t port = t < 4 && want <= 65000 ? (uint16_t)(want + t) : (uint16_t)(20000 + esp_random() % 40000);
            size_t rl = ml_upnp_build_add(buf, HTTP_MAX, &u->control, u->type, n->ip, n->port, port, LEASE_S);
            int status = http(ml, &u->control, buf, rl, &body, &len);
            if (status == 200) {
                out->port = port;
                out->lifetime_s = LEASE_S;
                ok = true;
            } else {
                int err = status ? ml_upnp_parse_error(body, len) : 0;
                ESP_LOGD(TAG, "UPnP: AddPortMapping %u failed: HTTP %d, error %d", port, status, err);
                if (!ml_upnp_error_is_conflict(err)) break;
            }
        }
    }
out:
    free(buf);
    return ok;
}

static bool try_method(microlink_t *ml, int method, const net_t *n, uint16_t want, upnp_t *u, ml_portmap_grant_t *g) {
    memset(g, 0, sizeof(*g));
    bool ok = method == M_UPNP ? try_upnp(ml, n, want, u, g) : try_datagram(ml, method, n, want, g);
    if (ok && !ml_portmap_ip_is_public(g->ip)) {
        ESP_LOGD(TAG, "%s: the router has no public address itself", METHOD_NAME[method]);
        return false;
    }
    return ok && g->port != 0 && g->lifetime_s != 0;
}

/* Give the port back, so that it is closed when port mapping is turned off.
 * Best effort: waits for an answer only briefly, the lease runs out anyway. */
static void release(const microlink_t *ml, int method, const net_t *n, uint16_t external_port, const upnp_t *u) {
    if (method == M_UPNP) {
        const char *body;
        size_t len;
        char *buf = ml_psram_malloc(HTTP_MAX);
        if (buf) http(NULL, &u->control, buf,
                      ml_upnp_build_delete(buf, HTTP_MAX, &u->control, u->type, external_port), &body, &len);
        free(buf);
        return;
    }
    uint8_t req[ML_PCP_MAP_LEN], nonce[ML_PCP_NONCE_LEN], answer[64];
    size_t req_len = method == M_PCP ? ML_PCP_MAP_LEN : ML_PMP_MAP_LEN;
    if (method == M_PCP) {
        pcp_nonce(ml, nonce);
        ml_pcp_build_map(req, n->ip, nonce, n->port, 0, 0);
    } else {
        ml_pmp_build_map(req, n->port, 0, 0);
    }
    struct sockaddr_in gw = addr_of(n->gw, ML_PORTMAP_PORT);
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return;
    recv_timeout(s, 250);
    if (connect(s, (struct sockaddr *)&gw, sizeof(gw)) == 0) {
        for (int i = 0; i < 2; i++) {
            if (send(s, req, req_len, 0) < 0 || recv(s, answer, sizeof(answer), 0) > 0) break;
        }
    }
    close(s);
}

/* ---- Task ---- */

static void portmap_task(void *arg) {
    microlink_t *ml = arg;
    net_t net = { 0 };
    upnp_t upnp = { 0 };
    int method = M_NONE;
    bool said_none = false;
    unsigned failures = 0;
    uint64_t next = 0, expires = 0;

    while (!(xEventGroupWaitBits(ml->events, ML_EVT_SHUTDOWN_REQUEST, pdFALSE, pdFALSE, pdMS_TO_TICKS(1000)) &
             ML_EVT_SHUTDOWN_REQUEST)) {
        net_t n = { 0 };
        uint64_t now = ml_get_time_ms();
        bool online = current_net(ml, &n);
        bool restart = __atomic_exchange_n(&ml->portmap.restart, false, __ATOMIC_ACQ_REL);
        if (!online || restart || n.ip != net.ip || n.gw != net.gw || n.port != net.port) {
            publish(ml, 0, 0, M_NONE);
            net = n;
            method = M_NONE;
            said_none = false;
            failures = 0;
            next = expires = 0;
            if (!online) continue;
        }
        if (expires && now >= expires) {
            publish(ml, 0, 0, M_NONE);
            expires = 0;
        }
        if (now < next) continue;

        /* Ask for the external port we have, else for our own number */
        uint16_t want = expires ? ml->portmap.port : net.port;
        ml_portmap_grant_t g;
        bool ok = method != M_NONE && try_method(ml, method, &net, want, &upnp, &g);
        for (int m = M_PCP; !ok && m <= M_UPNP && !ml_shutdown_requested(ml); m++) {
            if (m == method) continue;
            ok = try_method(ml, m, &net, want, &upnp, &g);
            if (ok) method = m;
        }
        now = ml_get_time_ms();
        if (ok) {
            uint64_t life = (uint64_t)(g.lifetime_s < LEASE_S ? g.lifetime_s : LEASE_S) * 1000;
            expires = now + life;
            next = now + (life / 2 < RENEW_MAX_MS ? life / 2 : RENEW_MAX_MS);
            failures = 0;
            /* The network may have changed while we were asking */
            if (!__atomic_load_n(&ml->portmap.restart, __ATOMIC_ACQUIRE)) publish(ml, g.ip, g.port, (uint8_t)method);
        } else {
            failures++;
            next = now + (expires || failures < 3 ? RETRY_SOON_MS : RETRY_MS);
            if (!expires && !said_none && !ml_shutdown_requested(ml)) {
                ESP_LOGI(TAG, "No port mapping from the router (tried PCP, NAT-PMP, UPnP)");
                said_none = true;
            }
        }
    }

    net_t n;
    if (expires && current_net(ml, &n) && n.ip == net.ip && n.gw == net.gw) {
        release(ml, method, &net, ml->portmap.port, &upnp);
        ESP_LOGI(TAG, "Port mapping released");
    }
    ESP_LOGD(TAG, "Exiting, %u bytes of stack never used", (unsigned)uxTaskGetStackHighWaterMark(NULL));
    /* As ml_task_exit(): after this ml may be freed. The stack has caps. */
    __atomic_fetch_and(&ml->tasks_alive, ~ML_TASK_BIT_PORTMAP, __ATOMIC_RELEASE);
    vTaskDeleteWithCaps(NULL);
}

void ml_portmap_start(microlink_t *ml) {
    ml->portmap.restart = false;
    __atomic_fetch_or(&ml->tasks_alive, ML_TASK_BIT_PORTMAP, __ATOMIC_RELEASE);
    if (xTaskCreateWithCaps(portmap_task, "ml_portmap", STACK_BYTES, ml, 2, NULL,
                            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) == pdPASS ||
        xTaskCreateWithCaps(portmap_task, "ml_portmap", STACK_BYTES, ml, 2, NULL,
                            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) == pdPASS) return;
    __atomic_fetch_and(&ml->tasks_alive, ~ML_TASK_BIT_PORTMAP, __ATOMIC_RELEASE);
    ESP_LOGW(TAG, "No memory for the port mapping task");
}
