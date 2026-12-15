/* Host tests for ml_portmap_proto (PCP, NAT-PMP, UPnP messages). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ml_portmap_proto.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)
#define IP(a, b, c, d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))

static const uint8_t NONCE[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

static void test_public(void) {
    CHECK(ml_portmap_ip_is_public(IP(203, 0, 113, 5)) && ml_portmap_ip_is_public(IP(100, 63, 0, 1)));
    CHECK(ml_portmap_ip_is_public(IP(100, 128, 0, 1)) && ml_portmap_ip_is_public(IP(172, 32, 0, 1)));
    CHECK(!ml_portmap_ip_is_public(0) && !ml_portmap_ip_is_public(IP(10, 0, 0, 1)));
    CHECK(!ml_portmap_ip_is_public(IP(100, 64, 0, 1)) && !ml_portmap_ip_is_public(IP(100, 127, 9, 9)));
    CHECK(!ml_portmap_ip_is_public(IP(192, 168, 1, 1)) && !ml_portmap_ip_is_public(IP(172, 16, 0, 1)));
    CHECK(!ml_portmap_ip_is_public(IP(169, 254, 1, 1)) && !ml_portmap_ip_is_public(IP(127, 0, 0, 1)));
    CHECK(!ml_portmap_ip_is_public(IP(224, 0, 0, 1)) && !ml_portmap_ip_is_public(0xFFFFFFFFu));
}

static void test_pcp(void) {
    uint8_t q[ML_PCP_MAP_LEN], a[ML_PCP_MAP_LEN];
    ml_portmap_grant_t g = {0};
    ml_pcp_build_map(q, IP(192, 168, 1, 9), NONCE, 51820, 51821, 7200);
    CHECK(q[0] == 2 && q[1] == 1 && q[6] == 0x1c && q[7] == 0x20);
    CHECK(q[18] == 0xff && q[19] == 0xff && q[20] == 192 && q[23] == 9);
    CHECK(q[36] == 17 && q[40] == 0xca && q[41] == 0x6c && q[42] == 0xca && q[43] == 0x6d);
    CHECK(q[54] == 0xff && q[55] == 0xff && q[56] == 0);
    CHECK(ml_pcp_parse_map(q, sizeof(q), NONCE, 51820, &g) == -1);      /* our own request */

    memcpy(a, q, sizeof(a));
    a[1] = 0x81;
    a[56] = 203; a[57] = 0; a[58] = 113; a[59] = 5;
    CHECK(ml_pcp_parse_map(a, sizeof(a), NONCE, 51820, &g) == 0);
    CHECK(g.ip == IP(203, 0, 113, 5) && g.port == 51821 && g.lifetime_s == 7200);
    for (size_t n = 0; n < sizeof(a); n++) CHECK(ml_pcp_parse_map(a, n, NONCE, 51820, &g) == -1);
    CHECK(ml_pcp_parse_map(a, sizeof(a), NONCE, 1, &g) == -1);
    a[24] ^= 1; CHECK(ml_pcp_parse_map(a, sizeof(a), NONCE, 51820, &g) == -1); a[24] ^= 1;
    a[44] = 0x20; CHECK(ml_pcp_parse_map(a, sizeof(a), NONCE, 51820, &g) == -1); a[44] = 0;   /* IPv6 */
    a[3] = 2; CHECK(ml_pcp_parse_map(a, sizeof(a), NONCE, 51820, &g) == 2);      /* not authorized */
    CHECK(ml_pcp_parse_map(a, 24, NONCE, 51820, &g) == 2);
    const uint8_t pmp_only[8] = {0, 0x80, 0, 1};
    CHECK(ml_pcp_parse_map(pmp_only, sizeof(pmp_only), NONCE, 51820, &g) == 1);
}

static void test_pmp(void) {
    /* MiniUPnPd, with a documentation address */
    uint8_t addr[12] = {0, 0x80, 0, 0, 0, 0, 0, 0xa5, 203, 0, 113, 5}, q[ML_PMP_MAP_LEN];
    uint8_t map[16] = {0, 0x81, 0, 0, 0, 0, 0, 0xa5, 0xca, 0x6c, 0x12, 0x34, 0, 0, 0x1c, 0x20};
    uint32_t ip = 0;
    ml_portmap_grant_t g = {0};
    CHECK(ml_pmp_parse_addr(addr, 12, &ip) == 0 && ip == IP(203, 0, 113, 5));
    for (size_t n = 0; n < 12; n++) CHECK(ml_pmp_parse_addr(addr, n, &ip) == -1);
    addr[3] = 3; CHECK(ml_pmp_parse_addr(addr, 12, &ip) == 3);
    ml_pmp_build_map(q, 51820, 51820, 7200);
    CHECK(q[0] == 0 && q[1] == 1 && q[4] == 0xca && q[5] == 0x6c && q[6] == 0xca && q[7] == 0x6c && q[10] == 0x1c);
    CHECK(ml_pmp_parse_map(map, 16, 51820, &g) == 0 && g.port == 0x1234 && g.lifetime_s == 7200 && g.ip == 0);
    for (size_t n = 0; n < 16; n++) CHECK(ml_pmp_parse_map(map, n, 51820, &g) == -1);
    CHECK(ml_pmp_parse_map(map, 16, 1, &g) == -1);
    map[3] = 2; CHECK(ml_pmp_parse_map(map, 8, 51820, &g) == 2);
}

static bool url(const char *s, ml_upnp_url_t *u) { return ml_upnp_parse_url(s, strlen(s), u); }

static void test_upnp_discovery(void) {
    ml_upnp_url_t u;
    CHECK(url("http://10.13.37.1:2189/rootDesc.xml", &u) && u.ip == IP(10, 13, 37, 1) && u.port == 2189 &&
          strcmp(u.path, "/rootDesc.xml") == 0);
    CHECK(url("HTTP://1.2.3.4", &u) && u.port == 80 && strcmp(u.path, "/") == 0);
    CHECK(!url("https://1.2.3.4/", &u) && !url("http://router/", &u) && !url("http://1.2.3/", &u) && !url("", &u));
    CHECK(!url("http://1.2.3.4:0/", &u) && !url("http://1.2.3.4:65536/", &u) && !url("http://1.2.3.4:/", &u));
    CHECK(!url("http://1.2.3.256/", &u) && !url("http://1.2.3.4x/", &u) && !url("http://1.2.3.4@5.6.7.8/", &u));
    CHECK(!url("http://1.2.3.4/a b", &u) && !url("http://1.2.3.4/a\r\nX: y", &u));
    char big[200];
    memset(big, 'a', sizeof(big));
    memcpy(big, "http://1.2.3.4/", 15);
    CHECK(!ml_upnp_parse_url(big, sizeof(big), &u));

    const char *ok = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nST: x\r\nEXT:\r\n"
                     "Location:  http://10.13.37.1:2189/rootDesc.xml \r\n\r\n";
    CHECK(ml_upnp_parse_discovery(ok, strlen(ok), &u) && u.port == 2189 && strcmp(u.path, "/rootDesc.xml") == 0);
    const char *none = "HTTP/1.1 200 OK\r\nX-LOCATION: http://1.2.3.4/\r\n\r\n", *bad = "HTTP/1.1 404 no\r\nLOCATION: http://1.2.3.4/\r\n\r\n";
    CHECK(!ml_upnp_parse_discovery(none, strlen(none), &u) && !ml_upnp_parse_discovery(bad, strlen(bad), &u));
}

#define SVC(t, c) "<service><serviceType>" t "</serviceType><serviceId>x</serviceId><controlURL>" c "</controlURL></service>"

static void test_upnp_description(void) {
    static const char xml[] = "<?xml version=\"1.0\"?><root><serviceList>"
        SVC("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "/ctl/CmnIfCfg")
        SVC("urn:schemas-upnp-org:service:WANIPConnection:2", "/ctl/IPConn")
        SVC("urn:schemas-upnp-org:service:WANIPConnection:1", "http://9.9.9.9/evil")
        SVC("urn:x:service:WANIPConnection:1\"><x", "/inject")
        SVC("urn:schemas-upnp-org:service:WANPPPConnection:1", "ppp")
        SVC("urn:schemas-upnp-org:service:WANIPConnection:1", "http://10.13.37.1:81/abs")
        "</serviceList></root>";
    ml_upnp_url_t base = {IP(10, 13, 37, 1), 2189, "/rootDesc.xml"}, c;
    char t[ML_UPNP_TYPE_MAX];
    size_t n = sizeof(xml) - 1;
    CHECK(ml_upnp_parse_description(xml, n, 0, &base, t, &c));
    CHECK(strcmp(t, "urn:schemas-upnp-org:service:WANIPConnection:2") == 0 && strcmp(c.path, "/ctl/IPConn") == 0 && c.port == 2189);
    CHECK(ml_upnp_parse_description(xml, n, 1, &base, t, &c) && strcmp(c.path, "/ppp") == 0);
    CHECK(ml_upnp_parse_description(xml, n, 2, &base, t, &c) && strcmp(c.path, "/abs") == 0 && c.port == 81);
    CHECK(!ml_upnp_parse_description(xml, n, 3, &base, t, &c));
    /* Cut off anywhere: no read past the end (run with ASan) */
    for (size_t i = 0; i < n; i++) {
        char *cut = malloc(i ? i : 1);
        memcpy(cut, xml, i);
        (void)ml_upnp_parse_description(cut, i, 9, &base, t, &c);
        free(cut);
    }
}

static void check_request(const char *buf, size_t n, const char *action) {
    const char *body = strstr(buf, "\r\n\r\n"), *cl = strstr(buf, "Content-Length: ");
    CHECK(n > 0 && n == strlen(buf) && body && cl);
    if (body && cl) CHECK((size_t)atoi(cl + 16) == strlen(body + 4));
    CHECK(strstr(buf, action) != NULL);
}

static void test_upnp_soap(void) {
    ml_upnp_url_t c = {IP(10, 13, 37, 1), 2189, "/ctl/IPConn"};
    const char *type = "urn:schemas-upnp-org:service:WANIPConnection:2";
    char b[2048];
    size_t n = ml_upnp_build_get(b, sizeof(b), &c);
    CHECK(n == strlen(b) && strncmp(b, "GET /ctl/IPConn HTTP/1.0\r\nHost: 10.13.37.1:2189\r\n", 49) == 0);
    n = ml_upnp_build_get_ip(b, sizeof(b), &c, type);
    check_request(b, n, "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:2#GetExternalIPAddress\"\r\n");
    n = ml_upnp_build_add(b, sizeof(b), &c, type, IP(10, 13, 37, 140), 51820, 40000, 7200);
    check_request(b, n, "#AddPortMapping\"\r\n");
    CHECK(strstr(b, "<NewExternalPort>40000<") && strstr(b, "<NewInternalPort>51820<") && strstr(b, "<NewProtocol>UDP<"));
    CHECK(strstr(b, "<NewInternalClient>10.13.37.140<") && strstr(b, "<NewLeaseDuration>7200<"));
    CHECK(ml_upnp_build_add(b, n, &c, type, 1, 51820, 40000, 7200) == 0 || strlen(b) < n);
    CHECK(ml_upnp_build_get_ip(b, 100, &c, type) == 0);
    n = ml_upnp_build_delete(b, sizeof(b), &c, type, 40000);
    check_request(b, n, "#DeletePortMapping\"\r\n");
    CHECK(strstr(b, "<NewExternalPort>40000<") && strstr(b, "<NewProtocol>UDP<"));

    const char *body;
    const char *ans = "HTTP/1.0 200 OK\r\nServer: x\r\n\r\n<s:Body><u:R><NewExternalIPAddress>203.0.113.5</NewExternalIPAddress></u:R></s:Body>";
    uint32_t ip = 0;
    CHECK(ml_upnp_http_status(ans, strlen(ans), &body) == 200);
    CHECK(ml_upnp_parse_external_ip(body, strlen(body), &ip) && ip == IP(203, 0, 113, 5));
    const char *empty = "<NewExternalIPAddress></NewExternalIPAddress>", *junk = "<NewExternalIPAddress>1.2.3.4.5</NewExternalIPAddress>";
    CHECK(!ml_upnp_parse_external_ip(empty, strlen(empty), &ip) && !ml_upnp_parse_external_ip(junk, strlen(junk), &ip));
    const char *fault = "HTTP/1.1 500 Internal Server Error\r\n\r\n<detail><UPnPError><errorCode>718</errorCode></UPnPError></detail>";
    CHECK(ml_upnp_http_status(fault, strlen(fault), &body) == 500);
    CHECK(ml_upnp_parse_error(body, strlen(body)) == 718 && ml_upnp_parse_error("x", 1) == 0);
    CHECK(ml_upnp_error_is_conflict(718) && ml_upnp_error_is_conflict(729) && !ml_upnp_error_is_conflict(725) && !ml_upnp_error_is_conflict(0));
    CHECK(ml_upnp_http_status("", 0, &body) == 0 && ml_upnp_http_status("SSH-2.0-OpenSSH", 15, &body) == 0);
}

int main(void) {
    test_public();
    test_pcp();
    test_pmp();
    test_upnp_discovery();
    test_upnp_description();
    test_upnp_soap();
    if (failures) { fprintf(stderr, "%d check(s) failed\n", failures); return 1; }
    printf("all port mapping tests passed\n");
    return 0;
}
