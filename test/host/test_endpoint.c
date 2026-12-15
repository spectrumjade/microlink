/* Host tests for ml_endpoint (peer addresses, IPv4 and IPv6). */
#include <stdio.h>
#include <string.h>
#include "ml_endpoint.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static ml_ep_t ep(const char *s) {
    ml_ep_t e = { 0 };
    if (!ml_ep_parse(s, &e)) { fprintf(stderr, "FAIL parse %s\n", s); failures++; }
    return e;
}
static bool bad(const char *s) { ml_ep_t e; return !ml_ep_parse(s, &e); }
static bool roundtrip(const char *s) {
    char b[ML_EP_STRLEN];
    ml_ep_t e = ep(s);
    return strcmp(ml_ep_format(&e, b), s) == 0;
}

int main(void) {
    CHECK(roundtrip("203.0.113.5:41641"));
    CHECK(roundtrip("[2001:db8::1]:41641"));
    CHECK(roundtrip("[2001:db8:1111:2222:3333:4444:5555:6666]:65535"));
    ml_ep_t full = ep("[2001:0db8:0000:0000:0000:0000:0000:0001]:41641"), brief = ep("[2001:db8::1]:41641");
    CHECK(ml_ep_eq(&full, &brief));
    CHECK(bad("") && bad(NULL) && bad("1.2.3.4") && bad("1.2.3.4:") && bad("1.2.3.4:0") && bad("1.2.3.4:65536"));
    CHECK(bad("1.2.3.4:5x") && bad("1.2.3:5") && bad("1.2.3.256:5") && bad(":5") && bad("host:5"));
    CHECK(bad("[2001:db8::1]") && bad("[2001:db8::1]5") && bad("[]:5") && bad("[2001:db8::1") && bad("2001:db8::1:5"));
    CHECK(bad("[fe80::1%eth0]:5") && bad("[1.2.3.4]:5"));
    CHECK(bad("[2001:0db8:0000:0000:0000:0000:0000:0001:0000:0000:0000]:5"));

    ml_ep_t v4 = ep("10.1.2.3:7"), none = { 0 };
    CHECK(ml_ep_is_v4(&v4) && ml_ep_v4(&v4) == 0x0a010203 && v4.port == 7);
    CHECK(!ml_ep_is_v4(&brief) && ml_ep_v4(&brief) == 0);
    /* a mapped address from the wire is the same endpoint as the IPv4 one */
    const uint8_t wire[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 1, 2, 3 };
    ml_ep_t mapped = ml_ep_from_v6(wire, 7);
    CHECK(ml_ep_eq(&mapped, &v4) && ml_ep_is_v4(&mapped));
    CHECK(ml_ep_is_set(&v4) && ml_ep_is_set(&brief) && !ml_ep_is_set(&none));
    ml_ep_t zero4 = ml_ep_from_v4(0, 5), noport = ml_ep_from_v4(0x0a010203, 0);
    CHECK(!ml_ep_is_set(&zero4) && !ml_ep_is_set(&noport));

    ml_ep_t a = ep("172.16.0.1:1"), b = ep("172.32.0.1:1"), c = ep("192.168.9.9:1"), d = ep("[fd00::1]:1");
    CHECK(ml_ep_is_private(&v4) && ml_ep_is_private(&a) && ml_ep_is_private(&c) && ml_ep_is_private(&d));
    CHECK(!ml_ep_is_private(&b) && !ml_ep_is_private(&brief));

    ml_ep_t pub = ep("203.0.113.5:1");
    CHECK(ml_ep_better(&v4, 20, &pub, 20, 10) && !ml_ep_better(&pub, 20, &v4, 20, 10));      /* LAN wins */
    CHECK(ml_ep_better(&brief, 20, &pub, 20, 10) && !ml_ep_better(&pub, 20, &brief, 20, 10)); /* IPv6 wins a tie */
    CHECK(ml_ep_better(&v4, 20, &brief, 20, 10));                                             /* LAN over public IPv6 */
    CHECK(ml_ep_better(&pub, 20, &brief, 60, 10));                                            /* unless clearly slower */
    CHECK(!ml_ep_better(&b, 20, &pub, 20, 10) && !ml_ep_better(&b, 15, &pub, 20, 10));        /* equal or noise: keep */
    CHECK(!ml_ep_better(&b, 0, &pub, 0, 10));

    if (failures) { fprintf(stderr, "%d check(s) failed\n", failures); return 1; }
    printf("all endpoint tests passed\n");
    return 0;
}
