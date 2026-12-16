/**
 * @file ml_tls_verify.c
 * @brief Certificate verification for the DERP and control plane TLS sessions
 */

#include "sdkconfig.h"

#if CONFIG_MBEDTLS_CERTIFICATE_BUNDLE

#include "ml_tls_verify.h"

#include <time.h>

#include "esp_crt_bundle.h"
#include "mbedtls/x509_crt.h"

#if CONFIG_MBEDTLS_HAVE_TIME_DATE

/* 2025-01-01T00:00:00Z: an earlier clock has not been set */
#define ML_TLS_MIN_CLOCK 1735689600LL

typedef int (*verify_cb_t)(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags);

/* The bundle's callback: the same function for every session */
static verify_cb_t s_bundle_verify;

static int verify_cb(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    /* Before the bundle's callback, not after the handshake: it looks for the
     * root certificate only if "not trusted" is the one problem left, and
     * leaves the flags alone otherwise. */
    if ((long long)time(NULL) < ML_TLS_MIN_CLOCK) {
        *flags &= ~(uint32_t)(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE);
    }
    return s_bundle_verify(ctx, crt, depth, flags);
}

#endif

esp_err_t ml_tls_verify_attach(mbedtls_ssl_config *conf) {
    esp_err_t err = esp_crt_bundle_attach(conf);
#if CONFIG_MBEDTLS_HAVE_TIME_DATE
    if (err != ESP_OK) return err;
    s_bundle_verify = conf->MBEDTLS_PRIVATE(f_vrfy);
    if (!s_bundle_verify) return ESP_FAIL;
    mbedtls_ssl_conf_verify(conf, verify_cb, conf->MBEDTLS_PRIVATE(p_vrfy));
#endif
    return err;
}

#endif /* CONFIG_MBEDTLS_CERTIFICATE_BUNDLE */
