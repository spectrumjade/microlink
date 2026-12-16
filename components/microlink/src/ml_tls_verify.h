/**
 * @file ml_tls_verify.h
 * @brief Certificate verification for the DERP and control plane TLS sessions
 */

#pragma once

#include "esp_err.h"
#include "mbedtls/ssl.h"

/**
 * @brief Verify the server against ESP-IDF's CA bundle
 *
 * esp_crt_bundle_attach(), plus: with CONFIG_MBEDTLS_HAVE_TIME_DATE, the
 * certificates' dates only count once the system clock has been set. A device
 * without a clock battery starts in 1970, where every certificate is "not yet
 * valid", and it may need this connection whether or not it can reach a time
 * server. Everything else is checked either way.
 */
esp_err_t ml_tls_verify_attach(mbedtls_ssl_config *conf);
