/*
 * (c) 2025, Infineon Technologies AG, or an affiliate of Infineon
 * Technologies AG. All rights reserved.
 * This software, associated documentation and materials ("Software") is
 * owned by Infineon Technologies AG or one of its affiliates ("Infineon")
 * and is protected by and subject to worldwide patent protection, worldwide
 * copyright laws, and international treaty provisions. Therefore, you may use
 * this Software only as provided in the license agreement accompanying the
 * software package from which you obtained this Software. If no license
 * agreement applies, then any use, reproduction, modification, translation, or
 * compilation of this Software is prohibited without the express written
 * permission of Infineon.
 *
 * Disclaimer: UNLESS OTHERWISE EXPRESSLY AGREED WITH INFINEON, THIS SOFTWARE
 * IS PROVIDED AS-IS, WITH NO WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
 * INCLUDING, BUT NOT LIMITED TO, ALL WARRANTIES OF NON-INFRINGEMENT OF
 * THIRD-PARTY RIGHTS AND IMPLIED WARRANTIES SUCH AS WARRANTIES OF FITNESS FOR A
 * SPECIFIC USE/PURPOSE OR MERCHANTABILITY.
 * Infineon reserves the right to make changes to the Software without notice.
 * You are responsible for properly designing, programming, and testing the
 * functionality and safety of your intended application of the Software, as
 * well as complying with any legal requirements related to its use. Infineon
 * does not guarantee that the Software will be free from intrusion, data theft
 * or loss, or other breaches ("Security Breaches"), and Infineon shall have
 * no liability arising out of any Security Breaches. Unless otherwise
 * explicitly approved by Infineon, the Software may not be used in any
 * application where a failure of the Product or any consequences of the use
 * thereof can reasonably be expected to result in personal injury.
 */

/** @file
 *  Defines the TLS Interface using wolfSSL.
 *
 *  This file provides prototypes of functions for establishing
 *  TLS connections with a remote host using wolfSSL.
 *
 */

#include "cy_tls.h"
#if defined (COMPONENT_MTB_HAL)
#include "mtb_hal.h"
#else
#include "cyhal.h"
#endif
#include "cyabs_rtos.h"
#include "cy_log.h"
#include "cy_result_mw.h"

/* wolfSSL includes */
#ifndef WOLFSSL_USER_SETTINGS
#include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/types.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>

#include "cy_secure_socket_wolfssl_version.h"
#include "cy_tls_private.h"

#if (defined (CY_DEVICE_SECURE) && !defined (CY_SECURE_SOCKETS_PKCS_SUPPORT)) || defined(CYBSP_ETHERNET_CAPABLE)
#include "cy_network_mw_core.h"
#endif

#ifdef COMPONENT_4390X
extern cy_rslt_t cy_prng_get_random( void* buffer, uint32_t buffer_length );
#endif

#ifdef ENABLE_SECURE_SOCKETS_LOGS
#define tls_cy_log_msg cy_log_msg
#else
#define tls_cy_log_msg(a,b,c,...)
#endif

#ifndef WOLFSSL_VERBOSE
#define WOLFSSL_VERBOSE 0
#endif

typedef struct cy_tls_context_wolfssl
{
    const char                 *server_name;
    const char                 *rootca_certificate;
    uint32_t                    rootca_certificate_length;
    const char                **alpn_protocols;
    uint32_t                    alpn_protocols_count;
    bool                        tls_handshake_successful;
    cy_network_send_t           cy_tls_network_send;
    cy_network_recv_t           cy_tls_network_recv;
    void                       *caller_context;
    const void                 *tls_identity;
    int                         auth_mode;
    unsigned char               mfl_code;
    const char                **alpn_list;
    char                       *hostname;
    cy_tls_keys_t               export_key;
    WOLFSSL_CTX                *ssl_ctx;
    WOLFSSL                    *ssl;

#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
    bool                        load_rootca_from_ram;
    bool                        load_device_cert_key_from_ram;
#endif

} cy_tls_context_wolfssl_t;

typedef struct
{
    unsigned char              *certificate_der;
    uint32_t                    certificate_der_len;
    unsigned char              *private_key_der;
    uint32_t                    private_key_der_len;
    uint8_t                     is_client_auth;
    uint32_t                    opaque_private_key_id;
} cy_tls_identity_t;

static unsigned char *root_ca_certificates = NULL;
static uint32_t root_ca_certificates_len = 0;

static int init_ref_count = 0;

static int custom_min_rsa_bits = 2048;

static cy_mutex_t tls_mutex;
static bool tls_mutex_initialized = false;

#define SS_MEMCPY(dst, src, len)        \
    if(len > 0)                         \
    {                                   \
        memcpy(dst, src, len);          \
    }

/*-----------------------------------------------------------*/
/*
 * wolfSSL mutex helper functions.
 *
 * These provide thread-safe access to shared state (init_ref_count,
 * root_ca_certificates) in the secure sockets layer, analogous to
 * the MBEDTLS_THREADING_ALT implementation in the mbedTLS port.
 *
 * Note: wolfSSL internal thread safety is controlled separately via
 * user_settings.h (define FREERTOS for FreeRTOS, or WOLFSSL_USER_MUTEX
 * for custom mutex). These helpers only protect the cy_tls.c layer.
 */
static void cy_wolfssl_mutex_init(void)
{
    if(!tls_mutex_initialized)
    {
        if(CY_RSLT_SUCCESS != cy_rtos_init_mutex(&tls_mutex))
        {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfssl_threading_mutex init failed\r\n");
        }
        else
        {
            tls_mutex_initialized = true;
        }
    }
}

static void cy_wolfssl_mutex_free(void)
{
    if(tls_mutex_initialized)
    {
        if(CY_RSLT_SUCCESS != cy_rtos_deinit_mutex(&tls_mutex))
        {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfssl_threading_mutex deinit failed\r\n");
        }
        tls_mutex_initialized = false;
    }
}

static int cy_wolfssl_mutex_lock(void)
{
    if(!tls_mutex_initialized)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfssl_threading_mutex is not initialized\r\n");
        return -1;
    }

    cy_rtos_get_mutex(&tls_mutex, CY_RTOS_NEVER_TIMEOUT);
    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "wolfssl_mutex locked\r\n");

    return CY_RSLT_SUCCESS;
}

static int cy_wolfssl_mutex_unlock(void)
{
    if(!tls_mutex_initialized)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfssl_threading_mutex is not initialized\r\n");
        return -1;
    }

    cy_rtos_set_mutex(&tls_mutex);
    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "wolfssl_mutex un-locked\r\n");

    return CY_RSLT_SUCCESS;
}


/*
 * wolfSSL send callback - bridges wolfSSL to network layer.
 * Returns bytes sent or wolfSSL error code.
 */
static int cy_tls_wolfssl_send_cb(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    cy_tls_context_wolfssl_t *tls_ctx = (cy_tls_context_wolfssl_t *)ctx;
    cy_rslt_t result;
    uint32_t bytes_sent = 0;

    if(tls_ctx == NULL || buf == NULL || sz <= 0)
    {
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    result = tls_ctx->cy_tls_network_send(tls_ctx->caller_context, (const unsigned char *)buf, (uint32_t)sz, &bytes_sent);
    
    if(result == CY_RSLT_SUCCESS)
    {
        return (int)bytes_sent;
    }
    else if(result == CY_RSLT_MODULE_TLS_TIMEOUT)
    {
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    }
    else if(result == CY_RSLT_MODULE_TLS_CONNECTION_CLOSED)
    {
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    else if(result == CY_RSLT_MODULE_TLS_SOCKET_NOT_CONNECTED)
    {
        return WOLFSSL_CBIO_ERR_CONN_RST;
    }

    return WOLFSSL_CBIO_ERR_GENERAL;
}

/*
 * wolfSSL receive callback - bridges wolfSSL to network layer.
 * Returns bytes received, WANT_READ for no data, or wolfSSL error code.
 */
static int cy_tls_wolfssl_recv_cb(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    cy_tls_context_wolfssl_t *tls_ctx = (cy_tls_context_wolfssl_t *)ctx;
    cy_rslt_t result;
    uint32_t bytes_received = 0;

    if(tls_ctx == NULL || buf == NULL || sz <= 0)
    {
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    result = tls_ctx->cy_tls_network_recv(tls_ctx->caller_context, (unsigned char *)buf, (uint32_t)sz, &bytes_received);
    
    if(result == CY_RSLT_SUCCESS)
    {
        return (bytes_received == 0) ? WOLFSSL_CBIO_ERR_WANT_READ : (int)bytes_received;
    }
    else if(result == CY_RSLT_MODULE_TLS_TIMEOUT)
    {
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    }
    else if(result == CY_RSLT_MODULE_TLS_CONNECTION_CLOSED)
    {
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    else if(result == CY_RSLT_MODULE_TLS_SOCKET_NOT_CONNECTED)
    {
        return WOLFSSL_CBIO_ERR_CONN_RST;
    }

    return WOLFSSL_CBIO_ERR_GENERAL;
}

#if defined(WOLFSSL_USER_CURRTIME)
/*
 * Provides current system time for certificate validation.
 */
time_t wolfssl_user_currtime(time_t *timer)
{
    time_t current_time;
    
    memset(&current_time, 0, sizeof(current_time));
    current_time = time(&current_time);
    
    if(timer != NULL)
    {
        *timer = current_time;
    }
    
    return current_time;
}
#endif

#if defined(CUSTOM_RAND_GENERATE_SEED) || defined(CUSTOM_RAND_GENERATE_BLOCK)
/*
 * Platform-specific random number generator using hardware TRNG/PRNG.
 */
int cy_wolfssl_generate_random(byte* output, word32 sz)
{
#ifdef COMPONENT_4390X
    cy_rslt_t result = cy_prng_get_random(output, sz);
    if(result != CY_RSLT_SUCCESS)
    {
        return -1;
    }
    return 0;
#elif defined(CY_DEVICE_SECURE)
    size_t olen;
    return cy_network_random_number_generate(output, sz, &olen);
#else
    return 0;
#endif
}
#endif

static cy_rslt_t cy_tls_internal_release_root_ca_certificates(void)
{
    if(root_ca_certificates != NULL)
    {
        free(root_ca_certificates);
        root_ca_certificates = NULL;
        root_ca_certificates_len = 0;
    }
    return CY_RSLT_SUCCESS;
}

static cy_rslt_t cy_tls_internal_load_root_ca_certificates(const char* trusted_ca_certificates, const uint32_t cert_length)
{
    if(trusted_ca_certificates == NULL || cert_length == 0)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    cy_tls_internal_release_root_ca_certificates();

    root_ca_certificates = malloc(cert_length + 1);
    if(root_ca_certificates == NULL)
    {
        return CY_RSLT_MODULE_TLS_OUT_OF_HEAP_SPACE;
    }

    memcpy(root_ca_certificates, trusted_ca_certificates, cert_length);
    root_ca_certificates[cert_length] = '\0';
    root_ca_certificates_len = cert_length;

    return CY_RSLT_SUCCESS;
}

cy_rslt_t cy_tls_release_global_root_ca_certificates(void)
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    cy_wolfssl_mutex_lock();
    result = cy_tls_internal_release_root_ca_certificates();
    cy_wolfssl_mutex_unlock();

    if(result != CY_RSLT_SUCCESS)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_tls_release_global_root_ca_certificates failed\r\n");
    }
    return CY_RSLT_SUCCESS;
}

cy_rslt_t cy_tls_load_global_root_ca_certificates(const char *trusted_ca_certificates, const uint32_t cert_length)
{
    cy_rslt_t result;

    cy_wolfssl_mutex_init();

    cy_wolfssl_mutex_lock();
    result = cy_tls_internal_load_root_ca_certificates(trusted_ca_certificates, cert_length);
    cy_wolfssl_mutex_unlock();

    return result;
}

/*
 * Initialize wolfSSL library with reference counting.
 * Call once before using TLS functions, pair with cy_tls_deinit().
 */
cy_rslt_t cy_tls_init(void)
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    int ret;

    /* Initialize the mutex first (before ref count check) so it's always
     * available for protecting shared state. This matches the mbedTLS pattern
     * where mbedtls_threading_set_alt is called in the memory buffer init. */
    cy_wolfssl_mutex_init();

    cy_wolfssl_mutex_lock();

    if(!init_ref_count)
    {
        ret = wolfSSL_Init();
        if(ret != WOLFSSL_SUCCESS)
        {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_Init failed with error %d\r\n", ret);
            cy_wolfssl_mutex_unlock();
            return CY_RSLT_MODULE_TLS_ERROR;
        }

#ifdef DEBUG_WOLFSSL
        wolfSSL_Debugging_ON();
#endif
    }

    init_ref_count++;

    cy_wolfssl_mutex_unlock();

    return result;
}

/*
 * Deinitialize wolfSSL library.
 * Decrements reference count, cleans up when count reaches zero.
 */
cy_rslt_t cy_tls_deinit(void)
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    cy_wolfssl_mutex_lock();

    if(!init_ref_count)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "library not initialized\n");
        cy_wolfssl_mutex_unlock();
        return CY_RSLT_MODULE_TLS_ERROR;
    }

    init_ref_count--;

    if(init_ref_count == 0)
    {
        /* Cleanup wolfSSL */
        wolfSSL_Cleanup();

#ifdef DEBUG_WOLFSSL
        wolfSSL_Debugging_OFF();
#endif
    }

    cy_wolfssl_mutex_unlock();

    /* Free the mutex only after the last deinit, and only after
     * we've released the lock. */
    if(init_ref_count == 0)
    {
        cy_wolfssl_mutex_free();
    }

    return result;
}

/*
 * Create TLS identity from certificate and private key (PEM or DER format).
 * Used for client authentication or server identity.
 */
cy_rslt_t cy_tls_create_identity(const char *certificate_data, const uint32_t certificate_len, 
                                  const char *private_key, uint32_t private_key_len, void **tls_identity)
{
    cy_tls_identity_t *identity = NULL;

    if(tls_identity == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    if(((certificate_data == NULL) || (certificate_len == 0)) || 
       ((private_key == NULL) || (private_key_len == 0)))
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "certificate or private keys are empty\r\n");
        return CY_RSLT_MODULE_TLS_BAD_INPUT_DATA;
    }

    identity = malloc(sizeof(cy_tls_identity_t));
    if(identity == NULL)
    {
        return CY_RSLT_MODULE_TLS_OUT_OF_HEAP_SPACE;
    }

    memset(identity, 0, sizeof(cy_tls_identity_t));

    identity->certificate_der = malloc(certificate_len + 1);
    if(identity->certificate_der == NULL)
    {
        free(identity);
        return CY_RSLT_MODULE_TLS_OUT_OF_HEAP_SPACE;
    }
    memcpy(identity->certificate_der, certificate_data, certificate_len);
    identity->certificate_der[certificate_len] = '\0';
    identity->certificate_der_len = certificate_len;

    identity->private_key_der = malloc(private_key_len + 1);
    if(identity->private_key_der == NULL)
    {
        free(identity->certificate_der);
        free(identity);
        return CY_RSLT_MODULE_TLS_OUT_OF_HEAP_SPACE;
    }
    memcpy(identity->private_key_der, private_key, private_key_len);
    identity->private_key_der[private_key_len] = '\0';
    identity->private_key_der_len = private_key_len;

    *tls_identity = identity;

    return CY_RSLT_SUCCESS;
}

/*
 * Delete TLS identity and securely erase key material from memory.
 */
cy_rslt_t cy_tls_delete_identity(void *tls_identity)
{
    cy_tls_identity_t *identity = (cy_tls_identity_t *)tls_identity;
    
    if(identity == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    if(identity->certificate_der != NULL)
    {
        memset(identity->certificate_der, 0, identity->certificate_der_len);
        free(identity->certificate_der);
    }

    if(identity->private_key_der != NULL)
    {
        memset(identity->private_key_der, 0, identity->private_key_der_len);
        free(identity->private_key_der);
    }

    free(identity);
    return CY_RSLT_SUCCESS;
}

/*
 * Create TLS context with network callbacks and configuration.
 * Context is not connected - call cy_tls_connect() next.
 */
cy_rslt_t cy_tls_create_context(void **context, cy_tls_params_t *params)
{
    cy_tls_context_wolfssl_t *ctx = NULL;

    if(context == NULL || params == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    ctx = malloc(sizeof(cy_tls_context_wolfssl_t));
    if(ctx == NULL)
    {
        return CY_RSLT_MODULE_TLS_OUT_OF_HEAP_SPACE;
    }
    memset(ctx, 0, sizeof(cy_tls_context_wolfssl_t));
    *context = ctx;

    ctx->cy_tls_network_send = params->network_send;
    ctx->cy_tls_network_recv = params->network_recv;
    ctx->caller_context = params->context;
    ctx->tls_identity = params->tls_identity;
    ctx->rootca_certificate = params->rootca_certificate;
    ctx->rootca_certificate_length = params->rootca_certificate_length;
    ctx->auth_mode = params->auth_mode;
    ctx->alpn_list = params->alpn_list;
    ctx->mfl_code = params->mfl_code;
    ctx->hostname = params->hostname;

#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
    ctx->load_rootca_from_ram = params->load_rootca_from_ram;
    ctx->load_device_cert_key_from_ram = params->load_device_cert_key_from_ram;
#endif

    return CY_RSLT_SUCCESS;
}

/*
 * Convert auth_mode to wolfSSL verify flags.
 * 0=NONE, 1=PEER, 2=PEER+FAIL_IF_NO_CERT
 */
static int cy_tls_convert_to_wolfssl_verify_mode(int auth_mode)
{
    switch(auth_mode)
    {
        case 0: /* MBEDTLS_SSL_VERIFY_NONE equivalent */
            return WOLFSSL_VERIFY_NONE;
        case 1: /* MBEDTLS_SSL_VERIFY_OPTIONAL equivalent */
            return WOLFSSL_VERIFY_PEER;
        case 2: /* MBEDTLS_SSL_VERIFY_REQUIRED equivalent */
            return WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        default:
            return WOLFSSL_VERIFY_PEER;
    }
}

/*-----------------------------------------------------------*/
#if defined(WOLFSSL_TLS13) && defined(HAVE_SUPPORTED_CURVES)

#ifdef ENABLE_PQC_TLS
/*
 * Configure Post-Quantum (ML-KEM) and hybrid ECC+PQC key shares for TLS 1.3.
 * Generates key share for highest-priority group, advertises all supported groups.
 */
static cy_rslt_t cy_tls_set_pqc_key_share(WOLFSSL* ssl)
{
    int ret;
    int groups[12] = {0};
    int count = 0;

    #if defined(HAVE_CURVE25519)
        ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_X25519);
        if (ret == WOLFSSL_SUCCESS) {
            groups[count++] = WOLFSSL_ECC_X25519;
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Added X25519 key share\r\n");
        } else {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "X25519 key share failed: %d\r\n", ret);
        }
    #endif

    #if defined(HAVE_CURVE448)
        ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_X448);
        if (ret == WOLFSSL_SUCCESS) {
            groups[count++] = WOLFSSL_ECC_X448;
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Added X448 key share\r\n");
        } else {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "X448 key share failed: %d\r\n", ret);
        }
    #endif

    #if defined(HAVE_ECC)
        #ifndef NO_ECC256
        ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_SECP256R1);
        if (ret == WOLFSSL_SUCCESS) {
            groups[count++] = WOLFSSL_ECC_SECP256R1;
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Added P-256 key share\r\n");
        } else {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "P-256 key share failed: %d\r\n", ret);
        }
        #endif

        #ifdef HAVE_ECC384
        ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_SECP384R1);
        if (ret == WOLFSSL_SUCCESS) {
            groups[count++] = WOLFSSL_ECC_SECP384R1;
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Added P-384 key share\r\n");
        } else {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "P-384 key share failed: %d\r\n", ret);
        }
        #endif

        #ifdef HAVE_ECC521
        ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_SECP521R1);
        if (ret == WOLFSSL_SUCCESS) {
            groups[count++] = WOLFSSL_ECC_SECP521R1;
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Added P-521 key share\r\n");
        } else {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "P-521 key share failed: %d\r\n", ret);
        }
        #endif
    #endif /* HAVE_ECC */

    /* Phase 2: Add PQC and hybrid groups if ENABLE_PQC_TLS is defined */
    #ifdef ENABLE_PQC_TLS
    #ifdef HAVE_PQC
        int pqc_group = 0;
        
        #ifndef WOLFSSL_NO_ML_KEM
            /* Try X25519+ML-KEM-768 first (most common hybrid) */
            #if defined(HAVE_CURVE25519) && !defined(WOLFSSL_NO_ML_KEM_768)
            if (pqc_group == 0) {
                pqc_group = WOLFSSL_X25519MLKEM768;
            }
            #endif

            /* Fallback to P-256+ML-KEM-768 if X25519 not available */
            #if defined(HAVE_ECC) && !defined(NO_ECC256) && !defined(WOLFSSL_NO_ML_KEM_768)
            if (pqc_group == 0) {
                pqc_group = WOLFSSL_SECP256R1MLKEM768;
            }
            #endif

            /* Fallback to P-384+ML-KEM-1024 for higher security */
            #if defined(HAVE_ECC384) && !defined(WOLFSSL_NO_ML_KEM_1024)
            if (pqc_group == 0) {
                pqc_group = WOLFSSL_SECP384R1MLKEM1024;
            }
            #endif

            /* Fallback to pure ML-KEM-768 if no hybrid available */
            #ifndef WOLFSSL_NO_ML_KEM_768
            if (pqc_group == 0) {
                pqc_group = WOLFSSL_ML_KEM_768;
            }
            #endif
        #endif /* WOLFSSL_NO_ML_KEM */

        /* Generate key share for the selected PQC group only */
        if (pqc_group != 0) {
            ret = wolfSSL_UseKeyShare(ssl, pqc_group);
            if (ret == WOLFSSL_SUCCESS) {
                groups[count++] = pqc_group;
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Generated PQC key share for group: 0x%04X\r\n", pqc_group);
            } else {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "PQC key share generation failed for group 0x%04X: %d\r\n", pqc_group, ret);
            }
        }
        
        /* Add remaining PQC groups to supported_groups list WITHOUT generating key shares.
         * The server can request these via HelloRetryRequest if it doesn't support our
         * pre-generated key share. This allows negotiation flexibility while minimizing
         * upfront computational cost. */
        #ifndef WOLFSSL_NO_ML_KEM
            /* Add all other hybrid groups to the list */
            #if defined(HAVE_CURVE25519) && !defined(WOLFSSL_NO_ML_KEM_768)
            if (pqc_group != WOLFSSL_X25519MLKEM768 && count < 12) {
                groups[count++] = WOLFSSL_X25519MLKEM768;
            }
            #endif
            
            #if defined(HAVE_ECC) && !defined(NO_ECC256) && !defined(WOLFSSL_NO_ML_KEM_768)
            if (pqc_group != WOLFSSL_SECP256R1MLKEM768 && count < 12) {
                groups[count++] = WOLFSSL_SECP256R1MLKEM768;
            }
            #endif
            
            #if defined(HAVE_ECC384) && !defined(WOLFSSL_NO_ML_KEM_1024)
            if (pqc_group != WOLFSSL_SECP384R1MLKEM1024 && count < 12) {
                groups[count++] = WOLFSSL_SECP384R1MLKEM1024;
            }
            #endif
            
            /* Add pure ML-KEM groups */
            #ifndef WOLFSSL_NO_ML_KEM_768
            if (pqc_group != WOLFSSL_ML_KEM_768 && count < 12) {
                groups[count++] = WOLFSSL_ML_KEM_768;
            }
            #endif
            
            #ifndef WOLFSSL_NO_ML_KEM_512
            if (count < 12) {
                groups[count++] = WOLFSSL_ML_KEM_512;
            }
            #endif
            
            #ifndef WOLFSSL_NO_ML_KEM_1024
            if (count < 12) {
                groups[count++] = WOLFSSL_ML_KEM_1024;
            }
            #endif
        #endif /* WOLFSSL_NO_ML_KEM */
    #endif /* HAVE_PQC */
    #endif /* ENABLE_PQC_TLS */

    /* Phase 3: Set the supported_groups extension with all successfully added groups */
    if (count > 0) {
        ret = wolfSSL_set_groups(ssl, groups, count);
        if (ret != WOLFSSL_SUCCESS) {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_set_groups failed: %d\r\n", ret);
            return CY_RSLT_MODULE_TLS_ERROR;
        }
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Set %d supported groups for TLS 1.3\r\n", count);
    } else {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "No key share groups were successfully added\r\n");
        return CY_RSLT_MODULE_TLS_ERROR;
    }

    return CY_RSLT_SUCCESS;
}
#else
/*
 * Configure P-256 ECC key share for TLS 1.3 (non-PQC configuration).
 */
static cy_rslt_t cy_tls_set_default_key_share(WOLFSSL* ssl)
{
    int ret;
    
    #ifdef HAVE_ECC
    #ifndef NO_ECC256
    ret = wolfSSL_UseKeyShare(ssl, WOLFSSL_ECC_SECP256R1);
    if (ret != WOLFSSL_SUCCESS) {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_UseKeyShare(P-256) failed: %d\r\n", ret);
        return CY_RSLT_MODULE_TLS_ERROR;
    }
    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "ECC P-256 key share enabled\r\n");
    #endif
    #endif
    
    return CY_RSLT_SUCCESS;
}
#endif /* ENABLE_PQC_TLS */

#endif /* WOLFSSL_TLS13 && HAVE_SUPPORTED_CURVES */

/*
 * Establish TLS connection (client or server).
 * Configures SSL context, loads certificates, and performs handshake.
 * Supports TLS 1.2 and 1.3, PEM and DER formats.
 */
cy_rslt_t cy_tls_connect(void *context, cy_tls_endpoint_type_t endpoint, uint32_t timeout)
{
    cy_tls_context_wolfssl_t *ctx = (cy_tls_context_wolfssl_t *)context;
    cy_tls_identity_t *tls_identity;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    int ret;
    WOLFSSL_METHOD *method = NULL;

    (void)(timeout);  /* Timeout handled by network layer callbacks, not here */

    if(ctx == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    tls_identity = (cy_tls_identity_t *)ctx->tls_identity;

    if(endpoint == CY_TLS_ENDPOINT_CLIENT)
    {
#if !defined(NO_WOLFSSL_CLIENT)
#if defined(WOLFSSL_TLS13)
        method = wolfTLSv1_3_client_method();
        if(method == NULL)
        {
            #if !defined(WOLFSSL_NO_TLS12)
                /* Fall back to TLS 1.2 if TLS 1.3 not available */
                method = wolfTLSv1_2_client_method();
            #endif
        }
#elif !defined(WOLFSSL_NO_TLS12)
        method = wolfTLSv1_2_client_method();
#endif /* WOLFSSL_TLS13 */
#endif /* !NO_WOLFSSL_CLIENT */
    }
    else /* CY_TLS_ENDPOINT_SERVER */
    {
#if !defined(NO_WOLFSSL_SERVER)
#if defined(WOLFSSL_TLS13)
        method = wolfTLSv1_3_server_method();
        if(method == NULL)
        {
            #if !defined(WOLFSSL_NO_TLS12)
                /* Fall back to TLS 1.2 if TLS 1.3 not available */
                method = wolfTLSv1_2_server_method();
            #endif
        }
#elif !defined(WOLFSSL_NO_TLS12)
        method = wolfTLSv1_2_server_method();
#endif /* WOLFSSL_TLS13 */
#endif /* !NO_WOLFSSL_SERVER */
    }

    if(method == NULL)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to create wolfSSL method\r\n");
        return CY_RSLT_MODULE_TLS_ERROR;
    }

    ctx->ssl_ctx = wolfSSL_CTX_new(method);
    if(ctx->ssl_ctx == NULL)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_CTX_new failed\r\n");
        return CY_RSLT_MODULE_TLS_ERROR;
    }

    wolfSSL_CTX_SetIORecv(ctx->ssl_ctx, cy_tls_wolfssl_recv_cb);
    wolfSSL_CTX_SetIOSend(ctx->ssl_ctx, cy_tls_wolfssl_send_cb);

    wolfSSL_CTX_set_verify(ctx->ssl_ctx, cy_tls_convert_to_wolfssl_verify_mode(ctx->auth_mode), NULL);

#ifndef NO_RSA
    ret = wolfSSL_CTX_SetMinRsaKey_Sz(ctx->ssl_ctx, custom_min_rsa_bits);
    if(ret != WOLFSSL_SUCCESS)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "wolfSSL_CTX_SetMinRsaKey_Sz failed: %d\r\n", ret);
    }
#endif

    if(ctx->rootca_certificate != NULL && ctx->rootca_certificate_length > 0)
    {
        if(strstr(ctx->rootca_certificate, "-----BEGIN") != NULL)
        {
            ret = wolfSSL_CTX_load_verify_buffer(ctx->ssl_ctx, 
                                                  (const unsigned char *)ctx->rootca_certificate,
                                                  ctx->rootca_certificate_length + 1,
                                                  WOLFSSL_FILETYPE_PEM);
        }
        else
        {
            ret = wolfSSL_CTX_load_verify_buffer(ctx->ssl_ctx,
                                                  (const unsigned char *)ctx->rootca_certificate,
                                                  ctx->rootca_certificate_length,
                                                  WOLFSSL_FILETYPE_ASN1);
        }

        if(ret != WOLFSSL_SUCCESS)
        {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to load context root CA certificate: %d\r\n", ret);
            result = CY_RSLT_MODULE_TLS_PARSE_CERTIFICATE;
            goto cleanup;
        }
    }
    else if(root_ca_certificates != NULL && root_ca_certificates_len > 0)
    {
        if(strstr((const char *)root_ca_certificates, "-----BEGIN") != NULL)
        {
            ret = wolfSSL_CTX_load_verify_buffer(ctx->ssl_ctx,
                                                  root_ca_certificates,
                                                  root_ca_certificates_len + 1,
                                                  WOLFSSL_FILETYPE_PEM);
        }
        else
        {
            ret = wolfSSL_CTX_load_verify_buffer(ctx->ssl_ctx,
                                                  root_ca_certificates,
                                                  root_ca_certificates_len,
                                                  WOLFSSL_FILETYPE_ASN1);
        }

        if(ret != WOLFSSL_SUCCESS)
        {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to load global root CA certificate: %d\r\n", ret);
            result = CY_RSLT_MODULE_TLS_PARSE_CERTIFICATE;
            goto cleanup;
        }
    }

    if(tls_identity != NULL)
    {
        /* Load certificate */
        if(tls_identity->certificate_der != NULL && tls_identity->certificate_der_len > 0)
        {
            /* Check if PEM or DER format */
            if(strstr((const char *)tls_identity->certificate_der, "-----BEGIN") != NULL)
            {
                ret = wolfSSL_CTX_use_certificate_buffer(ctx->ssl_ctx,
                                                          tls_identity->certificate_der,
                                                          tls_identity->certificate_der_len + 1,
                                                          WOLFSSL_FILETYPE_PEM);
            }
            else
            {
                ret = wolfSSL_CTX_use_certificate_buffer(ctx->ssl_ctx,
                                                          tls_identity->certificate_der,
                                                          tls_identity->certificate_der_len,
                                                          WOLFSSL_FILETYPE_ASN1);
            }

            if(ret != WOLFSSL_SUCCESS)
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to load certificate: %d\r\n", ret);
                result = CY_RSLT_MODULE_TLS_PARSE_CERTIFICATE;
                goto cleanup;
            }
        }

        /* Load private key */
        if(tls_identity->private_key_der != NULL && tls_identity->private_key_der_len > 0)
        {
            /* Check if PEM or DER format */
            if(strstr((const char *)tls_identity->private_key_der, "-----BEGIN") != NULL)
            {
                ret = wolfSSL_CTX_use_PrivateKey_buffer(ctx->ssl_ctx,
                                                         tls_identity->private_key_der,
                                                         tls_identity->private_key_der_len + 1,
                                                         WOLFSSL_FILETYPE_PEM);
            }
            else
            {
                ret = wolfSSL_CTX_use_PrivateKey_buffer(ctx->ssl_ctx,
                                                         tls_identity->private_key_der,
                                                         tls_identity->private_key_der_len,
                                                         WOLFSSL_FILETYPE_ASN1);
            }

            if(ret != WOLFSSL_SUCCESS)
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to load private key: %d\r\n", ret);
                result = CY_RSLT_MODULE_TLS_PARSE_KEY;
                goto cleanup;
            }
        }
    }

#ifdef HAVE_ALPN
    if(ctx->alpn_list != NULL)
    {
        char alpn_str[256] = {0};
        int offset = 0;
        int i = 0;
        
        while(ctx->alpn_list[i] != NULL && offset < (int)(sizeof(alpn_str) - 1))
        {
            if(i > 0)
            {
                alpn_str[offset++] = ',';
            }
            int len = strlen(ctx->alpn_list[i]);
            if(offset + len < (int)(sizeof(alpn_str) - 1))
            {
                memcpy(alpn_str + offset, ctx->alpn_list[i], len);
                offset += len;
            }
            i++;
        }
        alpn_str[offset] = '\0';

        if(offset > 0)
        {
            ret = wolfSSL_CTX_UseALPN(ctx->ssl_ctx, alpn_str, offset, WOLFSSL_ALPN_FAILED_ON_MISMATCH);
            if(ret != WOLFSSL_SUCCESS)
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to configure ALPN: %d\r\n", ret);
                /* Non-fatal */
            }
        }
    }
#endif

#ifdef HAVE_MAX_FRAGMENT
    if(ctx->mfl_code > 0)
    {
        ret = wolfSSL_CTX_UseMaxFragment(ctx->ssl_ctx, ctx->mfl_code);
        if(ret != WOLFSSL_SUCCESS)
        {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set max fragment length: %d\r\n", ret);
            /* Non-fatal */
        }
    }
#endif

    ctx->ssl = wolfSSL_new(ctx->ssl_ctx);
    if(ctx->ssl == NULL)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_new failed\r\n");
        result = CY_RSLT_MODULE_TLS_ERROR;
        goto cleanup;
    }

    wolfSSL_SetIOReadCtx(ctx->ssl, ctx);
    wolfSSL_SetIOWriteCtx(ctx->ssl, ctx);

#ifdef HAVE_SNI
    if(ctx->hostname != NULL && strlen(ctx->hostname) > 0)
    {
        ret = wolfSSL_UseSNI(ctx->ssl, WOLFSSL_SNI_HOST_NAME, ctx->hostname, strlen(ctx->hostname));
        if(ret != WOLFSSL_SUCCESS)
        {
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set SNI hostname: %d\r\n", ret);
            /* Non-fatal */
        }
    }
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_SUPPORTED_CURVES)
#ifdef ENABLE_PQC_TLS
    result = cy_tls_set_pqc_key_share(ctx->ssl);
    if(result != CY_RSLT_SUCCESS)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "PQC key share configuration failed, continuing with defaults\r\n");
    }
#else
    result = cy_tls_set_default_key_share(ctx->ssl);
    if(result != CY_RSLT_SUCCESS)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Key share configuration failed, continuing with defaults\r\n");
    }
#endif
#endif

    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Performing the TLS handshake\r\n");

    if(endpoint == CY_TLS_ENDPOINT_CLIENT)
    {
        do
        {
            #if !defined(NO_WOLFSSL_CLIENT)
            ret = wolfSSL_connect(ctx->ssl);
            #else
            ret = WOLFSSL_FAILURE;
            #endif
            if(ret != WOLFSSL_SUCCESS)
            {
                int err = wolfSSL_get_error(ctx->ssl, ret);
                if(err != WOLFSSL_ERROR_WANT_READ && err != WOLFSSL_ERROR_WANT_WRITE)
                {
                    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_connect failed with error %d\r\n", err);
                    result = CY_RSLT_MODULE_TLS_ERROR;
                    goto cleanup;
                }
            }
        } while(ret != WOLFSSL_SUCCESS);
    }
    else /* CY_TLS_ENDPOINT_SERVER */
    {
        do
        {
            #if !defined(NO_WOLFSSL_SERVER)
            ret = wolfSSL_accept(ctx->ssl);
            #else
            ret = WOLFSSL_FAILURE;
            #endif
            if(ret != WOLFSSL_SUCCESS)
            {
                int err = wolfSSL_get_error(ctx->ssl, ret);
                if(err != WOLFSSL_ERROR_WANT_READ && err != WOLFSSL_ERROR_WANT_WRITE)
                {
                    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_accept failed with error %d\r\n", err);
                    result = CY_RSLT_MODULE_TLS_ERROR;
                    goto cleanup;
                }
            }
        } while(ret != WOLFSSL_SUCCESS);
    }

    ctx->tls_handshake_successful = true;
    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "TLS handshake successful\r\n");

    return CY_RSLT_SUCCESS;

cleanup:
    if(ctx->ssl != NULL)
    {
        wolfSSL_free(ctx->ssl);
        ctx->ssl = NULL;
    }
    if(ctx->ssl_ctx != NULL)
    {
        wolfSSL_CTX_free(ctx->ssl_ctx);
        ctx->ssl_ctx = NULL;
    }

    return result;
}

/*
 * Send encrypted data over TLS connection.
 * Retries on WANT_WRITE/WANT_READ for non-blocking I/O.
 */
cy_rslt_t cy_tls_send(void *context, const unsigned char *data, uint32_t length, uint32_t timeout, uint32_t *bytes_sent)
{
    cy_tls_context_wolfssl_t *ctx = (cy_tls_context_wolfssl_t *)context;
    int ret;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    size_t sent = 0;

    (void)(timeout);

    if(context == NULL || data == NULL || length == 0 || bytes_sent == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    *bytes_sent = 0;

    if(!ctx->tls_handshake_successful)
    {
        return CY_RSLT_MODULE_TLS_ERROR;
    }

    while(sent < length)
    {
        ret = wolfSSL_write(ctx->ssl, data + sent, (int)(length - sent));
        if(ret > 0)
        {
            sent += ret;
        }
        else if(ret == 0)
        {
            break;
        }
        else
        {
            int err = wolfSSL_get_error(ctx->ssl, ret);
            if(err == WOLFSSL_ERROR_WANT_WRITE || err == WOLFSSL_ERROR_WANT_READ)
            {
                continue;
            }
            else if(err == WOLFSSL_ERROR_ZERO_RETURN)
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Connection closed\r\n");
                result = CY_RSLT_MODULE_TLS_CONNECTION_CLOSED;
                break;
            }
            else
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_write failed with error %d\r\n", err);
                result = CY_RSLT_MODULE_TLS_ERROR;
                break;
            }
        }
    }

    if(sent > 0)
    {
        *bytes_sent = sent;
        result = CY_RSLT_SUCCESS;
    }

    return result;
}

/*
 * Receive decrypted data from TLS connection.
 * May return less than requested if that's all available.
 */
cy_rslt_t cy_tls_recv(void *context, unsigned char *buffer, uint32_t length, uint32_t timeout, uint32_t *bytes_received)
{
    cy_tls_context_wolfssl_t *ctx = (cy_tls_context_wolfssl_t *)context;
    int ret;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    size_t received = 0;

    (void)(timeout);

    if(context == NULL || buffer == NULL || length == 0 || bytes_received == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    *bytes_received = 0;

    if(!ctx->tls_handshake_successful)
    {
        return CY_RSLT_MODULE_TLS_ERROR;
    }

    do
    {
        ret = wolfSSL_read(ctx->ssl, buffer + received, (int)(length - received));
        if(ret > 0)
        {
            received += ret;
        }
        else if(ret == 0)
        {
            int err = wolfSSL_get_error(ctx->ssl, ret);
            if(err == WOLFSSL_ERROR_ZERO_RETURN)
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Connection closed by peer\r\n");
                result = CY_RSLT_MODULE_TLS_CONNECTION_CLOSED;
            }
            break;
        }
        else
        {
            int err = wolfSSL_get_error(ctx->ssl, ret);
            if(err == WOLFSSL_ERROR_WANT_READ || err == WOLFSSL_ERROR_WANT_WRITE)
            {
                if(received > 0)
                {
                    /* Return what we have */
                    break;
                }
                continue;
            }
            else if(err == WOLFSSL_ERROR_ZERO_RETURN)
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Connection closed\r\n");
                result = CY_RSLT_MODULE_TLS_CONNECTION_CLOSED;
                break;
            }
            else
            {
                tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "wolfSSL_read failed with error %d\r\n", err);
                result = CY_RSLT_MODULE_TLS_ERROR;
                break;
            }
        }
    } while(received < length);

    if(received > 0)
    {
        *bytes_received = received;
        result = CY_RSLT_SUCCESS;
    }

    return result;
}

/*
 * Delete TLS context and cleanup resources.
 * Sends close_notify if handshake was successful.
 */
cy_rslt_t cy_tls_delete_context(cy_tls_context_t context)
{
    cy_tls_context_wolfssl_t *ctx = (cy_tls_context_wolfssl_t *)context;

    if(context == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    if(ctx->tls_handshake_successful)
    {
        wolfSSL_shutdown(ctx->ssl);
    }

    if(ctx->ssl != NULL)
    {
        wolfSSL_free(ctx->ssl);
        ctx->ssl = NULL;
    }

    if(ctx->ssl_ctx != NULL)
    {
        wolfSSL_CTX_free(ctx->ssl_ctx);
        ctx->ssl_ctx = NULL;
    }

    free(context);
    return CY_RSLT_SUCCESS;
}

/*
 * Configure global certificate validation parameters.
 * Sets message digest type and minimum RSA key length for all new contexts.
 */
cy_rslt_t cy_tls_config_cert_profile_param(cy_tls_md_type_t mds_type, cy_tls_rsa_min_key_len_t rsa_bit_len)
{
    switch(mds_type)
    {
        case CY_TLS_MD_SHA1:
            /* wolfSSL supports SHA1 by default when enabled */
            break;

        default:
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Message digest signature type [%d] is currently not supported\n", (int)mds_type);
            return CY_RSLT_MODULE_TLS_BADARG;
    }

    switch(rsa_bit_len)
    {
        case CY_TLS_RSA_MIN_KEY_LEN_1024:
        case CY_TLS_RSA_MIN_KEY_LEN_2048:
        case CY_TLS_RSA_MIN_KEY_LEN_3072:
        case CY_TLS_RSA_MIN_KEY_LEN_4096:
            cy_wolfssl_mutex_lock();
            custom_min_rsa_bits = (int)rsa_bit_len;
            cy_wolfssl_mutex_unlock();
            break;

        default:
            tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "RSA min key length [%d] is not supported\n", (int)rsa_bit_len);
            return CY_RSLT_MODULE_TLS_BADARG;
    }

    return CY_RSLT_SUCCESS;
}

/*
 * Validate X.509 certificate format and structure.
 * Does not verify trust chain or expiration, only syntax.
 */
cy_rslt_t cy_tls_is_certificate_valid_x509(const char *certificate_data, const uint32_t certificate_len)
{
    WOLFSSL_X509 *cert = NULL;

    if((certificate_data == NULL) || (certificate_len == 0))
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    if(strstr(certificate_data, "-----BEGIN") != NULL)
    {
        cert = wolfSSL_X509_load_certificate_buffer((const unsigned char *)certificate_data, 
                                                     certificate_len + 1, 
                                                     WOLFSSL_FILETYPE_PEM);
    }
    else
    {
        /* DER format */
        cert = wolfSSL_X509_load_certificate_buffer((const unsigned char *)certificate_data,
                                                     certificate_len,
                                                     WOLFSSL_FILETYPE_ASN1);
    }

    if(cert == NULL)
    {
        tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to parse certificate\r\n");
        return CY_RSLT_MODULE_TLS_PARSE_CERTIFICATE;
    }

    wolfSSL_X509_free(cert);
    return CY_RSLT_SUCCESS;
}

/*
 * Update TLS sequence numbers for hardware offload.
 * Currently not implemented for wolfSSL.
 */
cy_rslt_t cy_tls_update_tls_sequence(void *context, uint8_t *read_seq, uint8_t *write_seq)
{
    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "TLS offload sequence update not implemented for wolfSSL\r\n");
    return CY_RSLT_MODULE_TLS_UNSUPPORTED;
}

/*
 * Get TLS session information (version, cipher, MAC).
 * Does not export session keys - partial offload support only.
 */
cy_rslt_t cy_tls_get_tls_info(void *context, cy_tls_offload_info_t *tls_info)
{
    cy_tls_context_wolfssl_t *ctx = (cy_tls_context_wolfssl_t *)context;
    
    if(ctx == NULL || tls_info == NULL)
    {
        return CY_RSLT_MODULE_TLS_BADARG;
    }

    /* Get basic TLS info */
    int version = wolfSSL_version(ctx->ssl);
    
    /* Parse version */
    if(version == TLS1_2_VERSION)
    {
        tls_info->protocol_major_ver = 3;
        tls_info->protocol_minor_ver = 3;
    }
#if defined(WOLFSSL_TLS13)
    else if(version == TLS1_3_VERSION)
    {
        tls_info->protocol_major_ver = 3;
        tls_info->protocol_minor_ver = 4;
    }
#endif
    else
    {
        tls_info->protocol_major_ver = 3;
        tls_info->protocol_minor_ver = 1;
    }

    tls_info->compression_algorithm = 0;

    WOLFSSL_CIPHER *cipher = wolfSSL_get_current_cipher(ctx->ssl);
    if(cipher != NULL)
    {
        const char *cipher_name = wolfSSL_CIPHER_get_name(cipher);
        
        /* Parse cipher name to determine algorithm */
        if(cipher_name != NULL)
        {
            if(strstr(cipher_name, "AES128-GCM") != NULL || strstr(cipher_name, "AES_128_GCM") != NULL)
            {
                tls_info->cipher_algorithm = CY_TLS_BULKCIPHERALGORITHM_AES_128_GCM;
                tls_info->cipher_type = CY_TLS_CIPHERTYPE_AEAD;
            }
            else if(strstr(cipher_name, "AES256-GCM") != NULL || strstr(cipher_name, "AES_256_GCM") != NULL)
            {
                tls_info->cipher_algorithm = CY_TLS_BULKCIPHERALGORITHM_AES_256_GCM;
                tls_info->cipher_type = CY_TLS_CIPHERTYPE_AEAD;
            }
            else if(strstr(cipher_name, "AES") != NULL)
            {
                tls_info->cipher_algorithm = CY_TLS_BULKCIPHERALGORITHM_AES;
                tls_info->cipher_type = CY_TLS_CIPHERTYPE_BLOCK;
            }
            else
            {
                tls_info->cipher_algorithm = CY_TLS_BULKCIPHERALGORITHM_NULL;
                tls_info->cipher_type = CY_TLS_CIPHERTYPE_STREAM;
            }

            /* Determine MAC algorithm */
            if(strstr(cipher_name, "SHA384") != NULL)
            {
                tls_info->mac_algorithm = CY_TLS_MACALGORITHM_HMAC_SHA384;
            }
            else if(strstr(cipher_name, "SHA256") != NULL)
            {
                tls_info->mac_algorithm = CY_TLS_MACALGORITHM_HMAC_SHA256;
            }
            else if(strstr(cipher_name, "SHA") != NULL)
            {
                tls_info->mac_algorithm = CY_TLS_MACALGORITHM_HMAC_SHA1;
            }
            else
            {
                tls_info->mac_algorithm = CY_TLS_MACALGORITHM_NULL;
            }
        }
    }

    tls_cy_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Full TLS key export not implemented for wolfSSL\r\n");

    return CY_RSLT_SUCCESS;
}

/*
 * Get number of decrypted bytes buffered in SSL read buffer.
 */
uint32_t cy_tls_get_bytes_avail(void *context)
{
    cy_tls_context_wolfssl_t *ctx = (cy_tls_context_wolfssl_t *)context;
    
    if(ctx == NULL || ctx->ssl == NULL)
    {
        return 0;
    }

    return (uint32_t)wolfSSL_pending(ctx->ssl);
}
