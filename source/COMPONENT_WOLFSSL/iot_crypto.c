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

/**
 * @file iot_crypto.c
 * @brief Crypto initialization for wolfSSL secure sockets implementation.
 *
 * This file provides crypto initialization functions for the wolfSSL-based
 * secure sockets implementation. Unlike mbedTLS which requires explicit
 * mutex initialization for threading, wolfSSL handles threading internally
 * when configured with appropriate options.
 */

#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
#include "iot_crypto.h"

/**
 * @brief Initialize cryptographic module.
 *
 * CRYPTO_Init initializes any required cryptographic resources.
 * For wolfSSL, threading is handled internally when WOLFSSL_PTHREADS
 * or similar threading options are enabled in user_settings.h.
 *
 * This function is provided for API compatibility with the PKCS#11
 * interface but performs minimal initialization since wolfSSL
 * manages its own threading internally.
 */
void CRYPTO_Init( void )
{
    /* wolfSSL handles threading internally when configured with:
     * - WOLFSSL_PTHREADS (for POSIX threads)
     * - SINGLE_THREADED (for single-threaded applications)
     * - Custom threading via WOLFSSL_USER_MUTEX
     *
     * No explicit initialization is required here as wolfSSL_Init()
     * in cy_tls_init() handles the necessary setup.
     */
}
#endif /* CY_SECURE_SOCKETS_PKCS_SUPPORT */
