/**
 * @file did_vc.h
 * @brief Lightweight DID/VC Stack for ESP32-WROOM-32E -- Public API.
 *
 * Toolchain : ESP-IDF v5.5.4
 * Target    : ESP32-WROOM-32E  (Xtensa LX6, 240 MHz, 4 MB flash, 520 KB SRAM)
 * Host OS   : Windows 10 (64-bit)
 * Workflow  : ESP-IDF Command Prompt  (idf.py commands, no IDE required)
 *
 * USAGE
 * ------
 * This is the ONLY header application code needs to include:
 *   #include "did_vc.h"
 *
 * The header exposes five subsystems:
 *   1. did_self  -- Ed25519 key generation + DID Document  (src/did_self.c)
 *   2. vc        -- JWT-VC issuance and verification        (src/vc.c)
 *   3. sd_jwt    -- SD-JWT selective disclosure             (src/sd_jwt.c)
 *   4. ascon     -- Ascon-128 AEAD encrypt/decrypt          (src/ascon_wrap.c)
 *   5. coap_ace  -- CoAP credential exchange (RFC 9200)     (src/coap_ace.c)
 *
 * ONE-TIME SETUP (ESP-IDF Command Prompt, project root)
 * ------------------------------------------------------
 * Open Start -> "ESP-IDF v5.5.4 CMD", then:
 *
 *   cd /d C:\path\to\did_vc_cmdprompt
 *
 *   idf.py set-target esp32
 *
 *   idf.py add-dependency "espressif/coap^4.3.4"
 *


 *
 *   idf.py build
 *   idf.py -p COM3 flash monitor
 *
 * MEMORY BUDGET
 * --------------
 *   Flash : ~22 KB library code + ~90 KB mbedTLS + ~40 KB libcoap = ~152 KB
 *           out of 4096 KB total -- leaves > 3.9 MB for application code.
 *   SRAM  : ~4 KB peak (during key generation, freed after did_generate())
 *           + ~18 KB for mbedTLS + libcoap sessions.
 *
 * Run: idf.py size-components   to view actual flash/SRAM breakdown per module.
 *
 * SPDX-License-Identifier: MIT
 */

#ifndef DID_VC_H
#define DID_VC_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* =========================================================================
 * Section 0 -- Common error codes
 * All public functions return did_vc_err_t.
 * Negative = error; zero = success.
 * Check the did_vc_err_t enum below for the meaning of each value.
 * ========================================================================= */
typedef enum {
    DID_VC_OK              =  0,  ///< Success
    DID_VC_ERR_PARAM       = -1,  ///< NULL or invalid argument
    DID_VC_ERR_CRYPTO      = -2,  ///< mbedTLS or Ascon operation failed
    DID_VC_ERR_NOMEM       = -3,  ///< Allocation failed
    DID_VC_ERR_OVERFLOW    = -4,  ///< Output buffer too small
    DID_VC_ERR_FORMAT      = -5,  ///< Malformed JWT, JSON, or CBOR
    DID_VC_ERR_VERIFY      = -6,  ///< Signature or MAC verification failed
    DID_VC_ERR_EXPIRED     = -7,  ///< Credential is expired
    DID_VC_ERR_COAP        = -8,  ///< libcoap returned an error
    DID_VC_ERR_NOT_FOUND   = -9,  ///< Requested claim not present in SD-JWT
} did_vc_err_t;

/* =========================================================================
 * Section 1 -- did:self  (Ed25519 keys + DID Document)
 * Source: components/did_vc_esp32/src/did_self.c
 * ========================================================================= */

#define DID_ED25519_SEED_LEN   32   ///< Ed25519 private seed (bytes)
#define DID_ED25519_PRIV_LEN   64   ///< Private storage: seed(32) || public(32)
#define DID_ED25519_PUB_LEN    32   ///< Compressed public key (bytes)
#define DID_ED25519_SIG_LEN    64   ///< Signature (bytes)
#define DID_MAX_LEN            80   ///< "did:self:" + 64 hex chars + NUL
#define DID_DOC_MAX_LEN        800  ///< DID Document JSON. Actual size ~706 bytes for did:self (9 + 64-hex DID, z+64-hex multibase). 800 gives safe headroom.

/**
 * @brief Opaque DID identity -- holds an Ed25519 keypair and the DID string.
 *
 * @warning priv[] contains the private key seed. Never log or transmit it.
 *          Store it in the ESP32's NVS encrypted partition in production.
 *          Never print or log id->priv -- it contains the private key seed.
 */
typedef struct {
    uint8_t  priv[DID_ED25519_PRIV_LEN]; ///< Private key material -- KEEP SECRET
    uint8_t  pub [DID_ED25519_PUB_LEN];  ///< Public key (safe to share)
    char     did [DID_MAX_LEN];          ///< "did:self:<64-hex-chars>"
} did_identity_t;

did_vc_err_t did_generate   (did_identity_t *id);
did_vc_err_t did_doc_create (const did_identity_t *id, char *buf, size_t buf_len);
did_vc_err_t did_sign       (const did_identity_t *id,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t sig[DID_ED25519_SIG_LEN]);
did_vc_err_t did_verify     (const uint8_t pub[DID_ED25519_PUB_LEN],
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t sig[DID_ED25519_SIG_LEN]);

/* =========================================================================
 * Section 2 -- VC  (JWT-VC issuance and verification)
 * Source: components/did_vc_esp32/src/vc.c
 * ========================================================================= */

#define VC_ID_MAX_LEN       80   ///< Credential "id" URI max length
#define VC_TYPE_MAX_LEN     64   ///< Credential type string max length
#define VC_SUBJECT_MAX_LEN  200  ///< credentialSubject JSON fragment max length
#define VC_JWT_MAX_LEN      900  ///< Full compact JWT-VC string max length

/** Credential metadata passed to vc_issue_jwt(). */
typedef struct {
    char     id      [VC_ID_MAX_LEN];      ///< Credential URI, e.g. "urn:uuid:1234"
    char     type    [VC_TYPE_MAX_LEN];    ///< e.g. "UniversityDegreeCredential"
    char     issuer  [DID_MAX_LEN];        ///< Issuer DID string
    char     subject [VC_SUBJECT_MAX_LEN]; ///< credentialSubject as raw JSON object
    uint32_t issued_at;                    ///< nbf/iat Unix timestamp
    uint32_t expires_at;                   ///< exp Unix timestamp; 0 = no expiry
} vc_descriptor_t;

did_vc_err_t vc_issue_jwt  (const did_identity_t *issuer,
                             const vc_descriptor_t *vc,
                             char *jwt_out, size_t out_len);
did_vc_err_t vc_verify_jwt (const char *jwt,
                             const uint8_t issuer_pub[DID_ED25519_PUB_LEN],
                             uint32_t current_time);  ///< 0 = skip expiry check

/* =========================================================================
 * Section 3 -- SD-JWT  (Selective Disclosure)
 * Source: components/did_vc_esp32/src/sd_jwt.c
 * ========================================================================= */

#define SD_JWT_MAX_DISCLOSURES   8    ///< Maximum claims per SD-JWT
#define SD_JWT_DISCLOSURE_MAX    160  ///< Max bytes per encoded disclosure
#define SD_JWT_MAX_LEN           1200 ///< Full SD-JWT string max length

/** One selective-disclosure claim. value must be a JSON literal. */
typedef struct {
    char name [64];   ///< Claim name, e.g. "email"
    char value[128];  ///< JSON literal: "\"alice@example.com\"" or "30"
} sd_claim_t;

/** Called by sd_jwt_verify() once per verified disclosed claim. */
typedef void (*sd_claim_callback_t)(const char *name, const char *value,
                                    void *ctx);

did_vc_err_t sd_jwt_issue  (const did_identity_t *issuer,
                             const vc_descriptor_t *vc,
                             const sd_claim_t *sd_claims, size_t n_claims,
                             char *sd_jwt_out, size_t out_len);
did_vc_err_t sd_jwt_present(const char *sd_jwt_full,
                             const char * const *reveal_names, ///< NULL-terminated
                             char *presentation, size_t out_len);
did_vc_err_t sd_jwt_verify (const char *presentation,
                             const uint8_t issuer_pub[DID_ED25519_PUB_LEN],
                             uint32_t current_time,
                             sd_claim_callback_t claim_cb, void *cb_ctx);

/* =========================================================================
 * Section 4 -- Ascon-128 AEAD
 * Source: components/did_vc_esp32/src/ascon_wrap.c
 * Reference: components/did_vc_esp32/ascon/  (download separately)
 * ========================================================================= */

#define ASCON_KEY_LEN    16  ///< 128-bit key
#define ASCON_NONCE_LEN  16  ///< 128-bit nonce -- MUST be unique per encryption
#define ASCON_TAG_LEN    16  ///< 128-bit authentication tag (appended to ct)

void         ascon_random_nonce(uint8_t nonce[ASCON_NONCE_LEN]);
did_vc_err_t ascon_encrypt     (const uint8_t key  [ASCON_KEY_LEN],
                                 const uint8_t nonce[ASCON_NONCE_LEN],
                                 const uint8_t *ad,   size_t ad_len,
                                 const uint8_t *plaintext, size_t pt_len,
                                 uint8_t *ciphertext, size_t *ct_len);
did_vc_err_t ascon_decrypt     (const uint8_t key  [ASCON_KEY_LEN],
                                 const uint8_t nonce[ASCON_NONCE_LEN],
                                 const uint8_t *ad,   size_t ad_len,
                                 const uint8_t *ciphertext, size_t ct_len,
                                 uint8_t *plaintext, size_t *pt_len);

/* =========================================================================
 * Section 5 -- CoAP-ACE credential exchange
 * Source: components/did_vc_esp32/src/coap_ace.c
 * Requires: idf.py add-dependency "espressif/coap^4.3.4"
 * ========================================================================= */

#define COAP_ACE_PORT        5683           ///< Standard CoAP UDP port
#define COAP_ACE_PATH_TOKEN  "/ace/token"  ///< Authorization Server endpoint
#define COAP_ACE_PATH_AUTHZ  "/ace/authz"  ///< Resource Server authz endpoint
#define COAP_ACE_PATH_VC     "/ace/vc"     ///< Credential delivery resource
#define COAP_MAX_PAYLOAD     900            ///< Maximum CoAP payload (covers encrypted VC ~670 bytes)

/** Connection and authentication parameters for CoAP-ACE exchange. */
typedef struct {
    char     server_host[64];             ///< Peer hostname or IP address
    uint16_t server_port;                 ///< Default: COAP_ACE_PORT (5683)
    uint8_t  psk_key[ASCON_KEY_LEN];     ///< Pre-shared Ascon-128 key
    uint8_t  client_token[64];           ///< OAuth access token (opaque)
    size_t   client_token_len;           ///< Length of client_token
} coap_ace_config_t;

/** Pre-compute and cache the VC to serve from coap_ace_serve_vc().
 *  Call this BEFORE starting the CoAP server so the handler is instant. */
void         coap_ace_set_cached_vc (const char *jwt, size_t len);

did_vc_err_t coap_ace_request_vc(const coap_ace_config_t *cfg,
                                   char *vc_buf, size_t vc_buf_len,
                                   size_t *vc_len);
did_vc_err_t coap_ace_serve_vc  (void *coap_ctx,
                                   const did_identity_t *issuer,
                                   const coap_ace_config_t *cfg);

#ifdef __cplusplus
}
#endif
#endif /* DID_VC_H */
