/**
 * @file did_self.c
 * @brief did:self identity -- Ed25519 key generation, DID Document, sign/verify.
 *
 * Toolchain : ESP-IDF v5.5.4 (mbedTLS 3.6.3)
 * Target    : ESP32-WROOM-32E
 * Host OS   : Windows 10 (64-bit)
 * Workflow  : ESP-IDF Command Prompt  (idf.py commands)
 *
 * This file uses a self-contained Ed25519 implementation in ed25519_impl.c (same directory). 
 * It requires only:
 *   - mbedtls_sha512() -- available in mbedTLS 3.6.x
 *   - esp_fill_random() -- hardware TRNG on ESP32-WROOM-32E
 *
 * MEMORY USAGE
 * =============
 *   Flash : ~12 KB (Ed25519 field arithmetic + SHA-512)
 *   SRAM  : ~2 KB stack peak during signing (scalar mult temporaries)
 *           did_identity_t: 96 bytes in caller's stack or heap
 */

#include "did_vc.h"
#include "ed25519_impl.h"   /* self-contained Ed25519, no mbedTLS EdDSA needed */

#include <string.h>
#include <stdio.h>

/* -------------------------------------------------------------------------
 * Internal: binary bytes -> lower-case hex string (NUL-terminated).
 * dst must be at least len*2+1 bytes.
 * Used to form the DID string: "did:self:" + 64 hex chars of the public key.
 * ------------------------------------------------------------------------- */
static void bytes_to_hex(const uint8_t *src, size_t len, char *dst)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        dst[i * 2]     = hex[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = hex[ src[i]       & 0x0F];
    }
    dst[len * 2] = '\0';
}

/* -------------------------------------------------------------------------
 * Internal: multibase-encode public key for DID Document.
 * Uses "z" prefix (base58btc indicator) + lower-hex for simplicity.
 * For full interoperability, replace with proper base58btc encoding.
 * ------------------------------------------------------------------------- */
static void pubkey_to_multibase(const uint8_t pub[DID_ED25519_PUB_LEN],
                                 char *out, size_t out_len)
{
    out[0] = 'z';
    bytes_to_hex(pub, DID_ED25519_PUB_LEN, out + 1);
    (void)out_len;
}

/* =========================================================================
 * did_generate
 *
 * Generates a fresh Ed25519 keypair using the ESP32 hardware TRNG.
 * Stores the private seed (32 bytes) + public key (32 bytes) in id->priv,
 * and the public key alone in id->pub.
 * ========================================================================= */
did_vc_err_t did_generate(did_identity_t *id)
{
    if (!id) return DID_VC_ERR_PARAM;

    /*
     * ed25519_generate_keypair():
     *   1. Fills priv_seed[32] with hardware-random bytes via esp_fill_random().
     *   2. Computes pub[32] = scalar_mult(base, SHA-512(priv_seed)[0..31]).
     *
     * We store the key in a compact layout that matches did_sign() expectations:
     *   id->priv[0..31]  = private seed (32 bytes, keep secret)
     *   id->priv[32..63] = public key copy (for convenience in did_sign)
     *   id->pub[0..31]   = public key
     */
    uint8_t priv_seed[DID_ED25519_SEED_LEN];
    ed25519_generate_keypair(id->pub, priv_seed);

    /* Store seed in priv[0..31], public key in priv[32..63] */
    memcpy(id->priv,                       priv_seed, DID_ED25519_SEED_LEN);
    memcpy(id->priv + DID_ED25519_SEED_LEN, id->pub,  DID_ED25519_PUB_LEN);

    /* Build the DID string: "did:self:" + 64 lower-case hex chars */
    memcpy(id->did, "did:self:", 9);
    bytes_to_hex(id->pub, DID_ED25519_PUB_LEN, id->did + 9);
    /* id->did is now NUL-terminated by bytes_to_hex */

    return DID_VC_OK;
}

/* =========================================================================
 * did_doc_create
 *
 * Serialises a minimal W3C DID Document to a JSON string.
 * ========================================================================= */
did_vc_err_t did_doc_create(const did_identity_t *id,
                              char *buf, size_t buf_len)
{
    if (!id || !buf || buf_len == 0) return DID_VC_ERR_PARAM;

    char multibase[1 + DID_ED25519_PUB_LEN * 2 + 1];
    pubkey_to_multibase(id->pub, multibase, sizeof(multibase));

    int written = snprintf(buf, buf_len,
        "{"
          "\"@context\":[\"https://www.w3.org/ns/did/v1\","
                         "\"https://w3id.org/security/suites/ed25519-2020/v1\"],"
          "\"id\":\"%s\","
          "\"verificationMethod\":[{"
            "\"id\":\"%s#key-1\","
            "\"type\":\"Ed25519VerificationKey2020\","
            "\"controller\":\"%s\","
            "\"publicKeyMultibase\":\"%s\""
          "}],"
          "\"authentication\":[\"%s#key-1\"],"
          "\"assertionMethod\":[\"%s#key-1\"]"
        "}",
        id->did, id->did, id->did, multibase, id->did, id->did);

    if (written < 0 || (size_t)written >= buf_len) return DID_VC_ERR_OVERFLOW;
    return DID_VC_OK;
}

/* =========================================================================
 * did_sign
 *
 * Signs arbitrary bytes using the identity's Ed25519 private seed.
 * Deterministic: same (key, msg) always produces the same signature.
 * ========================================================================= */
did_vc_err_t did_sign(const did_identity_t *id,
                       const uint8_t *msg, size_t msg_len,
                       uint8_t sig[DID_ED25519_SIG_LEN])
{
    if (!id || !msg || !sig || msg_len == 0) return DID_VC_ERR_PARAM;

    /*
     * ed25519_sign() needs:
     *   - priv_seed: id->priv[0..31]
     *   - pub:       id->priv[32..63]  (same as id->pub, stored for convenience)
     */
    ed25519_sign(sig, msg, msg_len,
                 id->priv + DID_ED25519_SEED_LEN,  /* pub from stored copy */
                 id->priv);                          /* priv_seed */
    return DID_VC_OK;
}

/* =========================================================================
 * did_verify
 *
 * Verifies an Ed25519 signature given a raw 32-byte public key.
 * Returns DID_VC_OK if valid, DID_VC_ERR_VERIFY if invalid.
 * ========================================================================= */
did_vc_err_t did_verify(const uint8_t pub[DID_ED25519_PUB_LEN],
                         const uint8_t *msg, size_t msg_len,
                         const uint8_t sig[DID_ED25519_SIG_LEN])
{
    if (!pub || !msg || !sig || msg_len == 0) return DID_VC_ERR_PARAM;

    int ret = ed25519_verify(sig, msg, msg_len, pub);
    return (ret == 0) ? DID_VC_OK : DID_VC_ERR_VERIFY;
}
