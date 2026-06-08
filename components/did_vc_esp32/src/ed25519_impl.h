/**
 * @file ed25519_impl.h
 * @brief Self-contained Ed25519 API (replaces broken mbedTLS EdDSA calls).
 *
 * ESP-IDF v5.5.4 bundles mbedTLS 3.6.3, which does NOT include EdDSA.
 * The symbols MBEDTLS_PK_EDDSA, mbedtls_eddsa_context, mbedtls_eddsa_genkey
 * do not exist in mbedTLS 3.6.x and produce build errors.
 *
 * This header declares three functions implemented in ed25519_impl.c that
 * provide complete Ed25519 key generation, signing, and verification without
 * requiring any mbedTLS EdDSA symbols. Only SHA-512 (mbedtls_sha512, which
 * IS available in mbedTLS 3.6.x) and esp_fill_random() are used.
 */

#ifndef ED25519_IMPL_H
#define ED25519_IMPL_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Generate a new Ed25519 keypair.
 *
 * Fills priv_seed[32] with random bytes from the ESP32 hardware TRNG,
 * then derives pub[32] as the corresponding Ed25519 public key.
 *
 * The private key material used by ed25519_sign() is priv_seed (32 bytes).
 * Store priv_seed securely (e.g. in the NVS encrypted partition).
 *
 * @param[out] pub        32-byte Ed25519 public key.
 * @param[out] priv_seed  32-byte private seed (random). Keep this secret.
 */
void ed25519_generate_keypair(uint8_t pub[32], uint8_t priv_seed[32]);

/**
 * @brief Sign a message with Ed25519.
 *
 * Deterministic: same (priv_seed, msg) always produces the same sig.
 *
 * @param[out] sig        64-byte signature.
 * @param[in]  msg        Message bytes to sign.
 * @param[in]  msglen     Length of msg.
 * @param[in]  pub        32-byte public key (same keypair as priv_seed).
 * @param[in]  priv_seed  32-byte private seed from ed25519_generate_keypair().
 */
void ed25519_sign(uint8_t sig[64],
                  const uint8_t *msg, size_t msglen,
                  const uint8_t pub[32], const uint8_t priv_seed[32]);

/**
 * @brief Verify an Ed25519 signature.
 *
 * @param[in] sig     64-byte signature to verify.
 * @param[in] msg     Signed message.
 * @param[in] msglen  Length of msg.
 * @param[in] pub     32-byte public key of the signer.
 * @return  0  if the signature is valid.
 * @return -1  if the signature is invalid.
 */
int ed25519_verify(const uint8_t sig[64],
                   const uint8_t *msg, size_t msglen,
                   const uint8_t pub[32]);

#ifdef __cplusplus
}
#endif
#endif /* ED25519_IMPL_H */
