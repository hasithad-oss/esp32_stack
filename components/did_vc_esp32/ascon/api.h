/**
 * @file api.h
 * @brief Ascon-128 AEAD parameter definitions.
 *
 * This file defines the standard NIST eBACS interface constants for Ascon-128 as specified in NIST SP 800-232.
 *
 * The AEAD implementation is in ascon_impl.c (same directory).
 * No external download is required -- the implementation is self-contained.
 *
 * Parameters (all fixed by the NIST SP 800-232 standard):
 *   Key length   : 16 bytes (128 bits)
 *   Nonce length : 16 bytes (128 bits) -- MUST be unique per (key, message)
 *   Tag length   : 16 bytes (128 bits) -- appended to ciphertext by encrypt()
 */

#ifndef ASCON_API_H
#define ASCON_API_H

/** Key length in bytes. */
#define CRYPTO_KEYBYTES    16

/** Public nonce length in bytes. */
#define CRYPTO_NPUBBYTES   16

/** Authentication tag length in bytes (appended to ciphertext). */
#define CRYPTO_ABYTES      16

/** Secret nonce length -- always 0 for Ascon-128 (nsec parameter is unused). */
#define CRYPTO_NSECBYTES    0

/** Set to 1: input and output buffers must not overlap. */
#define CRYPTO_NOOVERLAP    1

/**
 * @brief Ascon-128 AEAD authenticated encryption.
 *
 * @param[out] c      Output buffer: ciphertext followed by 16-byte tag.
 *                    Must be at least mlen + CRYPTO_ABYTES bytes.
 * @param[out] clen   Set to mlen + CRYPTO_ABYTES on return.
 * @param[in]  m      Plaintext input.
 * @param[in]  mlen   Plaintext length in bytes.
 * @param[in]  ad     Associated data (authenticated but not encrypted).
 *                    May be NULL when adlen == 0.
 * @param[in]  adlen  Associated data length in bytes.
 * @param[in]  nsec   Secret nonce -- always pass NULL for Ascon-128.
 * @param[in]  npub   Public nonce: exactly 16 bytes, unique per (key, msg).
 * @param[in]  k      Secret key: exactly 16 bytes.
 * @return 0 (always succeeds).
 */
int crypto_aead_encrypt(
    unsigned char *c,        unsigned long long *clen,
    const unsigned char *m,  unsigned long long  mlen,
    const unsigned char *ad, unsigned long long  adlen,
    const unsigned char *nsec,
    const unsigned char *npub,
    const unsigned char *k);

/**
 * @brief Ascon-128 AEAD authenticated decryption.
 *
 * @param[out] m      Output buffer: plaintext. Must be at least
 *                    clen - CRYPTO_ABYTES bytes. May be the same as c
 *                    only if CRYPTO_NOOVERLAP is 0 (it is 1 here, so
 *                    do NOT use overlapping buffers).
 * @param[out] mlen   Set to clen - CRYPTO_ABYTES on return.
 * @param[out] nsec   Secret nonce output -- always NULL for Ascon-128.
 * @param[in]  c      Ciphertext followed by 16-byte tag.
 * @param[in]  clen   Total ciphertext length including tag (>= CRYPTO_ABYTES).
 * @param[in]  ad     Associated data (same as used during encryption).
 * @param[in]  adlen  Associated data length.
 * @param[in]  npub   Public nonce (same as used during encryption).
 * @param[in]  k      Secret key (same as used during encryption).
 * @return  0  if authentication tag is valid (decryption succeeded).
 * @return -1  if authentication tag is invalid (ciphertext was modified).
 *             The output buffer m is zeroed in this case.
 */
int crypto_aead_decrypt(
    unsigned char *m,        unsigned long long *mlen,
    unsigned char *nsec,
    const unsigned char *c,  unsigned long long  clen,
    const unsigned char *ad, unsigned long long  adlen,
    const unsigned char *npub,
    const unsigned char *k);

#endif /* ASCON_API_H */
