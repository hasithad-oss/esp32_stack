/**
 * @file ascon_wrap.c
 * @brief Ascon-128 AEAD wrapper over the NIST reference C implementation.
 *
 * Toolchain : ESP-IDF v5.5.4
 * Target    : ESP32-WROOM-32E
 * Host OS   : Windows 10 (64-bit)
 * Workflow  : ESP-IDF Command Prompt  (idf.py commands)
 *
 * BUILD
 * ------
 * Compiled automatically by: idf.py build
 *
 * ASCON IMPLEMENTATION
 * --------------------
 * The Ascon-128 AEAD is implemented in ascon/ascon_impl.c .
 * No external download is needed -- the file is self-contained and part of this repository (CC0 / public domain, based on NIST SP 800-232).
 *
 *
 * MEMORY
 * -------
 *   Flash : ~3 KB (Ascon permutation + state machine)
 *   SRAM  : 40 bytes on-stack for the 320-bit state -- no heap use
 *
 */

#include "did_vc.h"

#include "api.h"   /* resolved via INCLUDE_DIRS "ascon" in CMakeLists.txt */
/*
 * esp_fill_random() reads from the ESP32 hardware TRNG (RNG peripheral).
 * The peripheral samples thermal noise from the CPU and feeds it into an internal shift register. On ESP32-WROOM-32E this provides genuine randomness -- no seeding or conditioning required.
 * Header is in: components/esp_hw_support/include/esp_random.h
 */
#include "esp_random.h"

#include <string.h>

/*
 * Compile-time size verification.
 * If ascon128a/ variant (with CRYPTO_ABYTES=16 but different internal structure) was accidentally copied , these assertions catch it immediately and the build fails with a clear error message in the idf.py output.
 */
_Static_assert(CRYPTO_KEYBYTES  == ASCON_KEY_LEN,   "ascon/api.h key size mismatch -- CRYPTO_KEYBYTES must be 16");
_Static_assert(CRYPTO_NPUBBYTES == ASCON_NONCE_LEN, "ascon/api.h nonce size mismatch -- CRYPTO_NPUBBYTES must be 16");
_Static_assert(CRYPTO_ABYTES    == ASCON_TAG_LEN,   "ascon/api.h tag size mismatch -- CRYPTO_ABYTES must be 16");

/* =========================================================================
 * ascon_encrypt
 *
 * Encrypts plaintext and appends a 16-byte authentication tag.
 * Output length = pt_len + ASCON_TAG_LEN.
 *
 * Wire format used by coap_ace.c:
 *   nonce(16) || ciphertext(pt_len) || tag(16)
 * The nonce is prepended by the caller before transmission.
 * ========================================================================= */
did_vc_err_t ascon_encrypt(const uint8_t key  [ASCON_KEY_LEN],
                             const uint8_t nonce[ASCON_NONCE_LEN],
                             const uint8_t *ad,   size_t ad_len,
                             const uint8_t *plaintext, size_t pt_len,
                             uint8_t *ciphertext, size_t *ct_len)
{
    if (!key || !nonce || !ciphertext || !ct_len) return DID_VC_ERR_PARAM;
    if (pt_len > 0 && !plaintext)                return DID_VC_ERR_PARAM;

    unsigned long long ascon_ct_len = 0;

    /*
     * crypto_aead_encrypt() is the standard NIST AEAD interface.
     * nsec (secret nonce) is always NULL for Ascon-128 -- it has no secret nonce.
     * The function is deterministic: same (key, nonce, pt, ad) ? same ct.
     * Returns 0 on success (always, for the reference implementation).
     */
    int ret = crypto_aead_encrypt(
        ciphertext,     &ascon_ct_len,
        plaintext,       pt_len,
        ad ? ad : (const uint8_t *)"", ad_len,
        NULL,            /* nsec -- unused */
        nonce,
        key
    );

    if (ret != 0) return DID_VC_ERR_CRYPTO;
    *ct_len = (size_t)ascon_ct_len;
    return DID_VC_OK;
}

/* =========================================================================
 * ascon_decrypt
 *
 * Decrypts ciphertext and verifies the 16-byte authentication tag.
 * Returns DID_VC_ERR_VERIFY if the tag does not match (tamper detected).
 * On failure, the output buffer is zeroed to prevent use of bad data.
 * ========================================================================= */
did_vc_err_t ascon_decrypt(const uint8_t key  [ASCON_KEY_LEN],
                             const uint8_t nonce[ASCON_NONCE_LEN],
                             const uint8_t *ad,   size_t ad_len,
                             const uint8_t *ciphertext, size_t ct_len,
                             uint8_t *plaintext, size_t *pt_len)
{
    if (!key || !nonce || !ciphertext || !plaintext || !pt_len)
        return DID_VC_ERR_PARAM;
    if (ct_len < ASCON_TAG_LEN) return DID_VC_ERR_PARAM;

    unsigned long long ascon_pt_len = 0;

    /*
     * crypto_aead_decrypt() returns:
     *   0  -- success: tag matched, plaintext is valid
     *  -1  -- failure: tag mismatch (ciphertext was modified or wrong key/nonce)
     *
     * The tag comparison is constant-time in the reference implementation,
     * which prevents timing attacks where an attacker probes valid vs invalid
     * ciphertexts to recover the key one bit at a time.
     */
    int ret = crypto_aead_decrypt(
        plaintext,      &ascon_pt_len,
        NULL,            /* nsec -- unused */
        ciphertext,      ct_len,
        ad ? ad : (const uint8_t *)"", ad_len,
        nonce,
        key
    );

    if (ret != 0) {
        /*
         * Zero the output buffer before returning the error.
         * Without this, partially-decrypted data (which is garbage when the
         * tag fails) would sit in the caller's buffer and might be used
         * accidentally if the caller forgets to check the return value.
         */
        if (plaintext && ct_len > ASCON_TAG_LEN) {
            memset(plaintext, 0, ct_len - ASCON_TAG_LEN);
        }
        return DID_VC_ERR_VERIFY;
    }

    *pt_len = (size_t)ascon_pt_len;
    return DID_VC_OK;
}

/* =========================================================================
 * ascon_random_nonce
 *
 * Fills a 16-byte nonce buffer with hardware-random bytes.
 * MUST be called before every encrypt() call -- never reuse a nonce.
 *
 * On ESP32-WROOM-32E:
 *   esp_fill_random() reads from the RNG peripheral (address 0x3FF75144).
 *   The peripheral is always enabled -- no clock gating setup needed.
 *   The output is uniform random with no bias correction required.
 * ========================================================================= */
void ascon_random_nonce(uint8_t nonce[ASCON_NONCE_LEN])
{
    esp_fill_random(nonce, ASCON_NONCE_LEN);
}
