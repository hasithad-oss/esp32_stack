/**
 * @file b64url.h
 * @brief Minimal Base64URL encode/decode -- no padding ('='), URL-safe alphabet.
 *
 * JWT uses Base64URL for header, payload, and signature.
 * SD-JWT uses it for disclosures.
 * These functions operate on byte arrays and write NUL-terminated strings.
 *
 * Implementation is zero-dependency: no malloc, no stdio, no stdlib.
 * All buffers are caller-supplied.
 *
 * Flash: < 1 KB.
 * SRAM : zero static, zero heap -- purely stack-based with caller buffers.
 */

#ifndef B64URL_H
#define B64URL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Compute Base64URL output length for a given input length.
 * No padding ? ceil(n * 4 / 3).
 */
static inline size_t b64url_encoded_len(size_t in_len)
{
    return (in_len + 2) / 3 * 4; /* may be over-estimate by 0-2 chars; always safe */
}

/**
 * @brief Compute maximum plaintext length for a given Base64URL input length.
 */
static inline size_t b64url_decoded_len(size_t b64_len)
{
    return (b64_len * 3) / 4 + 1; /* +1 for safety */
}

/**
 * @brief Encode binary data to Base64URL (no padding).
 *
 * @param[in]  src     Binary input.
 * @param[in]  src_len Byte length of src.
 * @param[out] dst     Output buffer; must be ? b64url_encoded_len(src_len)+1 bytes.
 * @param[in]  dst_len Size of dst.
 * @return Number of characters written (excluding NUL), or -1 on overflow.
 */
int b64url_encode(const uint8_t *src, size_t src_len, char *dst, size_t dst_len);

/**
 * @brief Decode Base64URL string to binary.
 *
 * Handles both padded ('=') and unpadded input.
 *
 * @param[in]  src     Base64URL string (NUL-terminated).
 * @param[out] dst     Binary output buffer.
 * @param[in]  dst_len Size of dst.
 * @param[out] out_len Actual bytes decoded.
 * @return 0 on success, -1 on invalid input or overflow.
 */
int b64url_decode(const char *src, uint8_t *dst, size_t dst_len, size_t *out_len);

#ifdef __cplusplus
}
#endif
#endif /* B64URL_H */
