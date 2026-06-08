/**
 * @file b64url.c
 * @brief Base64URL encode/decode implementation.
 *
 * The Base64URL alphabet uses '+' ? '-' and '/' ? '_' relative to standard
 * Base64, and omits padding '=' characters. This is required by the JWT spec
 * (RFC 7515 sec.2) and used throughout the DID/VC stack.
 */

#include "b64url.h"
#include <string.h>

/* URL-safe Base64 alphabet (RFC 4648 sec.5) */
static const char B64URL_CHARS[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* =========================================================================
 * b64url_encode
 * ========================================================================= */
int b64url_encode(const uint8_t *src, size_t src_len, char *dst, size_t dst_len)
{
    if (!src || !dst) return -1;

    size_t required = b64url_encoded_len(src_len) + 1; /* +1 for NUL */
    if (dst_len < required) return -1;

    size_t i = 0; /* input byte index  */
    size_t j = 0; /* output char index */

    /* Process 3 input bytes ? 4 output chars in each iteration.
     * Each group of 3 bytes forms a 24-bit block split into four 6-bit values. */
    while (i + 2 < src_len) {
        uint32_t block = ((uint32_t)src[i]   << 16)
                       | ((uint32_t)src[i+1] <<  8)
                       | ((uint32_t)src[i+2]);
        dst[j++] = B64URL_CHARS[(block >> 18) & 0x3F];
        dst[j++] = B64URL_CHARS[(block >> 12) & 0x3F];
        dst[j++] = B64URL_CHARS[(block >>  6) & 0x3F];
        dst[j++] = B64URL_CHARS[(block      ) & 0x3F];
        i += 3;
    }

    /* Handle remaining 1 or 2 bytes (no padding added). */
    if (i + 1 == src_len) {
        /* One byte left ? 2 output chars */
        uint32_t block = (uint32_t)src[i] << 16;
        dst[j++] = B64URL_CHARS[(block >> 18) & 0x3F];
        dst[j++] = B64URL_CHARS[(block >> 12) & 0x3F];
    } else if (i + 2 == src_len) {
        /* Two bytes left ? 3 output chars */
        uint32_t block = ((uint32_t)src[i] << 16) | ((uint32_t)src[i+1] << 8);
        dst[j++] = B64URL_CHARS[(block >> 18) & 0x3F];
        dst[j++] = B64URL_CHARS[(block >> 12) & 0x3F];
        dst[j++] = B64URL_CHARS[(block >>  6) & 0x3F];
    }

    dst[j] = '\0';
    return (int)j;
}

/* =========================================================================
 * b64url_decode -- helper to convert a Base64URL char to 6-bit value
 * ========================================================================= */
static int b64url_char_to_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62; /* accept both URL-safe and standard */
    if (c == '_' || c == '/') return 63;
    if (c == '=') return 0;  /* padding -- treat as zero */
    return -1; /* invalid */
}

/* =========================================================================
 * b64url_decode -- decode a Base64URL string into raw bytes (tolerates
 *                  '=' padding and both URL-safe and standard alphabets)
 * ========================================================================= */
int b64url_decode(const char *src, uint8_t *dst, size_t dst_len, size_t *out_len)
{
    if (!src || !dst || !out_len) return -1;

    size_t src_len = strlen(src);
    /* Strip trailing '=' padding if present */
    while (src_len > 0 && src[src_len - 1] == '=') src_len--;

    /* Each group of 4 chars decodes to 3 bytes. */
    size_t max_out = (src_len * 3) / 4 + 1;
    if (dst_len < max_out) return -1;

    size_t i = 0; /* input index  */
    size_t j = 0; /* output index */

    while (i + 3 < src_len) {
        int v0 = b64url_char_to_val(src[i]);
        int v1 = b64url_char_to_val(src[i+1]);
        int v2 = b64url_char_to_val(src[i+2]);
        int v3 = b64url_char_to_val(src[i+3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return -1;

        uint32_t block = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12)
                       | ((uint32_t)v2 <<  6) | ((uint32_t)v3);
        dst[j++] = (block >> 16) & 0xFF;
        dst[j++] = (block >>  8) & 0xFF;
        dst[j++] = (block      ) & 0xFF;
        i += 4;
    }

    /* Handle 2 or 3 remaining chars. */
    size_t rem = src_len - i;
    if (rem == 2) {
        int v0 = b64url_char_to_val(src[i]);
        int v1 = b64url_char_to_val(src[i+1]);
        if (v0 < 0 || v1 < 0) return -1;
        dst[j++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
    } else if (rem == 3) {
        int v0 = b64url_char_to_val(src[i]);
        int v1 = b64url_char_to_val(src[i+1]);
        int v2 = b64url_char_to_val(src[i+2]);
        if (v0 < 0 || v1 < 0 || v2 < 0) return -1;
        dst[j++] = (uint8_t)(((uint32_t)v0 << 2) | ((uint32_t)v1 >> 4));
        dst[j++] = (uint8_t)(((uint32_t)v1 << 4) | ((uint32_t)v2 >> 2));
    }

    *out_len = j;
    return 0;
}
