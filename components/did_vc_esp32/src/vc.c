/**
 * @file vc.c
 * @brief JWT-VC issuance and verification (W3C VC Data Model 1.1).
 *
 * Toolchain : ESP-IDF v5.5.4
 * Target    : ESP32-WROOM-32E
 * Host OS   : Windows 10 (64-bit)
 * Workflow  : ESP-IDF Command Prompt  (idf.py commands)
 *
 * BUILD
 * ------
 * Compiled automatically by: idf.py build
 * (from the ESP-IDF Command Prompt -- Start -> "ESP-IDF v5.5.4 CMD")
 *
 * JWT-VC FORMAT
 * -------------
 * Header   : {"alg":"EdDSA","typ":"JWT"} -- Base64URL-encoded
 * Payload  : W3C VC Data Model 1.1 claims -- Base64URL-encoded
 * Signature: Ed25519 over ASCII("header.payload")
 *
 * All buffers are stack-allocated (no heap).
 * Peak stack: ~1.5 KB.  Main task stack is 8192 B (sdkconfig.defaults).
 * To increase: idf.py menuconfig ->
 *   Component config -> ESP System Settings -> Main task stack size
 *
 */

#include "did_vc.h"
#include "b64url.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "mbedtls/sha256.h"  /* Used by sd_jwt.c; included here for completeness */

/*
 * Hard-coded Base64URL of: {"alg":"EdDSA","typ":"JWT"}
 * Pre-computing this constant saves ~50 bytes of stack and a b64url_encode()
 * call on every issuance. It never changes -- EdDSA is the only algorithm.
 *
 * To verify independently, run in any Python 3 console on Windows:
 *   import base64, json
 *   base64.urlsafe_b64encode(json.dumps({"alg":"EdDSA","typ":"JWT"},
 *       separators=(',',':')).encode()).rstrip(b'=').decode()
 *   # ? 'eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9'
 */
#define JWT_HEADER_B64 "eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9"

/* =========================================================================
 * vc_issue_jwt
 * ========================================================================= */
did_vc_err_t vc_issue_jwt(const did_identity_t *issuer,
                            const vc_descriptor_t *vc,
                            char *jwt_out, size_t out_len)
{
    if (!issuer || !vc || !jwt_out || out_len == 0) return DID_VC_ERR_PARAM;

    /* Step 1: Build the JSON payload on the stack.
     * 512 bytes covers all mandatory fields plus a subject JSON of ~200 chars.
     * If credentialSubject is larger, increase VC_SUBJECT_MAX_LEN in
     * did_vc.h and this local buffer accordingly. */
    char payload_json[600];  /* SD-JWT payload needs ~522 bytes */
    int  payload_json_len;

    if (vc->expires_at != 0) {
        payload_json_len = snprintf(payload_json, sizeof(payload_json),
            "{"
              "\"iss\":\"%s\","
              "\"sub\":\"%s\","
              "\"nbf\":%lu,"
              "\"exp\":%lu,"
              "\"jti\":\"%s\","
              "\"vc\":{"
                "\"@context\":[\"https://www.w3.org/2018/credentials/v1\"],"
                "\"type\":[\"VerifiableCredential\",\"%s\"],"
                "\"credentialSubject\":%s"
              "}"
            "}",
            issuer->did, issuer->did,
            (unsigned long)vc->issued_at,
            (unsigned long)vc->expires_at,
            vc->id, vc->type, vc->subject);
    } else {
        payload_json_len = snprintf(payload_json, sizeof(payload_json),
            "{"
              "\"iss\":\"%s\","
              "\"sub\":\"%s\","
              "\"nbf\":%lu,"
              "\"jti\":\"%s\","
              "\"vc\":{"
                "\"@context\":[\"https://www.w3.org/2018/credentials/v1\"],"
                "\"type\":[\"VerifiableCredential\",\"%s\"],"
                "\"credentialSubject\":%s"
              "}"
            "}",
            issuer->did, issuer->did,
            (unsigned long)vc->issued_at,
            vc->id, vc->type, vc->subject);
    }

    if (payload_json_len < 0 || (size_t)payload_json_len >= sizeof(payload_json))
        return DID_VC_ERR_OVERFLOW;

    /* Step 2: Base64URL-encode the payload.
     * Output is 4/3 ? input, rounded up to nearest 4-char group. */
    char payload_b64[700];  /* base64url of ~476-byte payload needs ~635 bytes */
    int  payload_b64_len = b64url_encode(
        (const uint8_t *)payload_json, (size_t)payload_json_len,
        payload_b64, sizeof(payload_b64));
    if (payload_b64_len < 0) return DID_VC_ERR_OVERFLOW;

    /* Step 3: Build the signing input.
     * Per RFC 7515 sec.7.2.1, the signature covers the ASCII bytes of
     * "Base64URL(header).Base64URL(payload)" -- no extra hashing. */
    char signing_input[750];  /* header(37) + "." + payload_b64(~635) = ~673 bytes */
    int  signing_len = snprintf(signing_input, sizeof(signing_input),
                                 "%s.%s", JWT_HEADER_B64, payload_b64);
    if (signing_len < 0 || (size_t)signing_len >= sizeof(signing_input))
        return DID_VC_ERR_OVERFLOW;

    /* Step 4: Ed25519 sign. did_sign() rebuilds the mbedTLS pk context
     * from the raw key bytes, signs, then frees the context. */
    uint8_t sig_raw[DID_ED25519_SIG_LEN];
    did_vc_err_t err = did_sign(issuer,
                                 (const uint8_t *)signing_input,
                                 (size_t)signing_len, sig_raw);
    if (err != DID_VC_OK) return err;

    /* Step 5: Base64URL-encode the 64-byte signature. */
    char sig_b64[96];
    int  sig_b64_len = b64url_encode(sig_raw, DID_ED25519_SIG_LEN,
                                      sig_b64, sizeof(sig_b64));
    if (sig_b64_len < 0) return DID_VC_ERR_OVERFLOW;

    /* Step 6: Assemble the compact JWT: header.payload.signature */
    int total = snprintf(jwt_out, out_len, "%s.%s", signing_input, sig_b64);
    if (total < 0 || (size_t)total >= out_len) return DID_VC_ERR_OVERFLOW;

    return DID_VC_OK;
}

/* =========================================================================
 * Internal helpers -- minimal JSON field extraction.
 * These are NOT a full JSON parser. They rely on the controlled format of
 * JWTs that WE produce -- never use them on untrusted arbitrary JSON.
 * ========================================================================= */

/* Extracts the string value of "key" from a JWT JSON object into out (e.g. "alg"). */
static int json_get_string(const char *json, const char *key,
                             char *out, size_t out_len)
{
    char pattern[80];
    snprintf(pattern, sizeof(pattern), "\"%s\":\"", key);
    const char *pos = strstr(json, pattern);
    if (!pos) return -1;
    pos += strlen(pattern);
    size_t i = 0;
    while (pos[i] && pos[i] != '"' && i < out_len - 1) { out[i] = pos[i]; i++; }
    if (pos[i] != '"') return -1;
    out[i] = '\0';
    return 0;
}

/* Extracts the unsigned-integer value of "key" from a JWT JSON object (e.g. "exp"/"nbf"). */
static int json_get_uint32(const char *json, const char *key, uint32_t *out)
{
    char pattern[80];
    snprintf(pattern, sizeof(pattern), "\"%s\":", key);
    const char *pos = strstr(json, pattern);
    if (!pos) return -1;
    pos += strlen(pattern);
    while (*pos == ' ' || *pos == '\t') pos++;
    unsigned long val = 0;
    while (*pos >= '0' && *pos <= '9') { val = val * 10 + (*pos - '0'); pos++; }
    *out = (uint32_t)val;
    return 0;
}

/* =========================================================================
 * vc_verify_jwt
 * ========================================================================= */
did_vc_err_t vc_verify_jwt(const char *jwt,
                             const uint8_t issuer_pub[DID_ED25519_PUB_LEN],
                             uint32_t current_time)
{
    if (!jwt || !issuer_pub) return DID_VC_ERR_PARAM;

    /* Split "header.payload.signature" by finding the two '.' separators. */
    const char *dot1 = strchr(jwt, '.');
    if (!dot1) return DID_VC_ERR_FORMAT;
    const char *dot2 = strchr(dot1 + 1, '.');
    if (!dot2) return DID_VC_ERR_FORMAT;

    /* The signing input is everything before the second dot. */
    size_t signing_len = (size_t)(dot2 - jwt);

    char header_b64 [64];
    char payload_b64[700];  /* base64url of ~476-byte payload needs ~635 bytes */
    char sig_b64    [96];

    size_t hdr_len = (size_t)(dot1 - jwt);
    size_t pay_len = (size_t)(dot2 - dot1 - 1);
    size_t sig_len = strlen(dot2 + 1);

    if (hdr_len >= sizeof(header_b64)  ||
        pay_len >= sizeof(payload_b64) ||
        sig_len >= sizeof(sig_b64))
        return DID_VC_ERR_OVERFLOW;

    memcpy(header_b64,  jwt,       hdr_len); header_b64 [hdr_len] = '\0';
    memcpy(payload_b64, dot1 + 1,  pay_len); payload_b64[pay_len] = '\0';
    memcpy(sig_b64,     dot2 + 1,  sig_len); sig_b64    [sig_len] = '\0';

    /* Decode and validate the header. */
    uint8_t header_json[64]; size_t hj_len = 0;
    if (b64url_decode(header_b64, header_json, sizeof(header_json), &hj_len))
        return DID_VC_ERR_FORMAT;
    header_json[hj_len] = '\0';

    char alg[16];
    if (json_get_string((char *)header_json, "alg", alg, sizeof(alg)) != 0 ||
        strcmp(alg, "EdDSA") != 0)
        return DID_VC_ERR_FORMAT;

    /* Decode the payload. */
    uint8_t payload_json[600];  /* SD payload JSON ~522 bytes */ size_t pj_len = 0;
    if (b64url_decode(payload_b64, payload_json, sizeof(payload_json), &pj_len))
        return DID_VC_ERR_FORMAT;
    payload_json[pj_len] = '\0';

    /* Check expiry if caller provided a current timestamp.
     * Pass current_time=0 to skip expiry check (e.g. in tests). */
    if (current_time != 0) {
        uint32_t exp = 0;
        if (json_get_uint32((char *)payload_json, "exp", &exp) == 0) {
            if (current_time > exp) return DID_VC_ERR_EXPIRED;
        }
    }

    /* Decode and verify the Ed25519 signature. */
    uint8_t sig_raw[DID_ED25519_SIG_LEN + 4]; size_t sr_len = 0;
    if (b64url_decode(sig_b64, sig_raw, sizeof(sig_raw), &sr_len) != 0 ||
        sr_len != DID_ED25519_SIG_LEN)
        return DID_VC_ERR_FORMAT;

    /*
     * Verify signature over the signing input bytes (not the decoded payload).
     * jwt points to the start of "header.payload.signature", so
     * jwt[0..signing_len-1] = "header_b64.payload_b64".
     */
    return did_verify(issuer_pub, (const uint8_t *)jwt, signing_len, sig_raw);
}
