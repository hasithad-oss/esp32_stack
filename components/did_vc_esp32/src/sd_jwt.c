/**
 * @file sd_jwt.c
 * @brief SD-JWT selective disclosure -- issue, present, verify.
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
 * SD-JWT OVERVIEW (draft-ietf-oauth-selective-disclosure-jwt-07)
 * ---------------------------------------------------------------
 * Issuance:     Issuer hides claim values behind SHA-256 hashes (_sd[]).
 *               Each hash is derived from a random-salt disclosure string.
 * Presentation: Holder selects which disclosures to reveal.
 * Verification: Verifier checks JWT signature, then hash of each disclosure.
 *
 * Random salt source: esp_fill_random() -- hardware TRNG on ESP32-WROOM-32E.
 *
 * MEMORY
 * -------
 * All buffers stack-allocated. Peak: ~3 KB.
 * If stack-overflow panics occur:
 *   idf.py menuconfig -> ESP System Settings -> Main task stack size -> 12288
 *
 */

#include "did_vc.h"
#include "b64url.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>


/*
 * esp_fill_random() -- hardware TRNG on ESP32-WROOM-32E.
 * Used to generate per-disclosure salts. Each salt must be unique and
 * unpredictable to prevent an offline verifier from guessing hidden claims
 * (e.g. "is age = 30?" would be trivially checkable without a salt).
 */
#include "esp_random.h"

/* -------------------------------------------------------------------------
 * Internal: generate a 16-byte random salt and Base64URL-encode it.
 * Output is 22 characters (16 bytes ? 4/3, no padding).
 * ------------------------------------------------------------------------- */
static void generate_salt_b64(char *out, size_t out_len)
{
    uint8_t salt[16];
    esp_fill_random(salt, sizeof(salt));
    b64url_encode(salt, sizeof(salt), out, out_len);
}

/* -------------------------------------------------------------------------
 * Internal: build one disclosure string.
 * Format: Base64URL(["<salt_b64>","<claim_name>",<claim_value>])
 * Returns 0 on success, -1 on overflow.
 * ------------------------------------------------------------------------- */
static int build_disclosure(const sd_claim_t *claim,
                              char *disclosure_b64, size_t b64_len)
{
    char salt_b64[32];
    generate_salt_b64(salt_b64, sizeof(salt_b64));

    /*
     * Inner JSON array: ["salt","name",value]
     * The value field is already a JSON literal stored in claim->value.
     * Examples:
     *   claim->value = "\"Alice\""  ?  inner includes "Alice" (a JSON string)
     *   claim->value = "30"         ?  inner includes 30     (a JSON number)
     */
    char inner[256];
    int inner_len = snprintf(inner, sizeof(inner),
                              "[\"%s\",\"%s\",%s]",
                              salt_b64, claim->name, claim->value);
    if (inner_len < 0 || (size_t)inner_len >= sizeof(inner)) return -1;

    int enc = b64url_encode((const uint8_t *)inner, (size_t)inner_len,
                             disclosure_b64, b64_len);
    return (enc < 0) ? -1 : 0;
}

/* -------------------------------------------------------------------------
 * Internal: SHA-256 hash of a disclosure string ? Base64URL.
 * This is the value stored in the JWT's _sd array.
 * Returns 0 on success.
 *
 * mbedTLS SHA-256 is software on ESP32-WROOM-32E (no hardware SHA on ESP32).
 * On ESP32-S2/S3, the SHA peripheral accelerates this to ~1 cycle/byte.
 * For 8 disclosures of ~100 bytes each, SW SHA-256 takes < 1 ms -- acceptable.
 * ------------------------------------------------------------------------- */
/* Pure-software SHA-256 (no hardware engine, no RTOS semaphore).
 * Avoids the xQueueSemaphoreTake crash that affects mbedTLS hardware SHA on ESP32. */
#define SHA256_ROTR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static const uint32_t SHA256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static void sha256_sw(const uint8_t *data, size_t len, uint8_t *digest)
{
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                     0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    /* Process 64-byte blocks */
    uint8_t block[64];
    uint64_t bitlen = (uint64_t)len * 8;
    size_t i = 0;
    while (i + 64 <= len) {
        uint32_t w[64];
        for (int j=0;j<16;j++)
            w[j]=((uint32_t)data[i+4*j]<<24)|((uint32_t)data[i+4*j+1]<<16)
                |((uint32_t)data[i+4*j+2]<< 8)|((uint32_t)data[i+4*j+3]);
        for (int j=16;j<64;j++){
            uint32_t s0=SHA256_ROTR(w[j-15],7)^SHA256_ROTR(w[j-15],18)^(w[j-15]>>3);
            uint32_t s1=SHA256_ROTR(w[j- 2],17)^SHA256_ROTR(w[j- 2],19)^(w[j- 2]>>10);
            w[j]=w[j-16]+s0+w[j-7]+s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int j=0;j<64;j++){
            uint32_t S1=SHA256_ROTR(e,6)^SHA256_ROTR(e,11)^SHA256_ROTR(e,25);
            uint32_t ch=(e&f)^(~e&g);
            uint32_t t1=hh+S1+ch+SHA256_K[j]+w[j];
            uint32_t S0=SHA256_ROTR(a,2)^SHA256_ROTR(a,13)^SHA256_ROTR(a,22);
            uint32_t maj=(a&b)^(a&c)^(b&c);
            uint32_t t2=S0+maj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
        i += 64;
    }
    /* Final block with padding */
    size_t rem = len - i;
    memcpy(block, data+i, rem);
    block[rem++] = 0x80;
    if (rem > 56) { memset(block+rem,0,64-rem); /* process full pad block */
        uint32_t w[64];
        for (int j=0;j<16;j++) w[j]=((uint32_t)block[4*j]<<24)|((uint32_t)block[4*j+1]<<16)|((uint32_t)block[4*j+2]<<8)|block[4*j+3];
        for (int j=16;j<64;j++){uint32_t s0=SHA256_ROTR(w[j-15],7)^SHA256_ROTR(w[j-15],18)^(w[j-15]>>3);uint32_t s1=SHA256_ROTR(w[j-2],17)^SHA256_ROTR(w[j-2],19)^(w[j-2]>>10);w[j]=w[j-16]+s0+w[j-7]+s1;}
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int j=0;j<64;j++){uint32_t S1=SHA256_ROTR(e,6)^SHA256_ROTR(e,11)^SHA256_ROTR(e,25);uint32_t ch=(e&f)^(~e&g);uint32_t t1=hh+S1+ch+SHA256_K[j]+w[j];uint32_t S0=SHA256_ROTR(a,2)^SHA256_ROTR(a,13)^SHA256_ROTR(a,22);uint32_t maj=(a&b)^(a&c)^(b&c);uint32_t t2=S0+maj;hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
        memset(block,0,56); rem=0;
    } else { memset(block+rem,0,56-rem); rem=56; }
    block[56]=(uint8_t)(bitlen>>56);block[57]=(uint8_t)(bitlen>>48);
    block[58]=(uint8_t)(bitlen>>40);block[59]=(uint8_t)(bitlen>>32);
    block[60]=(uint8_t)(bitlen>>24);block[61]=(uint8_t)(bitlen>>16);
    block[62]=(uint8_t)(bitlen>> 8);block[63]=(uint8_t)(bitlen    );
    uint32_t w[64];
    for (int j=0;j<16;j++) w[j]=((uint32_t)block[4*j]<<24)|((uint32_t)block[4*j+1]<<16)|((uint32_t)block[4*j+2]<<8)|block[4*j+3];
    for (int j=16;j<64;j++){uint32_t s0=SHA256_ROTR(w[j-15],7)^SHA256_ROTR(w[j-15],18)^(w[j-15]>>3);uint32_t s1=SHA256_ROTR(w[j-2],17)^SHA256_ROTR(w[j-2],19)^(w[j-2]>>10);w[j]=w[j-16]+s0+w[j-7]+s1;}
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for (int j=0;j<64;j++){uint32_t S1=SHA256_ROTR(e,6)^SHA256_ROTR(e,11)^SHA256_ROTR(e,25);uint32_t ch=(e&f)^(~e&g);uint32_t t1=hh+S1+ch+SHA256_K[j]+w[j];uint32_t S0=SHA256_ROTR(a,2)^SHA256_ROTR(a,13)^SHA256_ROTR(a,22);uint32_t maj=(a&b)^(a&c)^(b&c);uint32_t t2=S0+maj;hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
    h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    for (int j=0;j<8;j++){digest[4*j]=(uint8_t)(h[j]>>24);digest[4*j+1]=(uint8_t)(h[j]>>16);digest[4*j+2]=(uint8_t)(h[j]>>8);digest[4*j+3]=(uint8_t)(h[j]);}
}

/* -------------------------------------------------------------------------
 * Internal: SHA-256 a disclosure string and Base64URL-encode the digest.
 * Produces the per-claim hash that goes into (issue) or is matched against
 * (verify) the JWT's _sd array. Returns 0 on success, -1 on overflow.
 * ------------------------------------------------------------------------- */
static int hash_disclosure(const char *disclosure_b64,
                             char *hash_b64, size_t hash_b64_len)
{
    uint8_t digest[32];
    sha256_sw((const uint8_t *)disclosure_b64, strlen(disclosure_b64), digest);
    int enc = b64url_encode(digest, sizeof(digest), hash_b64, hash_b64_len);
    return (enc < 0) ? -1 : 0;
}

/* =========================================================================
 * sd_jwt_issue
 * ========================================================================= */
did_vc_err_t sd_jwt_issue(const did_identity_t *issuer,
                            const vc_descriptor_t *vc,
                            const sd_claim_t *sd_claims, size_t n_claims,
                            char *sd_jwt_out, size_t out_len)
{
    if (!issuer || !vc || !sd_claims || n_claims == 0 || !sd_jwt_out || !out_len)
        return DID_VC_ERR_PARAM;
    if (n_claims > SD_JWT_MAX_DISCLOSURES) return DID_VC_ERR_PARAM;

    /* Stack-allocated disclosure storage -- no heap needed. */
    char disclosures[SD_JWT_MAX_DISCLOSURES][SD_JWT_DISCLOSURE_MAX];
    char hash_b64s  [SD_JWT_MAX_DISCLOSURES][48]; /* SHA-256 B64 = 43 chars */

    for (size_t i = 0; i < n_claims; i++) {
        if (build_disclosure(&sd_claims[i], disclosures[i], SD_JWT_DISCLOSURE_MAX))
            return DID_VC_ERR_OVERFLOW;
        if (hash_disclosure(disclosures[i], hash_b64s[i], sizeof(hash_b64s[i])))
            return DID_VC_ERR_CRYPTO;
    }

    /* Build the "_sd" JSON array fragment. */
    char sd_array[512];
    int  pos = 0;
    pos += snprintf(sd_array + pos, sizeof(sd_array) - pos, "\"_sd\":[");
    for (size_t i = 0; i < n_claims; i++) {
        pos += snprintf(sd_array + pos, sizeof(sd_array) - pos,
                        "%s\"%s\"", (i > 0) ? "," : "", hash_b64s[i]);
    }
    pos += snprintf(sd_array + pos, sizeof(sd_array) - pos, "]");
    if (pos < 0 || (size_t)pos >= sizeof(sd_array)) return DID_VC_ERR_OVERFLOW;

    /* Replace vc->subject with the _sd array in the JWT payload. */
    vc_descriptor_t vc_sd = *vc;
    int sub_len = snprintf(vc_sd.subject, sizeof(vc_sd.subject), "{%s}", sd_array);
    if (sub_len < 0 || (size_t)sub_len >= sizeof(vc_sd.subject))
        return DID_VC_ERR_OVERFLOW;

    /* Issue the base JWT (claims are in disclosures, not the payload). */
    char base_jwt[VC_JWT_MAX_LEN];
    did_vc_err_t err = vc_issue_jwt(issuer, &vc_sd, base_jwt, sizeof(base_jwt));
    if (err != DID_VC_OK) return err;

    /* Append disclosures: <base_jwt>~<disc0>~<disc1>~...~ */
    int total = snprintf(sd_jwt_out, out_len, "%s~", base_jwt);
    if (total < 0 || (size_t)total >= out_len) return DID_VC_ERR_OVERFLOW;

    for (size_t i = 0; i < n_claims; i++) {
        int app = snprintf(sd_jwt_out + total, out_len - total,
                            "%s~", disclosures[i]);
        if (app < 0) return DID_VC_ERR_OVERFLOW;
        total += app;
        if ((size_t)total >= out_len) return DID_VC_ERR_OVERFLOW;
    }

    return DID_VC_OK;
}

/* =========================================================================
 * sd_jwt_present
 * ========================================================================= */
did_vc_err_t sd_jwt_present(const char *sd_jwt_full,
                              const char * const *reveal_names,
                              char *presentation, size_t out_len)
{
    if (!sd_jwt_full || !reveal_names || !presentation || !out_len)
        return DID_VC_ERR_PARAM;

    /* Work on a mutable copy to allow in-place splitting on '~'. */
    char work[SD_JWT_MAX_LEN];
    size_t full_len = strlen(sd_jwt_full);
    if (full_len >= sizeof(work)) return DID_VC_ERR_OVERFLOW;
    memcpy(work, sd_jwt_full, full_len + 1);

    char *tilde = strchr(work, '~');
    if (!tilde) return DID_VC_ERR_FORMAT;
    *tilde = '\0'; /* NUL-terminate the base JWT */

    /* Collect all disclosure pointers. */
    char *disc_ptrs[SD_JWT_MAX_DISCLOSURES];
    size_t n_disc = 0;
    char *ptr = tilde + 1;
    while (*ptr && n_disc < SD_JWT_MAX_DISCLOSURES) {
        char *next = strchr(ptr, '~');
        if (!next) break;
        *next = '\0';
        if (strlen(ptr) > 0) disc_ptrs[n_disc++] = ptr;
        ptr = next + 1;
    }

    /* Start the presentation with the base JWT. */
    int written = snprintf(presentation, out_len, "%s~", work);
    if (written < 0 || (size_t)written >= out_len) return DID_VC_ERR_OVERFLOW;

    size_t reveals_found = 0;
    for (size_t i = 0; i < n_disc; i++) {
        /* Decode this disclosure to extract the claim name. */
        uint8_t decoded[256]; size_t decoded_len = 0;
        if (b64url_decode(disc_ptrs[i], decoded, sizeof(decoded), &decoded_len))
            continue;
        decoded[decoded_len] = '\0';

        /* Find claim name -- it is the second string in ["salt","name",value]. */
        const char *p = (const char *)decoded;
        int qc = 0; size_t j = 0;
        for (; j < decoded_len; j++) {
            if (p[j] == '"') { qc++; if (qc == 3) { j++; break; } }
        }
        char claim_name[64]; size_t k = 0;
        while (j < decoded_len && p[j] != '"' && k < sizeof(claim_name) - 1)
            claim_name[k++] = p[j++];
        claim_name[k] = '\0';

        /* Check if this claim is in the reveal list. */
        bool reveal = false;
        for (size_t r = 0; reveal_names[r] != NULL; r++) {
            if (strcmp(claim_name, reveal_names[r]) == 0) {
                reveal = true; reveals_found++; break;
            }
        }
        if (reveal) {
            int app = snprintf(presentation + written, out_len - written,
                                "%s~", disc_ptrs[i]);
            if (app < 0 || (size_t)(written + app) >= out_len)
                return DID_VC_ERR_OVERFLOW;
            written += app;
        }
    }

    if (reveals_found == 0) return DID_VC_ERR_NOT_FOUND;
    return DID_VC_OK;
}

/* =========================================================================
 * sd_jwt_verify
 * ========================================================================= */
did_vc_err_t sd_jwt_verify(const char *presentation,
                             const uint8_t issuer_pub[DID_ED25519_PUB_LEN],
                             uint32_t current_time,
                             sd_claim_callback_t claim_cb, void *cb_ctx)
{
    if (!presentation || !issuer_pub) return DID_VC_ERR_PARAM;

    char work[SD_JWT_MAX_LEN];
    size_t plen = strlen(presentation);
    if (plen >= sizeof(work)) return DID_VC_ERR_OVERFLOW;
    memcpy(work, presentation, plen + 1);

    char *tilde = strchr(work, '~');
    if (!tilde) return DID_VC_ERR_FORMAT;
    *tilde = '\0';

    /* Verify the base JWT signature and expiry. */
    did_vc_err_t err = vc_verify_jwt(work, issuer_pub, current_time);
    if (err != DID_VC_OK) return err;

    /* Decode the JWT payload to access the _sd array. */
    const char *dot1 = strchr(work, '.');
    const char *dot2 = dot1 ? strchr(dot1 + 1, '.') : NULL;
    if (!dot1 || !dot2) return DID_VC_ERR_FORMAT;

    char payload_b64[750];  /* SD base payload_b64 needs ~696 bytes */
    size_t pay_b64_len = (size_t)(dot2 - dot1 - 1);
    if (pay_b64_len >= sizeof(payload_b64)) return DID_VC_ERR_OVERFLOW;
    memcpy(payload_b64, dot1 + 1, pay_b64_len); payload_b64[pay_b64_len] = '\0';

    uint8_t payload_json[600]; size_t pj_len = 0;  /* SD payload JSON ~522 bytes */
    if (b64url_decode(payload_b64, payload_json, sizeof(payload_json), &pj_len))
        return DID_VC_ERR_FORMAT;
    payload_json[pj_len] = '\0';

    const char *sd_section = strstr((char *)payload_json, "\"_sd\":[");
    if (!sd_section) return DID_VC_ERR_FORMAT;

    /* Verify each presented disclosure. */
    char *ptr = tilde + 1;
    while (*ptr) {
        char *next_tilde = strchr(ptr, '~');
        if (!next_tilde) break;
        *next_tilde = '\0';
        if (!strlen(ptr)) { ptr = next_tilde + 1; continue; }

        /* Hash this disclosure and check it against the _sd array. */
        char hash_b64[48];
        if (hash_disclosure(ptr, hash_b64, sizeof(hash_b64)))
            return DID_VC_ERR_CRYPTO;
        if (!strstr(sd_section, hash_b64))
            return DID_VC_ERR_VERIFY; /* disclosure not in JWT -- tampered */

        /* Decode the disclosure to recover the claim name and value. */
        uint8_t decoded[256]; size_t decoded_len = 0;
        if (b64url_decode(ptr, decoded, sizeof(decoded), &decoded_len))
            return DID_VC_ERR_FORMAT;
        decoded[decoded_len] = '\0';

        /* Parse ["salt","name",value] -- extract name (3rd/4th quote pair)
         * and value (everything after the last comma until ']'). */
        const char *p = (const char *)decoded;
        int qc = 0; size_t ni = 0;
        for (; ni < decoded_len; ni++) {
            if (p[ni] == '"') { qc++; if (qc == 3) { ni++; break; } }
        }
        char claim_name[64]; size_t ki = 0;
        while (ni < decoded_len && p[ni] != '"' && ki < sizeof(claim_name) - 1)
            claim_name[ki++] = p[ni++];
        claim_name[ki] = '\0';
        ni += 2; /* skip closing " and comma */

        char claim_value[128]; ki = 0;
        while (ni < decoded_len && p[ni] != ']' && ki < sizeof(claim_value) - 1)
            claim_value[ki++] = p[ni++];
        /* Strip surrounding quotes if value is a JSON string. */
        if (ki > 1 && claim_value[0] == '"' && claim_value[ki-1] == '"') {
            memmove(claim_value, claim_value + 1, ki - 2);
            claim_value[ki - 2] = '\0';
        } else {
            claim_value[ki] = '\0';
        }

        if (claim_cb) claim_cb(claim_name, claim_value, cb_ctx);
        ptr = next_tilde + 1;
    }
    return DID_VC_OK;
}
