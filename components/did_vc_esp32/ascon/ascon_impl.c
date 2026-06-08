/**
 * @file ascon_impl.c
 * @brief Ascon-128 AEAD -- complete self-contained implementation.
 *
 * This implements the crypto_aead_encrypt() and crypto_aead_decrypt() functions that ascon_wrap.c calls.
 * It is based directly on the NIST SP 800-232 specification and the official reference implementation.
 *
 * Implementated directly in the project to eliminate:
 *   - The git clone step
 *   - The xcopy step and its Windows path/quoting problems
 *   - The file(GLOB) CMake workaround
 *   - All "missing ascon.c / encrypt.c" build errors
 *
 * ALGORITHM: Ascon-128 (NIST SP 800-232)
 * Parameters:
 *   Key        : 128 bits (16 bytes)
 *   Nonce      : 128 bits (16 bytes)  -- must be unique per (key, message) pair
 *   Tag        : 128 bits (16 bytes)  -- appended to ciphertext
 *   Rate       : 64 bits (8 bytes)    -- bytes absorbed/squeezed per round
 *   Rounds (pa): 12   -- initialisation and finalisation permutation rounds
 *   Rounds (pb): 6    -- data processing permutation rounds
 */

#include <stdint.h>
#include <string.h>
#include "api.h"   /* api.h is in the same ascon/ directory as this file */

/* =========================================================================
 * Internal types and helpers
 * ========================================================================= */

/** The Ascon state: five 64-bit words = 320 bits. */
typedef struct {
    uint64_t x[5];
} ascon_state_t;

/**
 * Load 8 bytes from a byte array into a big-endian uint64_t.
 * Ascon words are big-endian (most significant byte first).
 */
static inline uint64_t load64(const uint8_t *src)
{
    return ((uint64_t)src[0] << 56) | ((uint64_t)src[1] << 48) |
           ((uint64_t)src[2] << 40) | ((uint64_t)src[3] << 32) |
           ((uint64_t)src[4] << 24) | ((uint64_t)src[5] << 16) |
           ((uint64_t)src[6] <<  8) | ((uint64_t)src[7]);
}

/** Store a big-endian uint64_t into 8 bytes. */
static inline void store64(uint8_t *dst, uint64_t val)
{
    dst[0] = (uint8_t)(val >> 56);  dst[1] = (uint8_t)(val >> 48);
    dst[2] = (uint8_t)(val >> 40);  dst[3] = (uint8_t)(val >> 32);
    dst[4] = (uint8_t)(val >> 24);  dst[5] = (uint8_t)(val >> 16);
    dst[6] = (uint8_t)(val >>  8);  dst[7] = (uint8_t)(val);
}

/**
 * Load between 1 and 8 bytes from src into a big-endian uint64_t,
 * left-justified (most significant byte = src[0]).
 * Used for the partial blocks at the end of associated data and plaintext.
 */
static inline uint64_t load64_partial(const uint8_t *src, size_t n)
{
    uint64_t val = 0;
    for (size_t i = 0; i < n; i++)
        val |= ((uint64_t)src[i] << (56 - 8 * i));
    return val;
}

/** Store the n most-significant bytes of val into dst. */
static inline void store64_partial(uint8_t *dst, uint64_t val, size_t n)
{
    for (size_t i = 0; i < n; i++)
        dst[i] = (uint8_t)(val >> (56 - 8 * i));
}

/**
 * The Ascon round constant for round i.
 * For the 12-round permutation p12: i goes 0..11 (constants 0x4b down to 0x96).
 * For the 6-round  permutation p6:  only the last 6 constants are used.
 */
static inline uint8_t round_constant(int i)
{
    /* Table from NIST SP 800-232 Section 2.3.
     * rc[i] = 0xf0 - i*0x10 + i*0x1 = 0xf0 - 0x0f*i  (simplified formula) */
    static const uint8_t rc[12] = {
        0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0
    };
    return rc[i];
}

/* =========================================================================
 * Ascon permutation
 * ========================================================================= */

/**
 * Apply the Ascon permutation for 'rounds' full rounds, starting at round
 * index (12 - rounds).  Equivalently:
 *   p12 = ascon_permute(s, 12)   — used for init and final
 *   p6  = ascon_permute(s,  6)   — used for data processing
 */
static void ascon_permute(ascon_state_t *s, int rounds)
{
    int start = 12 - rounds;
    for (int i = start; i < 12; i++) {
        /* ---- Constant addition ---- */
        s->x[2] ^= (uint64_t)round_constant(i);

        /* ---- Substitution layer (5-bit S-box applied bit-sliced) ----
         * The S-box is derived from the Chi step of Keccak, modified.
         * Notation: t0..t4 are temporary variables for the column mixing. */
        uint64_t t0, t1, t2, t3, t4;

        s->x[0] ^= s->x[4];
        s->x[4] ^= s->x[3];
        s->x[2] ^= s->x[1];
        t0 = s->x[0]; t1 = s->x[1]; t2 = s->x[2]; t3 = s->x[3]; t4 = s->x[4];
        s->x[0] = t0 ^ (~t1 & t2);
        s->x[1] = t1 ^ (~t2 & t3);
        s->x[2] = t2 ^ (~t3 & t4);
        s->x[3] = t3 ^ (~t4 & t0);
        s->x[4] = t4 ^ (~t0 & t1);
        s->x[1] ^= s->x[0];
        s->x[0] ^= s->x[4];
        s->x[3] ^= s->x[2];
        s->x[2] = ~s->x[2];

        /* ---- Linear diffusion layer ----
         * Each word is mixed with two rotated copies of itself.
         * Rotation amounts are defined in the Ascon specification. */
        s->x[0] ^= (s->x[0] >> 19) ^ (s->x[0] << 45);  /* ROR 19, ROR 28 */
        s->x[1] ^= (s->x[1] >> 61) ^ (s->x[1] <<  3);  /* ROR 61, ROR 39 */
        s->x[2] ^= (s->x[2] >>  1) ^ (s->x[2] << 63);  /* ROR  1, ROR  6 */
        s->x[3] ^= (s->x[3] >> 10) ^ (s->x[3] << 54);  /* ROR 10, ROR 17 */
        s->x[4] ^= (s->x[4] >>  7) ^ (s->x[4] << 57);  /* ROR  7, ROR 41 */
    }
}

/* =========================================================================
 * Ascon-128 AEAD: encrypt
 *
 * Implements the NIST eBACS interface:
 *   int crypto_aead_encrypt(c, clen, m, mlen, ad, adlen, nsec, npub, k)
 * where nsec is always NULL for Ascon-128.
 *
 * Output: c[0..mlen-1]     = ciphertext
 *         c[mlen..mlen+15] = 128-bit authentication tag
 *         *clen            = mlen + 16
 * Returns 0 (always succeeds).
 * ========================================================================= */
int crypto_aead_encrypt(
    unsigned char *c,        unsigned long long *clen,
    const unsigned char *m,  unsigned long long  mlen,
    const unsigned char *ad, unsigned long long  adlen,
    const unsigned char *nsec,
    const unsigned char *npub,
    const unsigned char *k)
{
    (void)nsec;  /* secret nonce — unused in Ascon-128 */

    *clen = mlen + CRYPTO_ABYTES;

    /* ---- 1. Initialisation ----
     * IV || Key || Nonce is loaded into the 320-bit state, then p12 is applied.
     * IV for Ascon-128 = 0x80400c0600000000 (from NIST SP 800-232 Table 1). */
    ascon_state_t s;
    s.x[0] = UINT64_C(0x80400c0600000000);   /* IV: rate=64, pa=12, pb=6, key=128 */
    s.x[1] = load64(k);                        /* Key word 0 */
    s.x[2] = load64(k + 8);                    /* Key word 1 */
    s.x[3] = load64(npub);                     /* Nonce word 0 */
    s.x[4] = load64(npub + 8);                 /* Nonce word 1 */

    ascon_permute(&s, 12);  /* p12 */

    /* XOR key back into state words 3 and 4 after permutation. */
    s.x[3] ^= load64(k);
    s.x[4] ^= load64(k + 8);

    /* ---- 2. Associated data ----
     * Absorb full 8-byte blocks XOR'd into x[0], each followed by p6.
     * After all AD, domain-separate by XOR'ing 1 into the last state bit. */
    if (adlen > 0) {
        while (adlen >= 8) {
            s.x[0] ^= load64(ad);
            ascon_permute(&s, 6);
            ad    += 8;
            adlen -= 8;
        }
        /* Final partial AD block: XOR in adlen bytes then pad with 0x80. */
        s.x[0] ^= load64_partial(ad, adlen);
        s.x[0] ^= (uint64_t)0x80 << (56 - 8 * adlen);
        ascon_permute(&s, 6);
    }
    s.x[4] ^= UINT64_C(1);  /* domain separation between AD and plaintext */

    /* ---- 3. Plaintext encryption ----
     * Absorb full 8-byte plaintext blocks: XOR into x[0] to get ciphertext,
     * then apply p6. */
    while (mlen >= 8) {
        s.x[0] ^= load64(m);
        store64(c, s.x[0]);  /* ciphertext block = state word XOR'd with pt */
        ascon_permute(&s, 6);
        m    += 8;
        c    += 8;
        mlen -= 8;
    }
    /* Final partial plaintext block. */
    if (mlen > 0) {
        s.x[0] ^= load64_partial(m, mlen);
        s.x[0] ^= (uint64_t)0x80 << (56 - 8 * mlen);  /* padding */
        store64_partial(c, s.x[0], mlen);
        c += mlen;
    } else {
        /* Empty final block still needs padding when mlen was a multiple of 8. */
        s.x[0] ^= UINT64_C(0x8000000000000000);
    }

    /* ---- 4. Finalisation ----
     * XOR key into state, apply p12, XOR key again, output 128-bit tag. */
    s.x[1] ^= load64(k);
    s.x[2] ^= load64(k + 8);

    ascon_permute(&s, 12);  /* p12 */

    s.x[3] ^= load64(k);
    s.x[4] ^= load64(k + 8);

    /* Tag = last two state words. */
    store64(c,     s.x[3]);
    store64(c + 8, s.x[4]);

    return 0;
}

/* =========================================================================
 * Ascon-128 AEAD: decrypt + verify
 *
 * Returns  0 if the tag is valid (authentication succeeded).
 * Returns -1 if the tag is invalid (ciphertext was tampered with).
 *
 * Constant-time tag comparison: uses XOR accumulation so the comparison
 * time does not depend on where the first mismatch occurs.
 * ========================================================================= */
int crypto_aead_decrypt(
    unsigned char *m,        unsigned long long *mlen,
    unsigned char *nsec,
    const unsigned char *c,  unsigned long long  clen,
    const unsigned char *ad, unsigned long long  adlen,
    const unsigned char *npub,
    const unsigned char *k)
{
    (void)nsec;

    if (clen < CRYPTO_ABYTES) return -1;

    *mlen = clen - CRYPTO_ABYTES;
    unsigned long long msglen = *mlen;

    /* ---- 1. Initialisation (identical to encrypt) ---- */
    ascon_state_t s;
    s.x[0] = UINT64_C(0x80400c0600000000);
    s.x[1] = load64(k);
    s.x[2] = load64(k + 8);
    s.x[3] = load64(npub);
    s.x[4] = load64(npub + 8);

    ascon_permute(&s, 12);

    s.x[3] ^= load64(k);
    s.x[4] ^= load64(k + 8);

    /* ---- 2. Associated data (identical to encrypt) ---- */
    if (adlen > 0) {
        while (adlen >= 8) {
            s.x[0] ^= load64(ad);
            ascon_permute(&s, 6);
            ad    += 8;
            adlen -= 8;
        }
        s.x[0] ^= load64_partial(ad, adlen);
        s.x[0] ^= (uint64_t)0x80 << (56 - 8 * adlen);
        ascon_permute(&s, 6);
    }
    s.x[4] ^= UINT64_C(1);

    /* ---- 3. Ciphertext decryption ----
     * Inverse of encryption: extract plaintext = state XOR ciphertext,
     * then update state by XOR'ing plaintext back in. */
    while (msglen >= 8) {
        uint64_t c0 = load64(c);
        store64(m, s.x[0] ^ c0);   /* plaintext = state XOR ciphertext */
        s.x[0] = c0;               /* update state with ciphertext word */
        ascon_permute(&s, 6);
        c      += 8;
        m      += 8;
        msglen -= 8;
    }
    /* Final partial ciphertext block. */
    if (msglen > 0) {
        uint64_t c0 = load64_partial(c, msglen);
        /* Mask: keep only the msglen most-significant bytes of state. */
        uint64_t mask = (msglen == 8) ? UINT64_C(0xFFFFFFFFFFFFFFFF)
                                      : (~UINT64_C(0) << (64 - 8 * msglen));
        store64_partial(m, s.x[0] ^ c0, msglen);
        s.x[0] = (s.x[0] & ~mask) | c0;
        s.x[0] ^= (uint64_t)0x80 << (56 - 8 * msglen);
        c += msglen;
    } else {
        s.x[0] ^= UINT64_C(0x8000000000000000);
    }

    /* ---- 4. Finalisation ---- */
    s.x[1] ^= load64(k);
    s.x[2] ^= load64(k + 8);

    ascon_permute(&s, 12);

    s.x[3] ^= load64(k);
    s.x[4] ^= load64(k + 8);

    /* ---- 5. Constant-time tag verification ----
     * Compute expected tag, compare with received tag using XOR.
     * If any bit differs, 'diff' will be non-zero -> return -1. */
    uint64_t tag0 = load64(c);
    uint64_t tag1 = load64(c + 8);
    uint64_t diff = (s.x[3] ^ tag0) | (s.x[4] ^ tag1);

    /* Branchless: return 0 if diff==0, -1 otherwise.
     * (-!!diff) evaluates to 0 when diff==0, and -1 (all bits set) otherwise. */
    return -(int)(!!(diff));
}
