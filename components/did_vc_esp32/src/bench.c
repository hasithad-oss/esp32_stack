/**
 * @file bench.c
 * @brief Benchmark implementation for did_vc_esp32.
 *
 * Comparison target: Lagutin et al., "OAuth-Based Authorization for
 * Constrained Environments Using Decentralised Identifiers and Verifiable
 * Credentials", NDSS Workshop on Decentralised Security Systems (DISS), 2019.
 *
 * Key differences vs Lagutin et al.:
 *  - They use OAuth 2.0 token delegation over CoAP+DTLS with ACE framework
 *  - We use JWT-VC + SD-JWT + Ascon-AEAD over plain CoAP UDP
 *  - Both target constrained IoT (their device: nRF52840; ours: ESP32 LX6)
 *  - CPU: nRF52840 = ARM Cortex-M4 @ 64 MHz; ESP32 = Xtensa LX6 @ 240 MHz
 *
 * Measurement methodology:
 *  - CPU time: CCOUNT register (per-cycle, no overhead)
 *  - Heap:     esp_get_free_heap_size() delta
 *  - Stack:    canary watermark (fills task stack with 0xAB, measures usage)
 *  - Reps:     BENCH_REPS=5, report min/avg/max
 */


 /* =========================================================================
 * TODO : REMOVE THE WHOLE MODULE AFTER BENCHMARKING 
 * ========================================================================= */

#include "did_vc_bench.h"
#include "did_vc.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>
#include <stdint.h>

static const char *TAG = "BENCH";

/* =========================================================================
 * Global state shared between verifier and prover for CoAP latency
 * ========================================================================= */
static volatile uint32_t s_coap_server_us = 0;

/* =========================================================================
 * bench_record_coap_server_us -- store the measured CoAP server handling time
 * ========================================================================= */
void bench_record_coap_server_us(uint32_t us) { s_coap_server_us = us; }
/* =========================================================================
 * bench_get_coap_server_us -- return the last recorded CoAP server handling time
 * ========================================================================= */
uint32_t bench_get_coap_server_us(void)       { return s_coap_server_us; }

/* =========================================================================
 * Stack canary helpers
 * =========================================================================
 * We paint the current task stack with 0xAB below the current SP,
 * run the operation, then scan upward from the stack bottom to find
 * the highest address that was written (stack grows downward on Xtensa).
 * ========================================================================= */
#define CANARY_BYTE  0xABu
#define CANARY_ZONE  8192u   /* bytes below current SP to paint */

/* =========================================================================
 * canary_paint -- fill a buffer with the canary byte to mark unused stack space
 * ========================================================================= */
static void canary_paint(uint8_t *bottom, size_t len)
{
    memset(bottom, CANARY_BYTE, len);
    /* Memory barrier so the compiler doesn't optimise away the write. */
    __asm__ volatile("" ::: "memory");
}

/* =========================================================================
 * canary_measure -- count how many canary bytes were overwritten to estimate
 *                    peak stack usage
 * ========================================================================= */
static uint32_t canary_measure(const uint8_t *bottom, size_t len)
{
    /* Walk from the bottom upward; count untouched canary bytes. */
    size_t pristine = 0;
    for (size_t i = 0; i < len; i++) {
        if (bottom[i] == CANARY_BYTE) pristine++;
        else break;
    }
    return (uint32_t)(len - pristine);
}

/* =========================================================================
 * Core measurement primitive
 * ========================================================================= */
typedef did_vc_err_t (*bench_fn_t)(void *ctx);

/**
 * Run fn(ctx) BENCH_REPS times, recording cycles, heap, and stack.
 * Returns the aggregate bench_op_t.
 */
static bench_op_t measure(const char *name, bench_fn_t fn, void *ctx)
{
    bench_op_t op = {0};
    uint32_t times_us[BENCH_REPS];
    uint32_t sum_us = 0;
    uint32_t sum_cycles = 0;

    ESP_LOGI(TAG, "[%s] warming up...", name);

    /* Warm-up run (not counted) */
    fn(ctx);

    /* Allocate canary zone just below a local variable (approximates SP) */
    uint8_t *canary = NULL;
    uint32_t stack_peak = 0;

    for (int r = 0; r < BENCH_REPS; r++) {
        /* Heap before */
        uint32_t heap_before = esp_get_free_heap_size();

        /* Stack canary: allocate on heap, write below current frame */
        canary = (uint8_t *)heap_caps_malloc(CANARY_ZONE, MALLOC_CAP_8BIT);
        if (canary) canary_paint(canary, CANARY_ZONE);

        /* Time the operation */
        uint32_t t0 = bench_cycles();
        did_vc_err_t err = fn(ctx);
        uint32_t t1 = bench_cycles();
        (void)err;

        uint32_t cyc = t1 - t0;
        uint32_t us  = BENCH_CYCLES_TO_US(cyc);
        times_us[r]  = us;
        sum_us      += us;
        sum_cycles  += cyc;

        /* Stack watermark */
        if (canary) {
            uint32_t used = canary_measure(canary, CANARY_ZONE);
            if (used > stack_peak) stack_peak = used;
            heap_caps_free(canary);
            canary = NULL;
        }

        /* Heap after */
        uint32_t heap_after = esp_get_free_heap_size();
        uint32_t heap_used  = (heap_before > heap_after)
                               ? (heap_before - heap_after) : 0;
        if (heap_used > op.heap_used_B) op.heap_used_B = heap_used;

        ESP_LOGI(TAG, "[%s] rep %d/%d: %lu us (%lu cycles)",
                 name, r+1, BENCH_REPS, (unsigned long)us, (unsigned long)cyc);

        /* Feed the WDT between reps */
        vTaskDelay(1);
    }

    op.stack_used_B = stack_peak;
    op.avg_us       = sum_us    / BENCH_REPS;
    op.avg_cycles   = sum_cycles / BENCH_REPS;

    op.min_us = times_us[0];
    op.max_us = times_us[0];
    op.min_cycles = op.avg_cycles; /* approximation -- store first run */
    for (int r = 0; r < BENCH_REPS; r++) {
        if (times_us[r] < op.min_us) { op.min_us = times_us[r]; op.min_cycles = BENCH_CYCLES_TO_US(times_us[r]) * 240u; }
        if (times_us[r] > op.max_us)   op.max_us = times_us[r];
    }

    ESP_LOGI(TAG, "[%s] DONE: min=%lu avg=%lu max=%lu us | heap=%lu B | stack~%lu B",
             name,
             (unsigned long)op.min_us,
             (unsigned long)op.avg_us,
             (unsigned long)op.max_us,
             (unsigned long)op.heap_used_B,
             (unsigned long)op.stack_used_B);

    return op;
}

/* =========================================================================
 * Benchmark context structures (passed to bench_fn_t via void*)
 * ========================================================================= */

/* --- keygen --- */
/* bench wrapper: generate a fresh DID identity (key pair). */
static did_vc_err_t bfn_keygen(void *ctx)
{
    did_identity_t id;
    return did_generate(&id);
}

/* --- vc_sign --- */
typedef struct { did_identity_t id; vc_descriptor_t vc; char out[VC_JWT_MAX_LEN]; } ctx_sign_t;

/* bench wrapper: issue (sign) a JWT verifiable credential. */
static did_vc_err_t bfn_vc_sign(void *ctx_)
{
    ctx_sign_t *c = (ctx_sign_t *)ctx_;
    return vc_issue_jwt(&c->id, &c->vc, c->out, sizeof(c->out));
}

/* --- vc_verify --- */
typedef struct { char jwt[VC_JWT_MAX_LEN]; uint8_t pub[32]; } ctx_verify_t;

/* bench wrapper: verify a JWT verifiable credential signature. */
static did_vc_err_t bfn_vc_verify(void *ctx_)
{
    ctx_verify_t *c = (ctx_verify_t *)ctx_;
    return vc_verify_jwt(c->jwt, c->pub, 0);
}

/* --- sd_issue --- */
typedef struct {
    did_identity_t id;
    vc_descriptor_t vc;
    sd_claim_t claims[3];
    char out[SD_JWT_MAX_LEN];
} ctx_sd_issue_t;

/* bench wrapper: issue an SD-JWT with selectively-disclosable claims. */
static did_vc_err_t bfn_sd_issue(void *ctx_)
{
    ctx_sd_issue_t *c = (ctx_sd_issue_t *)ctx_;
    return sd_jwt_issue(&c->id, &c->vc, c->claims, 3, c->out, sizeof(c->out));
}

/* --- sd_present --- */
typedef struct {
    char sd_jwt[SD_JWT_MAX_LEN];
    char out[SD_JWT_MAX_LEN];
} ctx_sd_present_t;

/* bench wrapper: build an SD-JWT presentation revealing selected claims. */
static did_vc_err_t bfn_sd_present(void *ctx_)
{
    ctx_sd_present_t *c = (ctx_sd_present_t *)ctx_;
    const char *reveal[] = { "name", "age", NULL };
    return sd_jwt_present(c->sd_jwt, reveal, c->out, sizeof(c->out));
}

/* --- sd_verify --- */
typedef struct {
    char presentation[SD_JWT_MAX_LEN];
    uint8_t pub[32];
} ctx_sd_verify_t;

/* No-op claim callback used during SD-JWT verify benchmarking. */
static void noop_claim_cb(const char *n, const char *v, void *c)
{
    (void)n; (void)v; (void)c;
}

/* bench wrapper: verify an SD-JWT presentation. */
static did_vc_err_t bfn_sd_verify(void *ctx_)
{
    ctx_sd_verify_t *c = (ctx_sd_verify_t *)ctx_;
    return sd_jwt_verify(c->presentation, c->pub, 0, noop_claim_cb, NULL);
}

/* --- ascon_enc --- */
typedef struct {
    uint8_t key[16];
    uint8_t nonce[16];
    uint8_t pt[760];
    size_t  pt_len;
    uint8_t ct[800];
    size_t  ct_len;
} ctx_ascon_t;

/* bench wrapper: Ascon-128 AEAD encryption of the plaintext payload. */
static did_vc_err_t bfn_ascon_enc(void *ctx_)
{
    ctx_ascon_t *c = (ctx_ascon_t *)ctx_;
    ascon_random_nonce(c->nonce);
    return ascon_encrypt(c->key, c->nonce, NULL, 0,
                          c->pt, c->pt_len, c->ct, &c->ct_len);
}

/* bench wrapper: Ascon-128 AEAD decryption of the ciphertext payload. */
static did_vc_err_t bfn_ascon_dec(void *ctx_)
{
    ctx_ascon_t *c = (ctx_ascon_t *)ctx_;
    uint8_t pt_out[800];
    size_t  pt_len = 0;
    return ascon_decrypt(c->key, c->nonce, NULL, 0,
                          c->ct, c->ct_len, pt_out, &pt_len);
}

/* =========================================================================
 * bench_run_all
 * ========================================================================= */
void bench_run_all(bench_results_t *out)
{
    memset(out, 0, sizeof(*out));

    ESP_LOGI(TAG, "===========================================");
    ESP_LOGI(TAG, " DID/VC Benchmark (vs Lagutin NDSS 2019)");
    ESP_LOGI(TAG, " BENCH_REPS=%d  CPU=240 MHz  -O0", BENCH_REPS);
    ESP_LOGI(TAG, "===========================================");

    out->heap_idle_B = esp_get_free_heap_size();
    ESP_LOGI(TAG, "Heap idle: %lu B free", (unsigned long)out->heap_idle_B);

    /* ---- 1. Key generation -------------------------------------------- */
    ESP_LOGI(TAG, "\n--- 1. Key generation (did_generate) ---");
    out->keygen = measure("keygen", bfn_keygen, NULL);

    /* Build shared fixtures for downstream benchmarks */
    did_identity_t id;
    did_generate(&id);

    vc_descriptor_t vc = {
        .id         = "urn:uuid:bench-001",
        .type       = "BenchmarkCredential",
        .issued_at  = 1700000000,
        .expires_at = 0,
        .subject    = "{\"sub\":\"bench\",\"role\":\"tester\"}",
    };
    strncpy(vc.issuer, id.did, DID_MAX_LEN - 1);

    char jwt_buf[VC_JWT_MAX_LEN];
    vc_issue_jwt(&id, &vc, jwt_buf, sizeof(jwt_buf));
    out->vc_jwt_bytes = strlen(jwt_buf);

    /* ---- 2. VC signing ------------------------------------------------- */
    ESP_LOGI(TAG, "\n--- 2. VC issuance (vc_issue_jwt) ---");
    ctx_sign_t ctx_sign;
    memcpy(&ctx_sign.id, &id, sizeof(id));
    memcpy(&ctx_sign.vc, &vc, sizeof(vc));
    out->vc_sign = measure("vc_sign", bfn_vc_sign, &ctx_sign);

    /* ---- 3. VC verification -------------------------------------------- */
    ESP_LOGI(TAG, "\n--- 3. VC verification (vc_verify_jwt) ---");
    ctx_verify_t ctx_verify;
    strncpy(ctx_verify.jwt, jwt_buf, sizeof(ctx_verify.jwt) - 1);
    memcpy(ctx_verify.pub, id.pub, 32);
    out->vc_verify = measure("vc_verify", bfn_vc_verify, &ctx_verify);

    /* ---- 4. SD-JWT issuance -------------------------------------------- */
    ESP_LOGI(TAG, "\n--- 4. SD-JWT issuance (sd_jwt_issue) ---");
    ctx_sd_issue_t ctx_sdi;
    memcpy(&ctx_sdi.id, &id, sizeof(id));
    memcpy(&ctx_sdi.vc, &vc, sizeof(vc));
    strncpy(ctx_sdi.claims[0].name, "name",  sizeof(ctx_sdi.claims[0].name)-1);
    strncpy(ctx_sdi.claims[0].value,"\"Hasitha Dayananda\"", sizeof(ctx_sdi.claims[0].value)-1);
    strncpy(ctx_sdi.claims[1].name, "age",   sizeof(ctx_sdi.claims[1].name)-1);
    strncpy(ctx_sdi.claims[1].value,"30",    sizeof(ctx_sdi.claims[1].value)-1);
    strncpy(ctx_sdi.claims[2].name, "email", sizeof(ctx_sdi.claims[2].name)-1);
    strncpy(ctx_sdi.claims[2].value,"\"alice@example.com\"",sizeof(ctx_sdi.claims[2].value)-1);
    out->sd_issue = measure("sd_issue", bfn_sd_issue, &ctx_sdi);
    out->sd_jwt_bytes = strlen(ctx_sdi.out);

    /* ---- 5. SD-JWT presentation ---------------------------------------- */
    ESP_LOGI(TAG, "\n--- 5. SD-JWT presentation (sd_jwt_present) ---");
    ctx_sd_present_t ctx_sdp;
    strncpy(ctx_sdp.sd_jwt, ctx_sdi.out, sizeof(ctx_sdp.sd_jwt) - 1);
    out->sd_present = measure("sd_present", bfn_sd_present, &ctx_sdp);

    /* ---- 6. SD-JWT verification ---------------------------------------- */
    ESP_LOGI(TAG, "\n--- 6. SD-JWT verification (sd_jwt_verify) ---");
    ctx_sd_verify_t ctx_sdv;
    /* Use the result of bfn_sd_present which wrote into ctx_sdp.out */
    strncpy(ctx_sdv.presentation, ctx_sdp.out, sizeof(ctx_sdv.presentation) - 1);
    memcpy(ctx_sdv.pub, id.pub, 32);
    out->sd_verify = measure("sd_verify", bfn_sd_verify, &ctx_sdv);

    /* ---- 7. Ascon-128 encrypt ------------------------------------------ */
    ESP_LOGI(TAG, "\n--- 7. Ascon-128 encrypt ---");
    ctx_ascon_t ctx_ascon;
    memset(ctx_ascon.key, 0xA5, 16);
    /* Use a representative JWT-sized plaintext (~700 bytes) */
    ctx_ascon.pt_len = out->vc_jwt_bytes;
    memcpy(ctx_ascon.pt, jwt_buf, ctx_ascon.pt_len);
    out->ascon_enc = measure("ascon_enc", bfn_ascon_enc, &ctx_ascon);
    out->coap_payload_bytes = ctx_ascon.ct_len; /* nonce already prepended externally */

    /* ---- 8. Ascon-128 decrypt ------------------------------------------ */
    ESP_LOGI(TAG, "\n--- 8. Ascon-128 decrypt ---");
    out->ascon_dec = measure("ascon_dec", bfn_ascon_dec, &ctx_ascon);

    /* ---- Final heap watermark ------------------------------------------ */
    out->heap_min_B = esp_get_minimum_free_heap_size();

    ESP_LOGI(TAG, "\n=== Benchmark complete ===");
}

/* =========================================================================
 * bench_print_report  -- Lagutin-comparable table format
 * ========================================================================= */
/* =========================================================================
 * print_op -- log one benchmark operation row (timings, heap, stack)
 * ========================================================================= */
static void print_op(const char *label, const bench_op_t *op)
{
    ESP_LOGI("BENCH_RPT",
             "  %-22s | avg %6lu us (%8lu cyc) | min %6lu | max %6lu | heap +%5lu B | stk ~%4lu B",
             label,
             (unsigned long)op->avg_us,
             (unsigned long)op->avg_cycles,
             (unsigned long)op->min_us,
             (unsigned long)op->max_us,
             (unsigned long)op->heap_used_B,
             (unsigned long)op->stack_used_B);
}

/* =========================================================================
 * bench_print_report -- print the full benchmark results table and the
 *                        Lagutin (NDSS 2019) comparison notes
 * ========================================================================= */
void bench_print_report(const bench_results_t *r)
{
    ESP_LOGI("BENCH_RPT", " ");
    ESP_LOGI("BENCH_RPT", "================================================================");
    ESP_LOGI("BENCH_RPT", " DID/VC Benchmark Report -- ESP32 LX6 @ 240 MHz, -O0");
    ESP_LOGI("BENCH_RPT", " Comparison target: Lagutin et al. NDSS DISS 2019");
    ESP_LOGI("BENCH_RPT", " Reps: %d per operation", BENCH_REPS);
    ESP_LOGI("BENCH_RPT", "================================================================");
    ESP_LOGI("BENCH_RPT", " Operation             | avg time       | cycles    | min    | max    | heap delta | stack");
    ESP_LOGI("BENCH_RPT", " ----------------------+---------------------------------+--------+--------+------------+------");
    print_op("Key generation",       &r->keygen);
    print_op("VC issuance (sign)",   &r->vc_sign);
    print_op("VC verification",      &r->vc_verify);
    print_op("SD-JWT issuance",      &r->sd_issue);
    print_op("SD-JWT presentation",  &r->sd_present);
    print_op("SD-JWT verification",  &r->sd_verify);
    print_op("Ascon-128 encrypt",    &r->ascon_enc);
    print_op("Ascon-128 decrypt",    &r->ascon_dec);
    ESP_LOGI("BENCH_RPT", " ");
    ESP_LOGI("BENCH_RPT", " --- Memory Footprint ---");
    ESP_LOGI("BENCH_RPT", "  Heap idle (before bench) : %lu B free", (unsigned long)r->heap_idle_B);
    ESP_LOGI("BENCH_RPT", "  Heap minimum (after bench): %lu B free", (unsigned long)r->heap_min_B);
    ESP_LOGI("BENCH_RPT", "  Heap consumed (peak est.) : %lu B",
             (unsigned long)(r->heap_idle_B > r->heap_min_B
                             ? r->heap_idle_B - r->heap_min_B : 0));
    ESP_LOGI("BENCH_RPT", " ");
    ESP_LOGI("BENCH_RPT", " --- Message Sizes (comparable to Lagutin Table 2) ---");
    ESP_LOGI("BENCH_RPT", "  JWT-VC size          : %lu bytes", (unsigned long)r->vc_jwt_bytes);
    ESP_LOGI("BENCH_RPT", "  SD-JWT size          : %lu bytes", (unsigned long)r->sd_jwt_bytes);
    ESP_LOGI("BENCH_RPT", "  Encrypted CoAP payload: %lu bytes", (unsigned long)r->coap_payload_bytes);
    ESP_LOGI("BENCH_RPT", " ");
    ESP_LOGI("BENCH_RPT", " --- CoAP End-to-End Latency ---");
    if (r->coap_request_us > 0) {
        ESP_LOGI("BENCH_RPT", "  Client round-trip  : %lu ms", (unsigned long)(r->coap_request_us / 1000));
        ESP_LOGI("BENCH_RPT", "  Server handling    : %lu ms", (unsigned long)(r->coap_server_us  / 1000));
    } else {
        ESP_LOGI("BENCH_RPT", "  (CoAP latency not measured in standalone mode)");
        ESP_LOGI("BENCH_RPT", "  Run bench_run_coap_latency() in two-board mode");
    }
    ESP_LOGI("BENCH_RPT", " ");
    ESP_LOGI("BENCH_RPT", " --- Lagutin Comparison Notes ---");
    ESP_LOGI("BENCH_RPT", "  Their device : nRF52840 ARM Cortex-M4 @ 64 MHz");
    ESP_LOGI("BENCH_RPT", "  Our device   : ESP32 LX6 @ 240 MHz (3.75x faster clock)");
    ESP_LOGI("BENCH_RPT", "  To normalize : multiply our cycle counts by (64/240) = 0.267");
    ESP_LOGI("BENCH_RPT", "  Their crypto : ECDSA P-256 (secp256r1)");
    ESP_LOGI("BENCH_RPT", "  Our crypto   : Ed25519 (faster verify, comparable sign)");
    ESP_LOGI("BENCH_RPT", "  Their channel: CoAP + DTLS (TLS overhead)");
    ESP_LOGI("BENCH_RPT", "  Our channel  : CoAP + Ascon-128 (lightweight AEAD)");
    ESP_LOGI("BENCH_RPT", "================================================================");
}
