/**
 * @file did_vc_bench.h
 * @brief Benchmark harness for the lightweight DID/VC stack.
 *
 * Measures the metrics needed to compare against Lagutin et al. (NDSS DISS 2019):
 * "OAuth-Based Authorization for Constrained Environments Using
 *  Decentralised Identifiers and Verifiable Credentials"
 *
 * Comparison axes from that paper:
 *  - Memory footprint (code size, stack peak, heap peak)
 *  - CPU cycles per operation (keygen, sign, verify, selective disclosure)
 *  - End-to-end credential presentation latency over CoAP
 *
 * Usage:
 *   bench_results_t r;
 *   bench_run_all(&r);
 *   bench_print_report(&r);
 *
 * All timing uses the Xtensa cycle counter (CCOUNT register, 240 MHz).
 * Stack measurement uses a canary watermark pattern.
 * Heap measurement uses esp_get_free_heap_size() before/after.
 */

#ifndef DID_VC_BENCH_H
#define DID_VC_BENCH_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>
#include <stddef.h>
#include "did_vc.h"

/* =========================================================================
 * Clock helpers -- Xtensa LX6 cycle counter (CCOUNT)
 * ========================================================================= */

/** Read the Xtensa cycle counter (wraps at ~17.9 s at 240 MHz). */
static inline uint32_t bench_cycles(void)
{
    uint32_t ccount;
    __asm__ volatile("rsr %0, ccount" : "=r"(ccount));
    return ccount;
}

/** Convert a cycle delta to microseconds (assumes 240 MHz). */
#define BENCH_CYCLES_TO_US(c)  ((uint32_t)((c) / 240u))
/** Convert a cycle delta to milliseconds. */
#define BENCH_CYCLES_TO_MS(c)  ((uint32_t)((c) / 240000u))

/* Number of repetitions for each microbenchmark. */
#define BENCH_REPS  5

/* =========================================================================
 * Per-operation result
 * ========================================================================= */
typedef struct {
    uint32_t min_us;       ///< Minimum wall time (microseconds)
    uint32_t max_us;       ///< Maximum wall time
    uint32_t avg_us;       ///< Average wall time
    uint32_t min_cycles;   ///< Minimum CPU cycles (raw)
    uint32_t avg_cycles;   ///< Average CPU cycles
    uint32_t heap_used_B;  ///< Peak heap consumed during operation (bytes)
    uint32_t stack_used_B; ///< Peak stack consumed (bytes, canary watermark)
} bench_op_t;

/* =========================================================================
 * Full benchmark result set
 * Mirrors Table 1 / Table 2 structure from Lagutin et al. NDSS DISS 2019
 * ========================================================================= */
typedef struct {
    /* ---- Microbenchmarks ---- */
    bench_op_t keygen;        ///< did_generate() -- Ed25519 key generation
    bench_op_t vc_sign;       ///< vc_issue_jwt()  -- credential issuance
    bench_op_t vc_verify;     ///< vc_verify_jwt() -- credential verification
    bench_op_t sd_issue;      ///< sd_jwt_issue()  -- SD-JWT issuance
    bench_op_t sd_present;    ///< sd_jwt_present()-- selective presentation
    bench_op_t sd_verify;     ///< sd_jwt_verify() -- selective verification
    bench_op_t ascon_enc;     ///< ascon_encrypt() -- channel encryption
    bench_op_t ascon_dec;     ///< ascon_decrypt() -- channel decryption

    /* ---- Memory footprint ---- */
    uint32_t static_code_B;   ///< .text size of did_vc_esp32 (from IDF map file; set manually)
    uint32_t static_rodata_B; ///< .rodata size  (set manually from idf.py size-components)
    uint32_t heap_idle_B;     ///< Free heap when idle (before any DID operation)
    uint32_t heap_min_B;      ///< Minimum free heap observed during benchmark

    /* ---- CoAP end-to-end latency ---- */
    uint32_t coap_request_us;   ///< Time from coap_send to VC received (client side)
    uint32_t coap_server_us;    ///< Time verifier spends handling the request (server side)
    uint32_t coap_total_us;     ///< coap_request_us (round-trip as seen by client)

    /* ---- Lagutin comparison fields ---- */
    /* Lagutin reports energy in mJ (not directly measurable here) and
     * message sizes in bytes. We record sizes for direct comparison. */
    size_t   vc_jwt_bytes;       ///< Size of a typical JWT-VC (bytes)
    size_t   sd_jwt_bytes;       ///< Size of a typical SD-JWT (bytes)
    size_t   coap_payload_bytes; ///< Encrypted CoAP payload size (bytes)
} bench_results_t;

/* =========================================================================
 * Public API
 * ========================================================================= */

/**
 * @brief Run the complete benchmark suite.
 *
 * Takes ~60-90 s at -O0 (BENCH_REPS=5, each keygen ~3 s).
 * Results are written to *out.
 */
void bench_run_all(bench_results_t *out);

/**
 * @brief Print a human-readable report to ESP_LOGI.
 *
 * Outputs a table matching the format of Lagutin et al. Table 1/2
 * for direct comparison.
 */
void bench_print_report(const bench_results_t *r);

/**
 * @brief Record the CoAP server-side handling time.
 * Called from within the CoAP VC handler on the verifier board.
 */
void bench_record_coap_server_us(uint32_t us);

/**
 * @brief Retrieve the last recorded server-side CoAP latency.
 */
uint32_t bench_get_coap_server_us(void);

#ifdef __cplusplus
}
#endif
#endif /* DID_VC_BENCH_H */
