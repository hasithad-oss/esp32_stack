/**
 * @file main.c  --  DID/VC demo, two-board direct WiFi mode.
 *
 * VERIFIER (SoftAP + CoAP server):
 *   set EXTRA_CFLAGS=-DBOARD_ROLE_VERIFIER
 *   idf.py fullclean && idf.py build && idf.py -p COMx flash monitor
 *
 * PROVER (STA + CoAP client, default):
 *   set EXTRA_CFLAGS=
 *   idf.py fullclean && idf.py build && idf.py -p COMy flash monitor
 *
 * Flash the verifier first, wait for "Verifier ready", then flash the prover.
 */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_event.h"
#include "nvs_flash.h"

#include "did_vc.h"
 /* TODO : REMOVE THE WHOLE MODULE AFTER BENCHMARKING */
#include "did_vc_bench.h"  /* bench_cycles, BENCH_REPS, bench_get_coap_server_us */
#include "coap3/coap.h"

/* -------------------------------------------------------------------------
 * Shared configuration
 * ---------------------------------------------------------------------- */
#define WIFI_AP_SSID        "DID_VC_AP"
#define WIFI_AP_PASS        "did_vc_pass"   /* min 8 chars for WPA2 */
#define WIFI_AP_CHANNEL     6
#define WIFI_AP_MAX_STA     1
#define VERIFIER_AP_IP      "192.168.4.1"

#define WIFI_STA_RETRIES    10
#define WIFI_CONNECTED_BIT  BIT0
#define WIFI_FAIL_BIT       BIT1

static const uint8_t SHARED_PSK[ASCON_KEY_LEN] = {
    0xA0,0xB1,0xC2,0xD3,0xE4,0xF5,0x06,0x17,
    0x28,0x39,0x4A,0x5B,0x6C,0x7D,0x8E,0x9F
};

static const char *TAG = "DID_VC_DEMO";

/* =========================================================================
 * check -- abort with a fatal log if a did_vc call failed, else log success.
 * ========================================================================= */
static void check(did_vc_err_t err, const char *msg)
{
    if (err != DID_VC_OK) {
        ESP_LOGE(TAG, "FATAL: %s (err=%d)", msg, (int)err);
        abort();
    }
    ESP_LOGI(TAG, "OK:   %s", msg);
}

/* =========================================================================
 * print_claim -- SD-JWT verify callback that logs each disclosed claim.
 * ========================================================================= */
static void print_claim(const char *name, const char *value, void *ctx)
{
    (void)ctx;
    ESP_LOGI("SDJWT", "Verified claim: %s = %s", name, value);
}

/* =========================================================================
 * nvs_init -- initialise NVS flash, erasing and retrying if it is unusable.
 * ========================================================================= */
static void nvs_init(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES ||
        ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        nvs_flash_init();
    }
}

/* =========================================================================
 * VERIFIER BOARD
 * ========================================================================= */
#ifdef BOARD_ROLE_VERIFIER

static did_identity_t    g_server_identity;
static coap_ace_config_t g_server_cfg;

/* =========================================================================
 * wifi_ap_start -- bring up the verifier SoftAP in WPA/WPA2 mixed mode.
 * ========================================================================= */
static void wifi_ap_start(void)
{
    nvs_init();
    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);

    wifi_config_t ap_cfg = {
        .ap = {
            .ssid           = WIFI_AP_SSID,
            .ssid_len       = (uint8_t)strlen(WIFI_AP_SSID),
            .channel        = WIFI_AP_CHANNEL,
            .password       = WIFI_AP_PASS,
            .max_connection = WIFI_AP_MAX_STA,
            /* WPA_WPA2_PSK mixed mode: does not mandate PMF.
             * Pure WPA2 in IDF 5.x auto-enables PMF even if not requested,
             * which causes SA Query disconnects on the prover side. */
            .authmode       = WIFI_AUTH_WPA_WPA2_PSK,
            .pmf_cfg        = { .capable = false, .required = false },
        },
    };
    esp_wifi_set_mode(WIFI_MODE_AP);
    esp_wifi_set_config(WIFI_IF_AP, &ap_cfg);
    esp_wifi_start();

    ESP_LOGI(TAG, "SoftAP: SSID=\"%s\" ch=%d IP=%s port=%d",
             WIFI_AP_SSID, WIFI_AP_CHANNEL, VERIFIER_AP_IP, COAP_ACE_PORT);
}

/* =========================================================================
 * coap_server_task -- FreeRTOS task that runs the verifier CoAP server loop.
 * ========================================================================= */
static void coap_server_task(void *pvParam)
{
    (void)pvParam;
    coap_startup();

    coap_address_t addr;
    coap_address_init(&addr);
    addr.addr.sin.sin_family      = AF_INET;
    addr.addr.sin.sin_addr.s_addr = INADDR_ANY;
    addr.addr.sin.sin_port        = htons(COAP_ACE_PORT);

    coap_context_t *ctx = coap_new_context(&addr);
    if (!ctx) { ESP_LOGE("COAP_SRV", "coap_new_context failed"); vTaskDelete(NULL); return; }

    if (coap_ace_serve_vc(ctx, &g_server_identity, &g_server_cfg) != DID_VC_OK) {
        ESP_LOGE("COAP_SRV", "coap_ace_serve_vc failed");
        coap_free_context(ctx); vTaskDelete(NULL); return;
    }
    while (1) { coap_io_process(ctx, 100); }
}

/* =========================================================================
 * app_main -- verifier entry point: issue a VC, start the SoftAP and serve it.
 * ========================================================================= */
void app_main(void)
{
    ESP_LOGI(TAG, "=== VERIFIER BOARD ===");

    did_identity_t verifier_id;
    check(did_generate(&verifier_id), "did_generate");

    vc_descriptor_t verifier_vc = {
        .id         = "urn:uuid:verifier-001",
        .type       = "AccessCredential",
        .issued_at  = 1700000000,
        .expires_at = 1900000000,
        .subject    = "{\"deviceId\":\"esp32-verifier\",\"access\":\"verify\"}",
    };
    strncpy(verifier_vc.issuer, verifier_id.did, DID_MAX_LEN - 1);
    char verifier_jwt[VC_JWT_MAX_LEN];
    check(vc_issue_jwt(&verifier_id, &verifier_vc, verifier_jwt, sizeof(verifier_jwt)),
          "vc_issue_jwt (verifier)");

    wifi_ap_start();

    memcpy(&g_server_identity, &verifier_id, sizeof(verifier_id));
    memcpy(g_server_cfg.psk_key, SHARED_PSK, ASCON_KEY_LEN);
    g_server_cfg.server_port = COAP_ACE_PORT;

    /* Cache the pre-computed JWT so vc_get_handler serves it instantly.
     * This prevents the ~12 s vc_issue_jwt() call inside the CoAP callback
     * that would starve the WiFi driver and trigger SA Query disconnects. */
    coap_ace_set_cached_vc(verifier_jwt, strlen(verifier_jwt));

    xTaskCreatePinnedToCore(coap_server_task, "coap_server",
                            8192, NULL, 5, NULL, 0);

    ESP_LOGI(TAG, "\n==========================================");
    ESP_LOGI(TAG, " Verifier ready -- waiting for provers...");
    ESP_LOGI(TAG, " SSID: %-20s IP: %s", WIFI_AP_SSID, VERIFIER_AP_IP);
    ESP_LOGI(TAG, "==========================================");
    while (1) { vTaskDelay(pdMS_TO_TICKS(10000)); }
}

/* =========================================================================
 * PROVER BOARD
 * ========================================================================= */
/* =========================================================================
 * BENCHMARK MODE -- set EXTRA_CFLAGS=-DBOARD_ROLE_BENCH
 * Runs microbenchmarks + loopback CoAP latency. One board, no WiFi needed.
 * ========================================================================= */
#elif defined(BOARD_ROLE_BENCH)

static did_identity_t   s_bench_id;
static coap_ace_config_t s_bench_srv_cfg;

/* =========================================================================
 * coap_bench_server_task -- task running a loopback CoAP server for benchmarks.
 * ========================================================================= */
static void coap_bench_server_task(void *arg)
{
    (void)arg;
    coap_startup();
    coap_address_t addr;
    coap_address_init(&addr);
    addr.addr.sin.sin_family      = AF_INET;
    addr.addr.sin.sin_addr.s_addr = INADDR_ANY;
    addr.addr.sin.sin_port        = htons(COAP_ACE_PORT);
    coap_context_t *ctx = coap_new_context(&addr);
    if (!ctx) { ESP_LOGE("BENCH","CoAP context failed"); vTaskDelete(NULL); return; }
    coap_ace_serve_vc(ctx, &s_bench_id, &s_bench_srv_cfg);
    while (1) { coap_io_process(ctx, 50); }
}

static const uint8_t BENCH_PSK[ASCON_KEY_LEN] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10
};

/* =========================================================================
 * app_main -- benchmark entry point: run microbenchmarks and CoAP loopback timing.
 * ========================================================================= */
void app_main(void)
{
    ESP_LOGI("BENCH", "=== BENCHMARK MODE ===");
    ESP_LOGI("BENCH", "ESP32 LX6 @ 240 MHz  |  IDF v5.5.4  |  -O0");
    ESP_LOGI("BENCH", "Comparison: Lagutin et al. NDSS DISS 2019");

    bench_results_t results;
    bench_run_all(&results);

    /* CoAP end-to-end latency over loopback */
    ESP_LOGI("BENCH", "\n--- 9. CoAP end-to-end latency (loopback 127.0.0.1) ---");

    esp_netif_init();
    esp_event_loop_create_default();

    /* Pre-compute a VC for the server to serve */
    did_generate(&s_bench_id);
    vc_descriptor_t bench_vc = {
        .id         = "urn:uuid:bench-coap",
        .type       = "BenchmarkCredential",
        .issued_at  = 1700000000,
        .expires_at = 0,
        .subject    = "{\"role\":\"benchmark\"}",
    };
    strncpy(bench_vc.issuer, s_bench_id.did, DID_MAX_LEN - 1);
    char bench_jwt[VC_JWT_MAX_LEN];
    vc_issue_jwt(&s_bench_id, &bench_vc, bench_jwt, sizeof(bench_jwt));
    coap_ace_set_cached_vc(bench_jwt, strlen(bench_jwt));

    memcpy(s_bench_srv_cfg.psk_key, BENCH_PSK, ASCON_KEY_LEN);
    s_bench_srv_cfg.server_port = COAP_ACE_PORT;

    xTaskCreatePinnedToCore(coap_bench_server_task, "bench_srv",
                            8192, NULL, 5, NULL, 0);
    vTaskDelay(pdMS_TO_TICKS(500));

    coap_ace_config_t ccfg;
    strncpy(ccfg.server_host, "127.0.0.1", sizeof(ccfg.server_host) - 1);
    ccfg.server_port = COAP_ACE_PORT;
    memcpy(ccfg.psk_key, BENCH_PSK, ASCON_KEY_LEN);
    ccfg.client_token[0] = 0x01;
    ccfg.client_token_len = 1;

    uint32_t coap_sum_us = 0;
    for (int r = 0; r < BENCH_REPS; r++) {
        char vc_rx[VC_JWT_MAX_LEN];
        size_t vc_len = 0;
        uint32_t t0  = bench_cycles();
        did_vc_err_t err = coap_ace_request_vc(&ccfg, vc_rx, sizeof(vc_rx), &vc_len);
        uint32_t us  = BENCH_CYCLES_TO_US(bench_cycles() - t0);
        coap_sum_us += us;
        ESP_LOGI("BENCH", "  CoAP rep %d/%d: %lu ms  err=%d  %zu B",
                 r+1, BENCH_REPS, (unsigned long)(us/1000), (int)err, vc_len);
        vTaskDelay(pdMS_TO_TICKS(300));
    }
    results.coap_total_us   = coap_sum_us / BENCH_REPS;
    results.coap_request_us = results.coap_total_us;

    bench_print_report(&results);
    ESP_LOGI("BENCH", "Benchmarking Done.");
    while (1) { vTaskDelay(pdMS_TO_TICKS(60000)); }
}

#else

static EventGroupHandle_t s_wifi_event_group;
static int s_retry_count = 0;

/* =========================================================================
 * wifi_event_handler -- STA event callback: connect, retry, and signal got-IP.
 * ========================================================================= */
static void wifi_event_handler(void *arg, esp_event_base_t eb,
                                int32_t id, void *data)
{
    if (eb == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (eb == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        if (s_retry_count < WIFI_STA_RETRIES) {
            s_retry_count++;
            ESP_LOGW(TAG, "WiFi retry %d/%d...", s_retry_count, WIFI_STA_RETRIES);
            esp_wifi_connect();
        } else {
            xEventGroupSetBits(s_wifi_event_group, WIFI_FAIL_BIT);
        }
    } else if (eb == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "WiFi connected! IP: " IPSTR, IP2STR(&ev->ip_info.ip));
        s_retry_count = 0;
        xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

/* =========================================================================
 * wifi_sta_connect -- join the verifier AP as a station; return true on success.
 * ========================================================================= */
static bool wifi_sta_connect(void)
{
    nvs_init();
    s_wifi_event_group = xEventGroupCreate();
    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);

    esp_event_handler_instance_t h1, h2;
    esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                         wifi_event_handler, NULL, &h1);
    esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                         wifi_event_handler, NULL, &h2);

    wifi_config_t sta_cfg = {
        .sta = {
            .ssid     = WIFI_AP_SSID,
            .password = WIFI_AP_PASS,
            /* WPA_PSK threshold accepts WPA and WPA2 without forcing PMF.
             * PMF (802.11w) SA Queries cause disconnection during CoAP TX. */
            .threshold.authmode = WIFI_AUTH_WPA_PSK,
            .pmf_cfg = { .capable = false, .required = false },
        },
    };
    esp_wifi_set_mode(WIFI_MODE_STA);
    esp_wifi_set_config(WIFI_IF_STA, &sta_cfg);
    esp_wifi_start();
    /* Disable power save -- prevents UDP delivery delays in CoAP exchange */
    esp_wifi_set_ps(WIFI_PS_NONE);

    EventBits_t bits = xEventGroupWaitBits(s_wifi_event_group,
        WIFI_CONNECTED_BIT | WIFI_FAIL_BIT, pdFALSE, pdFALSE,
        pdMS_TO_TICKS(30000));
    return (bits & WIFI_CONNECTED_BIT) != 0;
}

static did_identity_t    g_loopback_id;
static coap_ace_config_t g_loopback_cfg;

/* =========================================================================
 * coap_loopback_task -- task serving the prover's VC locally when WiFi fails.
 * ========================================================================= */
static void coap_loopback_task(void *pvParam)
{
    (void)pvParam;
    coap_startup();
    coap_address_t addr;
    coap_address_init(&addr);
    addr.addr.sin.sin_family      = AF_INET;
    addr.addr.sin.sin_addr.s_addr = INADDR_ANY;
    addr.addr.sin.sin_port        = htons(COAP_ACE_PORT);
    coap_context_t *ctx = coap_new_context(&addr);
    if (!ctx) { vTaskDelete(NULL); return; }
    if (coap_ace_serve_vc(ctx, &g_loopback_id, &g_loopback_cfg) != DID_VC_OK) {
        coap_free_context(ctx); vTaskDelete(NULL); return;
    }
    while (1) { coap_io_process(ctx, 100); }
}

/* =========================================================================
 * app_main -- prover entry point: exercise DID/VC/SD-JWT/Ascon, then request a
 * VC from the verifier over CoAP and benchmark end-to-end latency.
 * ========================================================================= */
void app_main(void)
{
    ESP_LOGI(TAG, "=== PROVER BOARD ===");

    /* ----- Step 1: DID identity ----- */
    did_identity_t my_id;
    check(did_generate(&my_id), "did_generate");
    char did_doc[DID_DOC_MAX_LEN];
    check(did_doc_create(&my_id, did_doc, sizeof(did_doc)), "did_doc_create");
    const uint8_t test_msg[] = "hello did:self";
    uint8_t sig[DID_ED25519_SIG_LEN];
    check(did_sign(&my_id, test_msg, sizeof(test_msg) - 1, sig), "did_sign");
    check(did_verify(my_id.pub, test_msg, sizeof(test_msg) - 1, sig), "did_verify");

    /* ----- Step 2: JWT-VC ----- */
    vc_descriptor_t my_vc = {
        .id         = "urn:uuid:did-vc-demo-001",
        .type       = "UniversityDegreeCredential",
        .issued_at  = 1700000000,
        .expires_at = 1900000000,
        .subject    = "{\"degree\":{\"type\":\"BachelorOfScience\","
                       "\"name\":\"Computer Engineering\"},"
                       "\"alumniOf\":\"Example University\"}",
    };
    strncpy(my_vc.issuer, my_id.did, DID_MAX_LEN - 1);
    char jwt[VC_JWT_MAX_LEN];
    check(vc_issue_jwt(&my_id, &my_vc, jwt, sizeof(jwt)), "vc_issue_jwt");
    check(vc_verify_jwt(jwt, my_id.pub, 1750000000), "vc_verify_jwt");

    /* ----- Step 3: SD-JWT ----- */
    sd_claim_t sd_claims[] = {
        { .name = "name",  .value = "\"Hasitha Dayananda\""       },
        { .name = "age",   .value = "30"                    },
        { .name = "email", .value = "\"alice@example.com\"" },
    };
    char sd_jwt[SD_JWT_MAX_LEN];
    check(sd_jwt_issue(&my_id, &my_vc, sd_claims, 3, sd_jwt, sizeof(sd_jwt)),
          "sd_jwt_issue");
    const char *reveal[] = { "name", "age", NULL };
    char presentation[SD_JWT_MAX_LEN];
    check(sd_jwt_present(sd_jwt, reveal, presentation, sizeof(presentation)),
          "sd_jwt_present");
    check(sd_jwt_verify(presentation, my_id.pub, 1750000000, print_claim, NULL),
          "sd_jwt_verify");

    /* ----- Step 4: Ascon-128 AEAD ----- */
    uint8_t ascon_key[ASCON_KEY_LEN];
    memcpy(ascon_key, SHARED_PSK, ASCON_KEY_LEN);
    uint8_t nonce[ASCON_NONCE_LEN];
    ascon_random_nonce(nonce);
    size_t jwt_len = strlen(jwt);
    uint8_t ciphertext[VC_JWT_MAX_LEN + ASCON_TAG_LEN];
    size_t ct_len = 0;
    check(ascon_encrypt(ascon_key, nonce,
                         (const uint8_t *)my_id.did, strlen(my_id.did),
                         (const uint8_t *)jwt, jwt_len,
                         ciphertext, &ct_len), "ascon_encrypt");
    uint8_t decrypted[VC_JWT_MAX_LEN + 1];
    size_t pt_len = 0;
    check(ascon_decrypt(ascon_key, nonce,
                         (const uint8_t *)my_id.did, strlen(my_id.did),
                         ciphertext, ct_len, decrypted, &pt_len), "ascon_decrypt");
    decrypted[pt_len] = '\0';
    if (pt_len != jwt_len || memcmp(decrypted, jwt, jwt_len))
        { ESP_LOGE("ASCON", "Round-trip FAILED"); abort(); }
    ciphertext[0] ^= 0x01;
    if (ascon_decrypt(ascon_key, nonce,
                       (const uint8_t *)my_id.did, strlen(my_id.did),
                       ciphertext, ct_len, decrypted, &pt_len)
        != DID_VC_ERR_VERIFY)
        { ESP_LOGE("ASCON", "Tamper detection: FAIL"); abort(); }

    /* ----- Step 5: CoAP-ACE WiFi exchange ----- */
    bool wifi_ok = wifi_sta_connect();
    const char *server_ip;

    if (wifi_ok) {
            server_ip = VERIFIER_AP_IP;
        /* Wait for IP/ARP to fully settle before sending CoAP */
        vTaskDelay(pdMS_TO_TICKS(3000));
    } else {
        ESP_LOGW(TAG, "WiFi failed -- loopback self-test");
        server_ip = "127.0.0.1";
        memcpy(&g_loopback_id, &my_id, sizeof(my_id));
        memcpy(g_loopback_cfg.psk_key, ascon_key, ASCON_KEY_LEN);
        g_loopback_cfg.server_port = COAP_ACE_PORT;
        xTaskCreatePinnedToCore(coap_loopback_task, "coap_lb",
                                 8192, NULL, 5, NULL, 0);
        vTaskDelay(pdMS_TO_TICKS(500));
    }

    coap_ace_config_t client_cfg = {
        .server_port      = COAP_ACE_PORT,
        .client_token     = { 0xDE, 0xAD, 0xBE, 0xEF },
        .client_token_len = 4,
    };
    strncpy(client_cfg.server_host, server_ip, sizeof(client_cfg.server_host) - 1);
    memcpy(client_cfg.psk_key, ascon_key, ASCON_KEY_LEN);

    char received_vc[VC_JWT_MAX_LEN + 1];
    size_t received_len = 0;
    did_vc_err_t coap_err = coap_ace_request_vc(&client_cfg, received_vc,
                                                  sizeof(received_vc), &received_len);
    if (coap_err == DID_VC_OK) {
            if (wifi_ok) {
                        
            /* ---------------------------------------------------------------
             * End-to-end credential presentation latency benchmark
             * Repeat BENCH_REPS times over real WiFi to get stable numbers.
             * The latency is already logged inside coap_ace_request_vc,
             * so here we just collect the per-rep values.
             * ------------------------------------------------------------- */
            ESP_LOGI("BENCH_E2E", "--- End-to-end CoAP latency benchmark ---");
            ESP_LOGI("BENCH_E2E", "Repeating credential request %d times over WiFi...", BENCH_REPS);
            uint32_t lat_sum = 0, lat_min = UINT32_MAX, lat_max = 0;
            for (int r = 0; r < BENCH_REPS; r++) {
                char rx_vc[VC_JWT_MAX_LEN]; size_t rx_len = 0;
                uint32_t t0 = bench_cycles();
                did_vc_err_t re = coap_ace_request_vc(&client_cfg, rx_vc,
                                                       sizeof(rx_vc), &rx_len);
                uint32_t us = BENCH_CYCLES_TO_US(bench_cycles() - t0);
                if (re == DID_VC_OK) {
                    lat_sum += us;
                    if (us < lat_min) lat_min = us;
                    if (us > lat_max) lat_max = us;
                    ESP_LOGI("BENCH_E2E", "  rep %d/%d: %lu ms  server_crypto=%lu us  net~=%lu ms",
                             r+1, BENCH_REPS,
                             (unsigned long)(us/1000),
                             (unsigned long)bench_get_coap_server_us(),
                             (unsigned long)((us > bench_get_coap_server_us() ?
                                              us - bench_get_coap_server_us() : 0)/1000));
                } else {
                    ESP_LOGW("BENCH_E2E", "  rep %d/%d: FAILED (err=%d)", r+1, BENCH_REPS, (int)re);
                }
                vTaskDelay(pdMS_TO_TICKS(500)); /* inter-request gap */
            }
            uint32_t lat_avg = lat_sum / BENCH_REPS;
            ESP_LOGI("BENCH_E2E", "");
            ESP_LOGI("BENCH_E2E", "=== End-to-end Latency Summary ===");
            ESP_LOGI("BENCH_E2E", "  min = %lu ms", (unsigned long)(lat_min/1000));
            ESP_LOGI("BENCH_E2E", "  avg = %lu ms", (unsigned long)(lat_avg/1000));
            ESP_LOGI("BENCH_E2E", "  max = %lu ms", (unsigned long)(lat_max/1000));
            ESP_LOGI("BENCH_E2E", "  server_crypto (last) = %lu us",
                     (unsigned long)bench_get_coap_server_us());
            ESP_LOGI("BENCH_E2E", "  network RTT est = %lu ms  (%lu us - %lu us)",
                     (unsigned long)((lat_avg > bench_get_coap_server_us()
                                      ? lat_avg - bench_get_coap_server_us() : 0)/1000),
                     (unsigned long)lat_avg,
                     (unsigned long)bench_get_coap_server_us());
            ESP_LOGI("BENCH_E2E", "");
            ESP_LOGI("BENCH_E2E", "  Lagutin NDSS 2019 comparison:");
            ESP_LOGI("BENCH_E2E", "  Their device: nRF52840 @ 64 MHz (3.75x slower clock)");
            ESP_LOGI("BENCH_E2E", "  Their crypto: ECDSA P-256 over CoAP+DTLS");
            ESP_LOGI("BENCH_E2E", "  Our crypto:   Ed25519 over CoAP+Ascon-128");
        } else {
            /* Loopback: both sides use the same key, verify works. */
            did_vc_err_t vr = vc_verify_jwt(received_vc, my_id.pub, 0);
            ESP_LOGI("COAP", "Loopback VC signature: %s",
                     vr == DID_VC_OK ? "VALID" : "FAIL");
        }
    } else {
        ESP_LOGW("COAP", "CoAP exchange err=%d", (int)coap_err);
    }

    ESP_LOGI(TAG, "\n==========================================");
    ESP_LOGI(TAG, " All subsystem tests complete!");
    if (wifi_ok) ESP_LOGI(TAG, " Two-board CoAP: %s",
                          coap_err == DID_VC_OK ? "PASS" : "FAIL (see above)");
    ESP_LOGI(TAG, "==========================================");
    while (1) { vTaskDelay(pdMS_TO_TICKS(10000)); }
}

#endif /* BOARD_ROLE_VERIFIER */
