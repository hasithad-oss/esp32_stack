# ==============================================================================
# main/CMakeLists.txt  —  Main application component
# ==============================================================================
# Project  : Lightweight DID/VC Stack for ESP32-WROOM-32E
# Toolchain: ESP-IDF v5.5.4  (ESP-IDF Command Prompt on Windows)
#
# BOARD ROLE SELECTION
# ─────────────────────
#  Verifier board (SoftAP + CoAP server):
#    set EXTRA_CFLAGS=-DBOARD_ROLE_VERIFIER
#    idf.py fullclean build
#
#  Prover board (STA + CoAP client, default):
#    set EXTRA_CFLAGS=
#    idf.py fullclean build
# ==============================================================================

idf_component_register(
    SRCS    "main.c"
    INCLUDE_DIRS "."
    REQUIRES
        did_vc_esp32    # our library (components/did_vc_esp32/)
        freertos        # vTaskDelay, xTaskCreatePinnedToCore
        esp_wifi        # WiFi stack (AP and STA modes)
        nvs_flash       # Non-volatile storage (required by WiFi)
        esp_netif       # TCP/IP network interface
        esp_event       # Default event loop
        log             # ESP_LOGI / ESP_LOGE macros
)

# Board roles:
#   BOARD_ROLE_VERIFIER -- SoftAP + CoAP server
#   BOARD_ROLE_BENCH    -- standalone benchmark (no WiFi needed)
#   (default)           -- prover: STA + CoAP client
# Alternatively, set it permanently via: idf.py set-default-args -DBOARD_ROLE_VERIFIER
if(DEFINED ENV{EXTRA_CFLAGS})
    target_compile_options(${COMPONENT_LIB} PRIVATE $ENV{EXTRA_CFLAGS})
endif()
