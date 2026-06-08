# ==============================================================================
# components/did_vc_esp32/CMakeLists.txt  --  Library component
# ==============================================================================
# Project  : Lightweight DID/VC Stack for ESP32-WROOM-32E
# Toolchain: ESP-IDF v5.5.4  (mbedTLS 3.6.3)
# Target   : ESP32-WROOM-32E
# Host OS  : Windows 10 (64-bit)
# Workflow : ESP-IDF Command Prompt  (idf.py commands)
#
# SELF-CONTAINED: No external downloads needed.
#
#   ascon/ascon_impl.c   -- Ascon-128 AEAD (public domain, NIST SP 800-232)
#   src/ed25519_impl.c   -- Ed25519 sign/verify (public domain, RFC 8032)
#
# WHY SELF-CONTAINED Ed25519?
# ----------------------------
# ESP-IDF v5.5.4 bundles mbedTLS 3.6.3. In mbedTLS 3.6.x, the EdDSA API
# (MBEDTLS_PK_EDDSA, mbedtls_eddsa_context, etc.) does not exist and
# produces "undeclared identifier" build errors. The self-contained
# implementation uses only mbedtls_sha512() which IS available.
#
# ONE-TIME SETUP
# ---------------
# Open: Start Menu -> "ESP-IDF v5.5.4 CMD"
#   cd /d C:\Capstone_Projects\did_vc_cmdprompt
#   idf.py set-target esp32
#   idf.py add-dependency "espressif/coap^4.3.4"
#   idf.py build
#   idf.py -p COM3 flash monitor
# ==============================================================================

cmake_minimum_required(VERSION 3.16)

idf_component_register(
    SRCS
        # -- Self-contained cryptographic implementations ----------------------
        # Ed25519: no mbedTLS EdDSA API needed (not available in mbedTLS 3.6.x)
        "src/ed25519_impl.c"    # Ed25519 keygen/sign/verify (public domain)

        # Ascon-128: no external download needed
        "ascon/ascon_impl.c"    # Ascon-128 AEAD (public domain, NIST SP 800-232)

        # -- Core library subsystems ------------------------------------------
        "src/did_self.c"        # Week 1, Day 2: Ed25519 DID (uses ed25519_impl.c)
        "src/b64url.c"          # Week 1, Day 2: Base64URL encode/decode
        "src/vc.c"              # Week 1, Day 3-4: JWT-VC issuance + verification
        "src/sd_jwt.c"          # Week 1, Day 5: SD-JWT selective disclosure
        "src/ascon_wrap.c"      # Week 2, Day 1: Ascon-128 AEAD wrapper
        "src/coap_ace.c"        # Week 2, Day 2-3: CoAP-ACE credential exchange
        "src/bench.c"           # Benchmark harness (vs Lagutin NDSS DISS 2019)

    INCLUDE_DIRS
        "include"   # did_vc.h  -- public API
        "src"       # ed25519_impl.h, b64url.h -- internal
        "ascon"     # api.h -- Ascon parameter definitions

    REQUIRES
        # mbedTLS 3.6.3 (bundled with ESP-IDF 5.5.4)
        # NOTE: We do NOT call mbedtls_sha512() or mbedtls_sha256() directly.
        # The ESP32 hardware SHA engine requires a FreeRTOS semaphore that crashes
        # when called before the scheduler is initialised (or without esp_tls_init).
        # Both SHA-512 (ed25519_impl.c) and SHA-256 (sd_jwt.c) use pure-software
        # implementations that have zero hardware/RTOS dependencies.
        # mbedtls is kept here because libcoap depends on it for TLS internals.
        mbedtls

        # libcoap (install once: idf.py add-dependency "espressif/coap^4.3.4")
        coap

        # ESP-IDF built-in components:
        esp_hw_support  # esp_fill_random() -- hardware TRNG (used by ed25519_impl.c + ascon_wrap.c)
        log             # ESP_LOGI / ESP_LOGE
        freertos        # xTaskCreatePinnedToCore, vTaskDelay
)

target_compile_options(${COMPONENT_LIB} PRIVATE
    -Os
    -Wall
    -Wextra
    -Werror=implicit-function-declaration
    -ffunction-sections
    -fdata-sections
)

# ed25519_impl.c: force -O0 to prevent Xtensa optimizer from miscompiling
# the field arithmetic and scalar multiplication loops.
set_source_files_properties(src/ed25519_impl.c PROPERTIES COMPILE_FLAGS "-O0")
