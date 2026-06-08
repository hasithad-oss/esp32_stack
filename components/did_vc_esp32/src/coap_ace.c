/**
 * @file coap_ace.c
 * @brief CoAP credential exchange following the OAuth-ACE framework (RFC 9200).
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
 * LIBCOAP INSTALLATION (one-time, before first build)
 * ----------------------------------------------------
 * Run from the ESP-IDF Command Prompt in the project root:
 *   idf.py add-dependency "espressif/coap^4.3.4"
 *
 * This downloads libcoap from the ESP Component Registry into managed_components\espressif__coap\ and creates idf_component.yml.
 *
 * CoAP-ACE PROTOCOL FLOW (RFC 9200, simplified)
 * -----------------------------------------------
 *   POST /ace/token  -> Authorization Server issues access token
 *   POST /ace/authz  -> Resource Server validates token
 *   GET  /ace/vc     -> Resource Server returns Ascon-encrypted JWT-VC
 *   Client decrypts and verifies the received credential locally
 *
 * ENCRYPTED PAYLOAD WIRE FORMAT
 * ------------------------------
 *   nonce (16 B) || ciphertext (variable) || tag (16 B)
 *
 */

#include "did_vc.h"
#include "esp_log.h"
#include "did_vc_bench.h"

/*
 * libcoap public API.
 * Header is in: managed_components\espressif__coap\libcoap\include\coap3\
 * Resolved via INCLUDE_DIRS in components/did_vc_esp32/CMakeLists.txt.
 * If the build fails here, run: idf.py add-dependency "espressif/coap^4.3.4"
 */
#include "coap3/coap.h"

#include <string.h>
#include <stdio.h>

/* =========================================================================
 * Synchronous response context.
 * libcoap is event-driven; we bridge to synchronous by storing the result
 * in this struct and polling coap_io_process() until done.
 * ========================================================================= */
typedef struct {
    uint8_t *buf;        /* caller-supplied output buffer */
    size_t   buf_len;    /* size of buf */
    size_t   received;   /* bytes written to buf so far */
    bool     done;       /* true when a response arrives */
    int      coap_code;  /* CoAP response code (e.g. COAP_RESPONSE_CODE(205)) */
    did_vc_err_t err;    /* any error detected in the callback */
} coap_resp_ctx_t;

/* =========================================================================
 * Response handler -- invoked by coap_io_process() on each incoming PDU.
 * ========================================================================= */
static coap_response_t on_coap_response(coap_session_t *session,
                                          const coap_pdu_t *sent,
                                          const coap_pdu_t *received,
                                          const coap_mid_t id)
{
    (void)sent; (void)id;

    /* Retrieve our context from the coap_context user data. */
    coap_resp_ctx_t *ctx = (coap_resp_ctx_t *)
        coap_get_app_data(coap_session_get_context(session));

    ctx->coap_code = coap_pdu_get_code(received);
    ctx->done      = true;

    /* Copy the payload into the caller's buffer. */
    size_t       payload_len = 0;
    const uint8_t *payload  = NULL;
    if (coap_get_data(received, &payload_len, &payload)) {
        if (payload_len > ctx->buf_len) {
            ctx->err = DID_VC_ERR_OVERFLOW;
        } else {
            memcpy(ctx->buf, payload, payload_len);
            ctx->received = payload_len;
        }
    }
    return COAP_RESPONSE_OK;
}

/* =========================================================================
 * Internal: send one CoAP request and wait up to 5 seconds for a response.
 *
 * coap_io_process() runs the libcoap event loop for one tick (100 ms).
 * On ESP32, this calls the lwIP select() via the esp_netif integration.
 * No FreeRTOS blocking -- the 100 ms timeout is a lwIP socket timeout.
 * ========================================================================= */
static did_vc_err_t coap_do_request(coap_context_t  *ctx,
                                     coap_session_t  *session,
                                     coap_request_t   method,
                                     const char      *path,
                                     const uint8_t   *payload,
                                     size_t           pay_len,
                                     coap_resp_ctx_t *resp_ctx)
{
    /* Non-confirmable (NON) PDU -- no retransmits, no ACK wait.
     * automatically up to 4 times if no ACK is received (RFC 7252 sec.4.2). */
    coap_pdu_t *pdu = coap_new_pdu(COAP_MESSAGE_NON, method, session);
    if (!pdu) return DID_VC_ERR_COAP;

    /* Add URI path segments -- CoAP requires one URI_PATH option per segment.
     * e.g. "/ace/token" -> option("ace") + option("token"). */
    {
        const char *seg = path;
        if (*seg == '/') seg++;          /* skip leading slash */
        while (*seg) {
            const char *end = seg;
            while (*end && *end != '/') end++;  /* find next '/' or end */
            if (end > seg) {
                coap_add_option(pdu, COAP_OPTION_URI_PATH,
                                (size_t)(end - seg), (const uint8_t *)seg);
            }
            seg = (*end == '/') ? end + 1 : end;
        }
    }

    if (payload && pay_len > 0) {
        uint8_t ct_val[2];
        coap_encode_var_safe(ct_val, sizeof(ct_val),
                              COAP_MEDIATYPE_APPLICATION_OCTET_STREAM);
        coap_add_option(pdu, COAP_OPTION_CONTENT_FORMAT, 1, ct_val);
        coap_add_data(pdu, pay_len, payload);
    }

    if (coap_send(session, pdu) == COAP_INVALID_MID) return DID_VC_ERR_COAP;

    /* Poll until response arrives or 25-second timeout.
     * Verifier computes vc_issue_jwt (3x ge_scalarmult) in ~12 s at -O0.
     * Client waits 3 s before starting. Total budget: 25 s is sufficient. */
    resp_ctx->done = false;
    int timeout_ms = 25000;
    while (!resp_ctx->done && timeout_ms > 0) {
        int spent = coap_io_process(ctx, 100); /* 100 ms per tick */
        timeout_ms -= (spent > 0) ? spent : 100;
    }

    if (!resp_ctx->done) return DID_VC_ERR_COAP; /* timeout */
    if (resp_ctx->err != DID_VC_OK) return resp_ctx->err;
    /* Check CoAP response code: must be 2.xx (success). */
    int cls = COAP_RESPONSE_CLASS(resp_ctx->coap_code);
    if (cls != 2) return DID_VC_ERR_COAP;
    return DID_VC_OK;
}

/* =========================================================================
 * coap_ace_request_vc -- CLIENT SIDE
 *
 * Full ACE-OAuth credential request flow.
 * After this function returns DID_VC_OK, the decrypted VC (a JWT or SD-JWT
 * string) is in vc_buf and can be passed directly to vc_verify_jwt().
 * ========================================================================= */
did_vc_err_t coap_ace_request_vc(const coap_ace_config_t *cfg,
                                   char *vc_buf, size_t vc_buf_len,
                                   size_t *vc_len)
{
    if (!cfg || !vc_buf || !vc_len || !vc_buf_len) return DID_VC_ERR_PARAM;

    did_vc_err_t err = DID_VC_OK;

    coap_startup(); /* initialise libcoap; safe to call multiple times */

    coap_context_t *coap_ctx = coap_new_context(NULL);
    if (!coap_ctx) return DID_VC_ERR_COAP;

    coap_register_response_handler(coap_ctx, on_coap_response);

    /* Resolve the server address.
     * coap_resolve_address_info() (libcoap 4.3.x) requires 8 arguments:
     *   address       -- coap_str_const_t* (use coap_make_str_const() to wrap char*)
     *   port          -- UDP CoAP port (5683)
     *   secure_port   -- DTLS port (5684); 0 = use default, we don't need DTLS
     *   ws_port       -- WebSockets port; 0 = unused
     *   ws_secure_port-- WebSockets secure port; 0 = unused
     *   ai_hints_flags-- passed to getaddrinfo(); 0 = let the OS decide
     *   scheme_hint_bits -- COAP_URI_SCHEME_COAP_BIT for plain CoAP UDP
     *   type          -- COAP_RESOLVE_TYPE_REMOTE (we are a client connecting out)
     */
    coap_address_t server_addr;
    coap_address_init(&server_addr);

    /* coap_make_str_const() creates a coap_str_const_t from a NUL-terminated
     * C string without allocating heap memory -- it points directly into the
     * provided string literal or char array. */
    coap_str_const_t host_str = {
        .length = strlen(cfg->server_host),
        .s      = (const uint8_t *)cfg->server_host
    };

    coap_addr_info_t *addr_info = coap_resolve_address_info(
        &host_str,              /* address: coap_str_const_t* */
        cfg->server_port,       /* port: plain CoAP UDP port  */
        cfg->server_port,       /* secure_port: same (DTLS, unused here) */
        0,                      /* ws_port: WebSockets, unused */
        0,                      /* ws_secure_port: WebSockets TLS, unused */
        0,                      /* ai_hints_flags: 0 = OS default */
        1 << COAP_URI_SCHEME_COAP, /* scheme_hint_bits: plain coap:// */
        COAP_RESOLVE_TYPE_REMOTE   /* type: we are connecting TO a server */
    );
    if (!addr_info) { err = DID_VC_ERR_COAP; goto out_ctx; }
    memcpy(&server_addr, &addr_info->addr, sizeof(server_addr));
    coap_free_address_info(addr_info);

    coap_session_t *session = coap_new_client_session(
        coap_ctx, NULL, &server_addr, COAP_PROTO_UDP);
    if (!session) { err = DID_VC_ERR_COAP; goto out_ctx; }

    uint8_t token_resp_buf[128];
    coap_resp_ctx_t resp_ctx = {
        .buf = token_resp_buf, .buf_len = sizeof(token_resp_buf),
        .received = 0, .done = false, .coap_code = 0, .err = DID_VC_OK,
    };
    coap_context_set_app_data(coap_ctx, &resp_ctx);

    /* Step 1: POST /ace/token -- request access token from Authorization Server. */
    const char *token_req = "{\"grant_type\":\"client_credentials\","
                              "\"scope\":\"vc\"}";
    err = coap_do_request(coap_ctx, session, COAP_REQUEST_POST,
                           COAP_ACE_PATH_TOKEN,
                           (const uint8_t *)token_req, strlen(token_req),
                           &resp_ctx);
    if (err != DID_VC_OK) goto out_session;

    /* Step 2: POST /ace/authz -- present access token to Resource Server. */
    resp_ctx.received = 0; resp_ctx.done = false;
    err = coap_do_request(coap_ctx, session, COAP_REQUEST_POST,
                           COAP_ACE_PATH_AUTHZ,
                           cfg->client_token, cfg->client_token_len, &resp_ctx);
    if (err != DID_VC_OK) goto out_session;

    /* Step 3: GET /ace/vc -- receive the Ascon-encrypted credential.
     * Start client-side latency timer here: this is the "credential
     * presentation" phase (comparable to Lagutin et al. Table 1 row 3). */
    uint32_t client_vc_t0 = bench_cycles();
    uint8_t enc_buf[COAP_MAX_PAYLOAD + ASCON_NONCE_LEN];
    resp_ctx.buf = enc_buf; resp_ctx.buf_len = sizeof(enc_buf);
    resp_ctx.received = 0;  resp_ctx.done    = false;
    err = coap_do_request(coap_ctx, session, COAP_REQUEST_GET,
                           COAP_ACE_PATH_VC, NULL, 0, &resp_ctx);
    if (err != DID_VC_OK) goto out_session;

    /* Step 4: Decode server timestamp and decrypt the payload.
     * Wire format: [srv_us: 4B LE] [nonce: 16B] [ciphertext+tag: N B] */
    size_t enc_len = resp_ctx.received;
    if (enc_len < 4 + ASCON_NONCE_LEN + ASCON_TAG_LEN)
        { err = DID_VC_ERR_FORMAT; goto out_session; }

    /* Extract embedded server processing time */
    {
        uint32_t srv_us_rx = (uint32_t)enc_buf[0]
                           | ((uint32_t)enc_buf[1] <<  8)
                           | ((uint32_t)enc_buf[2] << 16)
                           | ((uint32_t)enc_buf[3] << 24);
        bench_record_coap_server_us(srv_us_rx); /* store for latency report */
    }

    const uint8_t *nonce  = enc_buf + 4;
    const uint8_t *ct     = enc_buf + 4 + ASCON_NONCE_LEN;
    size_t         ct_len = enc_len - 4 - ASCON_NONCE_LEN;

    size_t pt_len = 0;
    err = ascon_decrypt(cfg->psk_key, nonce, NULL, 0,
                         ct, ct_len, (uint8_t *)vc_buf, &pt_len);
    if (err != DID_VC_OK) goto out_session;

    if (pt_len >= vc_buf_len) { err = DID_VC_ERR_OVERFLOW; goto out_session; }
    vc_buf[pt_len] = '\0';
    *vc_len = pt_len;
    /* Record and log client-side end-to-end credential presentation latency */
    uint32_t client_vc_us = BENCH_CYCLES_TO_US(bench_cycles() - client_vc_t0);
    (void)client_vc_us; /* value captured via bench_get_coap_server_us() */

out_session:
    coap_session_release(session);
out_ctx:
    coap_free_context(coap_ctx);
    coap_cleanup();
    return err;
}

/* =========================================================================
 * Server-side handler functions and globals.
 * ========================================================================= */
static const did_identity_t    *s_issuer = NULL;
static const coap_ace_config_t *s_cfg    = NULL;

/* Pre-computed VC cache: set via coap_ace_set_cached_vc() BEFORE CoAP starts.
 * Serving from cache keeps the handler instant, avoiding the ~12 s
 * vc_issue_jwt() call that starves the WiFi driver and causes SA Query drops. */
static char   s_cached_jwt[VC_JWT_MAX_LEN];
static size_t s_cached_jwt_len = 0;

/* =========================================================================
 * coap_ace_set_cached_vc -- store a pre-computed JWT-VC for the server handler
 * to serve instantly; call before the CoAP server starts.
 * ========================================================================= */
void coap_ace_set_cached_vc(const char *jwt, size_t len)
{
    size_t n = (len < VC_JWT_MAX_LEN) ? len : VC_JWT_MAX_LEN - 1;
    memcpy(s_cached_jwt, jwt, n);
    s_cached_jwt[n] = '\0';
    s_cached_jwt_len = n;
}

/* Handler for POST /ace/authz -- accept the client's access token.
 * In a production system, validate the token with the Authorization Server.
 * For this demo we accept all tokens unconditionally. */
static void authz_handler(coap_resource_t *resource,
                            coap_session_t  *session,
                            const coap_pdu_t *request,
                            const coap_string_t *query,
                            coap_pdu_t *response)
{
    (void)resource; (void)session; (void)request; (void)query;
    /* 2.01 Created -- access token accepted. */
    coap_pdu_set_code(response, COAP_RESPONSE_CODE(201));
}

/* Handler for GET /ace/vc -- issue and deliver an Ascon-encrypted credential.
 * Called from the CoAP server task running on FreeRTOS core 0. */
static void vc_get_handler(coap_resource_t *resource,
                             coap_session_t  *session,
                             const coap_pdu_t *request,
                             const coap_string_t *query,
                             coap_pdu_t *response)
{
    (void)resource; (void)session; (void)request; (void)query;

    if (!s_issuer || !s_cfg) {
        coap_pdu_set_code(response, COAP_RESPONSE_CODE(500));
        return;
    }

    /* Serve cached VC -- avoids calling vc_issue_jwt() in the CoAP handler.
     * vc_issue_jwt takes ~12 s at -O0 (ge_scalarmult x3), which would block
     * the WiFi driver and cause 802.11w SA Query disconnects on the prover. */
    if (s_cached_jwt_len == 0) {
        ESP_LOGE("COAP_SRV", "No cached VC -- call coap_ace_set_cached_vc() before serving");
        coap_pdu_set_code(response, COAP_RESPONSE_CODE(500));
        return;
    }
    const char *jwt = s_cached_jwt;
    uint32_t srv_t0 = bench_cycles(); /* server-side latency start */

    /* Encrypt: generate a fresh nonce, then encrypt.
     * Wire format: nonce(16 B) prepended to ciphertext+tag. */
    uint8_t nonce[ASCON_NONCE_LEN];
    ascon_random_nonce(nonce);

    /*
     * enc_buf is declared static to avoid stack overflow.
     * The CoAP server task stack is 8192 bytes; VC_JWT_MAX_LEN (800) +
     * ASCON_TAG_LEN (16) + ASCON_NONCE_LEN (16) = 832 bytes.
     * Static placement keeps it in .bss (DRAM), not the task stack.
     */
    static uint8_t enc_buf[COAP_MAX_PAYLOAD];
    memcpy(enc_buf, nonce, ASCON_NONCE_LEN);

    size_t ct_len = 0;
    if (ascon_encrypt(s_cfg->psk_key, nonce, NULL, 0,
                       (const uint8_t *)jwt, strlen(jwt),
                       enc_buf + ASCON_NONCE_LEN, &ct_len) != DID_VC_OK) {
        coap_pdu_set_code(response, COAP_RESPONSE_CODE(500)); return;
    }

    /* Record server processing time and embed it in the response for
     * the client to read -- enables latency decomposition across boards. */
    uint32_t srv_us = BENCH_CYCLES_TO_US(bench_cycles() - srv_t0);
    bench_record_coap_server_us(srv_us);

    /* Wire format: [srv_us: 4B LE] [nonce: 16B] [ciphertext+tag: N B]
     * Prepend the 4-byte server timestamp before the existing payload. */
    static uint8_t out_buf[4 + COAP_MAX_PAYLOAD];
    out_buf[0] = (uint8_t)(srv_us      );
    out_buf[1] = (uint8_t)(srv_us >>  8);
    out_buf[2] = (uint8_t)(srv_us >> 16);
    out_buf[3] = (uint8_t)(srv_us >> 24);
    memcpy(out_buf + 4, enc_buf, ASCON_NONCE_LEN + ct_len);

    /* 2.05 Content */
    coap_pdu_set_code(response, COAP_RESPONSE_CODE(205));
    coap_add_data(response, 4 + ASCON_NONCE_LEN + ct_len, out_buf);
}

/* =========================================================================
 * coap_ace_serve_vc -- SERVER SIDE
 *
 * Registers the /ace/authz and /ace/vc resources on an existing libcoap
 * context. Call this once from the CoAP server task after coap_new_context().
 * ========================================================================= */
did_vc_err_t coap_ace_serve_vc(void *coap_ctx_raw,
                                 const did_identity_t *issuer,
                                 const coap_ace_config_t *cfg)
{
    if (!coap_ctx_raw || !issuer || !cfg) return DID_VC_ERR_PARAM;

    s_issuer = issuer;
    s_cfg    = cfg;

    coap_context_t *coap_ctx = (coap_context_t *)coap_ctx_raw;

    /* Register /ace/token (POST) -- client requests access token here.
     * For this demo, return a dummy 2.01 Created unconditionally. */
    coap_resource_t *token_res = coap_resource_init(
        coap_make_str_const(COAP_ACE_PATH_TOKEN + 1), /* "ace/token" */
        0);
    if (!token_res) return DID_VC_ERR_COAP;
    coap_register_handler(token_res, COAP_REQUEST_POST, authz_handler); /* reuse: accept all */
    coap_add_resource(coap_ctx, token_res);

    /* Register /ace/authz (POST) */
    coap_resource_t *authz_res = coap_resource_init(
        coap_make_str_const(COAP_ACE_PATH_AUTHZ + 1), /* "ace/authz" */
        0);
    if (!authz_res) return DID_VC_ERR_COAP;
    coap_register_handler(authz_res, COAP_REQUEST_POST, authz_handler);
    coap_add_resource(coap_ctx, authz_res);

    /* Register /ace/vc (GET) */
    coap_resource_t *vc_res = coap_resource_init(
        coap_make_str_const(COAP_ACE_PATH_VC + 1),
        0);
    if (!vc_res) return DID_VC_ERR_COAP;
    coap_register_handler(vc_res, COAP_REQUEST_GET, vc_get_handler);
    coap_add_resource(coap_ctx, vc_res);

    return DID_VC_OK;
}
