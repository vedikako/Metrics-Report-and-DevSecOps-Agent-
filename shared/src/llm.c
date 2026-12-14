#include "llm_internal.h"
#include "json_util.h"
#include "log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

#include <curl/curl.h>

static int g_curl_refs = 0;

void llm_set_error(llm_t *llm, const char *msg)
{
    size_t n;

    if (llm == NULL) {
        return;
    }
    if (msg == NULL) {
        llm->last_error[0] = '\0';
        return;
    }
    n = strlen(msg);
    if (n >= sizeof(llm->last_error)) {
        n = sizeof(llm->last_error) - 1;
    }
    memcpy(llm->last_error, msg, n);
    llm->last_error[n] = '\0';
}

static double now_ms(void)
{
#ifdef _WIN32
    static LARGE_INTEGER freq;
    LARGE_INTEGER counter;

    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    QueryPerformanceCounter(&counter);
    if (freq.QuadPart == 0) {
        return 0.0;
    }
    return (double)counter.QuadPart * 1000.0 / (double)freq.QuadPart;
#else
    struct timespec ts;

    timespec_get(&ts, TIME_UTC);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
#endif
}

static const char *reason_of(const cJSON *root)
{
    const cJSON *reason;

    if (root == NULL || !cJSON_IsObject(root)) {
        return "";
    }
    reason = cJSON_GetObjectItemCaseSensitive(root, "reason");
    if (cJSON_IsString(reason) && reason->valuestring != NULL) {
        return reason->valuestring;
    }
    return "";
}

llm_t *llm_create(const llm_config *config)
{
    llm_t *llm;

    if (config == NULL) {
        return NULL;
    }
    if (strcmp(config->provider, "mock") != 0 &&
        strcmp(config->provider, "openai_compat") != 0) {
        return NULL;
    }
    llm = (llm_t *)calloc(1, sizeof(*llm));
    if (llm == NULL) {
        return NULL;
    }
    llm->cfg = *config;
    llm->is_mock = strcmp(config->provider, "mock") == 0;
    if (!llm->is_mock) {
        if (g_curl_refs == 0) {
            if (curl_global_init(CURL_GLOBAL_DEFAULT) != 0) {
                free(llm);
                return NULL;
            }
        }
        g_curl_refs++;
    }
    log_set_path(llm->cfg.log_path);
    return llm;
}

void llm_destroy(llm_t *llm)
{
    if (llm == NULL) {
        return;
    }
    if (!llm->is_mock && g_curl_refs > 0) {
        g_curl_refs--;
        if (g_curl_refs == 0) {
            curl_global_cleanup();
        }
    }
    free(llm->mock_last_user);
    free(llm);
}

const char *llm_last_error(const llm_t *llm)
{
    if (llm == NULL) {
        return "";
    }
    return llm->last_error;
}

int llm_mock_calls(const llm_t *llm)
{
    if (llm == NULL || !llm->is_mock) {
        return -1;
    }
    return llm->mock_calls;
}

const char *llm_mock_last_user(const llm_t *llm)
{
    if (llm == NULL || !llm->is_mock || llm->mock_last_user == NULL) {
        return "";
    }
    return llm->mock_last_user;
}

static int provider_complete(llm_t *llm, const char *system, const char *user,
                             char **out_text, size_t *out_len)
{
    if (llm->is_mock) {
        llm->mock_calls++;
        free(llm->mock_last_user);
        llm->mock_last_user = json_util_strdup(user ? user : "");
        return llm_mock_complete(llm, system, user, out_text, out_len);
    }
    return llm_openai_complete(llm, system, user, out_text, out_len);
}

static void log_attempt(llm_t *llm, long latency_ms, size_t request_bytes,
                        size_t response_bytes, const char *reason,
                        const char *validation, int attempt)
{
    log_llm_call(llm->cfg.provider, llm->cfg.model, latency_ms,
                 request_bytes, response_bytes, reason, validation, attempt,
                 llm->last_headers, llm->last_header_count);
}

int llm_complete_json(llm_t *llm,
                      const char *system,
                      const char *user,
                      const char *schema_hint,
                      cJSON **out_json)
{
    const char *sys = system ? system : "";
    const char *usr = user ? user : "";
    char *retry_user = NULL;
    const char *current_user = usr;
    int attempt;
    int last_status = LLM_ERR_PARSE;
    char err[512];

    if (out_json != NULL) {
        *out_json = NULL;
    }
    if (llm == NULL || out_json == NULL) {
        return LLM_ERR_ARG;
    }
    llm_set_error(llm, "");

    for (attempt = 1; attempt <= 2; attempt++) {
        char *text = NULL;
        size_t text_len = 0;
        int prc;
        double t0;
        double t1;
        long latency;
        cJSON *parsed;
        size_t request_bytes;
        const char *validation = "ok";

        t0 = now_ms();
        prc = provider_complete(llm, sys, current_user, &text, &text_len);
        t1 = now_ms();
        latency = (long)(t1 - t0);
        if (latency < 0) {
            latency = 0;
        }
        request_bytes = strlen(sys) + strlen(current_user);

        if (prc != LLM_OK) {
            validation = (prc == LLM_ERR_TOO_LARGE) ? "too_large" : "provider_error";
            log_attempt(llm, latency, request_bytes, text_len, "", validation, attempt);
            free(text);
            last_status = prc;
            /* A provider failure is not a parse failure. Retry once only when
             * the response was present but unusable because it exceeded the cap. */
            if (prc == LLM_ERR_TOO_LARGE && attempt == 1) {
                snprintf(err, sizeof(err), "%s", llm->last_error);
                goto retry;
            }
            free(retry_user);
            return prc;
        }

        if (text_len > (size_t)LLM_RESPONSE_CAP) {
            snprintf(err, sizeof(err), "response exceeds 32 KB cap");
            llm_set_error(llm, err);
            log_attempt(llm, latency, request_bytes, text_len, "", "too_large", attempt);
            free(text);
            last_status = LLM_ERR_TOO_LARGE;
            if (attempt == 1) {
                goto retry;
            }
            free(retry_user);
            return LLM_ERR_TOO_LARGE;
        }

        parsed = json_util_parse_model(text, err, sizeof(err));
        if (parsed == NULL) {
            validation = "invalid_json";
            llm_set_error(llm, err);
            log_attempt(llm, latency, request_bytes, text_len, "", validation, attempt);
            free(text);
            last_status = LLM_ERR_PARSE;
            if (attempt == 1) {
                goto retry;
            }
            free(retry_user);
            return LLM_ERR_PARSE;
        }

        if (json_util_validate(parsed, schema_hint, err, sizeof(err)) != 0) {
            validation = "schema";
            llm_set_error(llm, err);
            log_attempt(llm, latency, request_bytes, text_len, reason_of(parsed),
                        validation, attempt);
            cJSON_Delete(parsed);
            free(text);
            last_status = LLM_ERR_SCHEMA;
            if (attempt == 1) {
                goto retry;
            }
            free(retry_user);
            return LLM_ERR_SCHEMA;
        }

        log_attempt(llm, latency, request_bytes, text_len, reason_of(parsed),
                    "ok", attempt);
        free(text);
        free(retry_user);
        *out_json = parsed;
        llm_set_error(llm, "");
        return LLM_OK;

    retry:
        {
            const char *prefix = "\n\nPrevious response was invalid: ";
            size_t need = strlen(usr) + strlen(prefix) + strlen(err) + 1;
            char *next = (char *)malloc(need);

            if (next == NULL) {
                free(retry_user);
                llm_set_error(llm, "out of memory");
                return LLM_ERR_NOMEM;
            }
            snprintf(next, need, "%s%s%s", usr, prefix, err);
            free(retry_user);
            retry_user = next;
            current_user = retry_user;
        }
        continue;
    }

    free(retry_user);
    return last_status;
}
