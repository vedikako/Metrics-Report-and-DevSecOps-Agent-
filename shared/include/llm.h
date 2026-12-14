#ifndef LLM_H
#define LLM_H

#include "config.h"
#include "cJSON.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct llm llm_t;

enum {
    LLM_OK = 0,
    LLM_ERR_ARG = 1,
    LLM_ERR_CONFIG = 2,
    LLM_ERR_PROVIDER = 3,
    LLM_ERR_TIMEOUT = 4,
    LLM_ERR_TOO_LARGE = 5,
    LLM_ERR_PARSE = 6,
    LLM_ERR_SCHEMA = 7,
    LLM_ERR_IO = 8,
    LLM_ERR_NOMEM = 9,
    LLM_ERR_FIXTURE = 10
};

/* provider "mock" or "openai_compat". Returns NULL on failure. */
llm_t *llm_create(const llm_config *config);
void llm_destroy(llm_t *llm);

/* Temperature 0, 60 second timeout, 32 KB response cap.
 * schema_hint is a JSON object: {"required":["key"],"enums":{"field":["a","b"]}}.
 * Parses the model text, checks required keys and enums, retries once with
 * the parser error appended to the user message, then returns an error.
 * On success *out_json is owned by the caller. */
int llm_complete_json(llm_t *llm,
                      const char *system,
                      const char *user,
                      const char *schema_hint,
                      cJSON **out_json);

const char *llm_last_error(const llm_t *llm);

/* Mock inspection used by tests. Returns -1 when the instance is not the mock. */
int llm_mock_calls(const llm_t *llm);
const char *llm_mock_last_user(const llm_t *llm);

#ifdef __cplusplus
}
#endif

#endif
