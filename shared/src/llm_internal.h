#ifndef LLM_INTERNAL_H
#define LLM_INTERNAL_H

#include "llm.h"
#include "log.h"

#define LLM_RESPONSE_CAP 32768
#define LLM_TIMEOUT_SEC 60

struct llm {
    llm_config cfg;
    int is_mock;
    char last_error[512];
    int mock_calls;
    char *mock_last_user;
    char mock_names[16][65];
    int mock_index[16];
    int mock_name_count;
    log_header last_headers[4];
    char header_names[4][64];
    char header_values[4][640];
    size_t last_header_count;
};

int llm_mock_complete(llm_t *llm, const char *system, const char *user,
                      char **out_text, size_t *out_len);
int llm_openai_complete(llm_t *llm, const char *system, const char *user,
                        char **out_text, size_t *out_len);
void llm_set_error(llm_t *llm, const char *msg);

#endif
