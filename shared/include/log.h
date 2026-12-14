#ifndef LOG_H
#define LOG_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct log_header {
    const char *name;
    const char *value;
} log_header;

void log_set_path(const char *path);

int log_header_is_secret(const char *name);

/* Append one JSONL object for an LLM call. Authorization and similar
 * header values are written as [REDACTED]. Logging failure is ignored. */
void log_llm_call(const char *provider,
                  const char *model,
                  long latency_ms,
                  size_t request_bytes,
                  size_t response_bytes,
                  const char *reason,
                  const char *validation,
                  int attempt,
                  const log_header *headers,
                  size_t header_count);

#ifdef __cplusplus
}
#endif

#endif
