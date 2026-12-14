#ifndef JSON_UTIL_H
#define JSON_UTIL_H

#include <stddef.h>
#include "cJSON.h"

#ifdef __cplusplus
extern "C" {
#endif

char *json_util_read_file(const char *path, size_t max_bytes, size_t *out_len);
char *json_util_strdup(const char *s);

/* Parse model text into JSON. On failure returns NULL and writes err. */
cJSON *json_util_parse_model(const char *text, char *err, size_t err_sz);

/* Check required keys and enums named by the schema hint.
 * Returns 0 on success and -1 on failure, with a message in err. */
int json_util_validate(const cJSON *root, const char *schema_hint, char *err, size_t err_sz);

#ifdef __cplusplus
}
#endif

#endif
