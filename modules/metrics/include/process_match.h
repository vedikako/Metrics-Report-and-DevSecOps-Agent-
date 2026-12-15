#ifndef METRICS_PROCESS_MATCH_H
#define METRICS_PROCESS_MATCH_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int process_exists(unsigned long pid);
int process_lookup_name(unsigned long pid, char *buf, size_t buflen);

/* Enumeration succeeded when the return is 0. *out_n is the number of
 * matches stored, which may be 0. *truncated is 1 when more matches exist
 * than cap. */
int process_find_name(const char *name, unsigned long *pids, size_t cap,
                      size_t *out_n, int *truncated);

#ifdef __cplusplus
}
#endif

#endif
