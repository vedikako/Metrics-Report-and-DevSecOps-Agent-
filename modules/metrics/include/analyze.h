#ifndef METRICS_ANALYZE_H
#define METRICS_ANALYZE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Read samples.csv from an existing session, write anomalies.json, then
 * summary.json, then the reports. The LLM runs only after anomalies.json
 * is on disk. Returns 0 when the reports are written. An LLM failure still
 * returns 0 and leaves "narrative unavailable" in the explanation slots. */
int analyze_run(const char *session_dir, char *err, size_t err_sz);

#ifdef __cplusplus
}
#endif

#endif
