#ifndef METRICS_EXPLAIN_H
#define METRICS_EXPLAIN_H

#include "anomaly.h"
#include "config.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct insight {
    char anomaly_id[16];
    char severity[16];
    char explanation[768];
    char recommendation[512];
    int from_model;
} insight;

typedef struct explain_result {
    char summary[1200];
    int llm_ok;
    insight *items;
    size_t count;
} explain_result;

/* One insight per anomaly, in the same order. Unknown anomaly ids from the
 * model are dropped. A failed call, or a skipped id, leaves
 * "narrative unavailable" in that explanation. */
int explain_run(const llm_config *cfg, const char *prompt_path, const char *summary_json,
                const anomaly_list *anomalies, explain_result *out);

void explain_result_free(explain_result *out);

#ifdef __cplusplus
}
#endif

#endif
