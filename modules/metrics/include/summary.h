#ifndef METRICS_SUMMARY_H
#define METRICS_SUMMARY_H

#include "anomaly.h"
#include "report.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct metric_stat {
    char name[32];
    int n;
    double min_v;
    double max_v;
    double mean;
    double p95;
} metric_stat;

typedef struct session_summary {
    uint64_t duration_ms;
    size_t sample_count;
    int interval_ms;
    int top_ok;
    unsigned long top_pid;
    char top_name[260];
    double top_cpu_mean;
    metric_stat metrics[8];
    int metric_count;
} session_summary;

/* Fills stats for the report and a compact JSON document for the LLM.
 * *json_out is malloc'd, has no raw samples, includes at most 20 anomalies,
 * and is kept around 6 KB. */
int summary_build(const report_info *info, const stored_sample *rows, size_t count,
                  const anomaly_list *anomalies, session_summary *stats, char **json_out);

int summary_write(const char *path, const char *json);

#ifdef __cplusplus
}
#endif

#endif
