#ifndef METRICS_REPORT_H
#define METRICS_REPORT_H

#include "anomaly.h"
#include "sample.h"

#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct report_info {
    const char *session_dir;
    int interval_ms;
    int pid_ok;
    unsigned long pid;
    const char *process_name;
    const char *started_utc;
    const char *stopped_utc;
    unsigned long long rows;
    size_t suppressed;
    int spike_min_samples;
} report_info;

enum {
    CHART_MEM_RSS = 1,
    CHART_CPU = 2,
    CHART_NET_RX = 3,
    CHART_NET_TX = 4,
    CHART_BANDWIDTH = 5,
    CHART_DISK_READ = 6,
    CHART_DISK_WRITE = 7,
    CHART_DISK = 8,
    CHART_PROC_MEM = 9
};

typedef struct chart_point {
    uint64_t t_ms;
    int ok;
    double value;
} chart_point;

typedef struct chart_span {
    char id[16];
    uint64_t start_ms;
    uint64_t end_ms;
    int leak;
} chart_span;

/* One point per system row, in order. Blank cells stay ok == 0. dst length is count. */
size_t chart_collect_system(chart_point *dst, const stored_sample *rows, size_t count, int field);

/* scope_mode 0 keeps every scope. 1 keeps non-process rows. 2 keeps process pid. */
size_t chart_anomaly_spans(chart_span *dst, size_t cap, const anomaly_list *list, int chart_kind,
                           int scope_mode, unsigned long pid);

int chart_svg_write(FILE *fp, const char *title, const chart_point *a, size_t na, const char *a_label,
                    const char *a_color, const chart_point *b, size_t nb, const char *b_label,
                    const char *b_color, const chart_span *marks, size_t nmarks, int bytes_axis,
                    int interval_ms, int *y_axis_not_zero);

/* Headings and SVGs for the HTML report. */
int charts_write_session(FILE *fp, const stored_sample *rows, size_t count, const anomaly_list *list,
                         int interval_ms, int pid_ok, unsigned long pid);

struct session_summary;
struct insight;

int report_write_summary(FILE *fp, const report_info *info, const struct session_summary *summary,
                         const char *narrative);
int report_write_anomalies(FILE *fp, const anomaly_list *anomalies, const struct insight *insights,
                           size_t insight_count);

int report_html_write(const char *path, const report_info *info, const stored_sample *rows, size_t count,
                      const struct session_summary *summary, const anomaly_list *anomalies,
                      const struct insight *insights, size_t insight_count, const char *narrative);
int report_md_write(const char *path, const report_info *info, const stored_sample *rows, size_t count,
                    const struct session_summary *summary, const anomaly_list *anomalies,
                    const struct insight *insights, size_t insight_count, const char *narrative);

/* Warmup seconds for the spike window note. */
int report_spike_warmup_seconds(const report_info *info);

#ifdef __cplusplus
}
#endif

#endif
