#ifndef METRICS_REPORT_H
#define METRICS_REPORT_H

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
} report_info;

int chart_svg_write_memory(FILE *fp, const stored_sample *rows, size_t count);
int report_html_write(const char *path, const report_info *info,
                      const stored_sample *rows, size_t count);

#ifdef __cplusplus
}
#endif

#endif
