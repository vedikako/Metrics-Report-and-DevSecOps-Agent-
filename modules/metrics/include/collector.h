#ifndef METRICS_COLLECTOR_H
#define METRICS_COLLECTOR_H

#include "sample.h"

#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define COLLECTOR_SCOPE_SYSTEM 0
#define COLLECTOR_SCOPE_PROCESS 1

#define COLLECTOR_STATUS_BLANK 0
#define COLLECTOR_STATUS_OK 1
#define COLLECTOR_STATUS_ERROR 2

typedef enum collector_family_id {
    COLLECTOR_FAM_SYS_MEM = 0,
    COLLECTOR_FAM_SYS_CPU,
    COLLECTOR_FAM_PROC_MEM,
    COLLECTOR_FAM_PROC_CPU,
    COLLECTOR_FAM_IF_BYTES,
    COLLECTOR_FAM_IF_ERRORS,
    COLLECTOR_FAM_IF_DROPS,
    COLLECTOR_FAM_TCP,
    COLLECTOR_FAM_PROC_TCP,
    COLLECTOR_FAM_SYS_DISK,
    COLLECTOR_FAM_PROC_DISK,
    COLLECTOR_FAM_COUNT
} collector_family_id;

typedef struct collector_family {
    const char *name;
    const char *api;
    int status;
    long error_code;
} collector_family;

typedef struct collector collector;

static inline const char *collector_family_name(int id)
{
    static const char *names[COLLECTOR_FAM_COUNT] = {
        "system memory",
        "system CPU",
        "process memory",
        "process CPU",
        "interface bytes in/out",
        "interface errors",
        "interface drops",
        "TCP established",
        "per-process TCP count",
        "system disk read/write",
        "process disk read/write"};

    if (id < 0 || id >= COLLECTOR_FAM_COUNT) {
        return "unknown";
    }
    return names[id];
}

static inline void collector_family_setup(collector_family *f, const char *const *apis)
{
    int i;

    for (i = 0; i < COLLECTOR_FAM_COUNT; i++) {
        f[i].name = collector_family_name(i);
        f[i].api = apis[i];
        f[i].status = COLLECTOR_STATUS_BLANK;
        f[i].error_code = 0;
    }
}

/* Log each failing family once. Later successes replace the status. */
static inline void collector_family_mark(collector_family *f, int *logged, int id,
                                         int status, long err)
{
    if (id < 0 || id >= COLLECTOR_FAM_COUNT) {
        return;
    }
    f[id].status = status;
    f[id].error_code = (status == COLLECTOR_STATUS_ERROR) ? err : 0;
    if (status == COLLECTOR_STATUS_ERROR && logged != NULL && !logged[id]) {
        fprintf(stderr, "metrics: %s via %s failed: error %ld\n", f[id].name,
                f[id].api != NULL ? f[id].api : "?", err);
        logged[id] = 1;
    }
}

int collector_open(collector **out, unsigned long pid, const char *process_name);
int collector_sample(collector *c, int scope, raw_sample *out);
void collector_close(collector *c);
void collector_families(const collector *c, collector_family out[COLLECTOR_FAM_COUNT]);

#ifdef __cplusplus
}
#endif

#endif
