#ifndef METRICS_H
#define METRICS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define METRICS_OK 0
#define METRICS_ERR (-1)

/* One live session. Zero the struct for defaults: 1 second samples,
 * sessions/<utc>/, and system scope with no attached process.
 * A numeric pid wins over process_name when both are set.
 * process_name must resolve to one process; several matches abort. */
typedef struct metrics_options {
    int interval_ms;
    const char *output_dir;
    unsigned long pid;
    const char *process_name;
} metrics_options;

typedef struct metrics_status {
    int inited;
    int running;
    unsigned long long rows;
    int interval_ms;
    int pid_ok;
    unsigned long pid;
    char process_name[260];
    char session_dir[1024];
} metrics_status;

/* Pointers in opt are copied. NULL opt uses the defaults. */
int metrics_init(const metrics_options *opt);
int metrics_start(void);
int metrics_stop(void);
void metrics_shutdown(void);

int metrics_get_status(metrics_status *out);

/* Re-run detection, explanation, and both reports on an existing session. */
int metrics_analyze_session(const char *session_dir);

/* Replay csv_path through the same detect, explain, and report path as a live
 * stop. map_path NULL reads the internal header. A map renames external
 * columns and converts units. meta.json records source=replay and the input
 * file name. */
int metrics_replay(const char *csv_path, const char *map_path, const char *out_dir);

/* Valid until the next metrics_* call. */
const char *metrics_last_error(void);

#ifdef __cplusplus
}
#endif

#endif
