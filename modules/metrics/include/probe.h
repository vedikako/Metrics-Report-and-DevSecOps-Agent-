#ifndef METRICS_PROBE_H
#define METRICS_PROBE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Sample about 30 seconds and write docs/windows-counter-notes.md.
 * Returns 0 when system memory and interface bytes succeeded.
 * Returns 2 when either of those is not ok. Returns 1 on setup failure. */
int probe_run(void);

#ifdef __cplusplus
}
#endif

#endif
