#ifndef METRICS_COLLECTOR_REPLAY_H
#define METRICS_COLLECTOR_REPLAY_H

#include "sample.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Read a CSV into the same stored_sample rows live capture writes.
 * map_path NULL or empty means the file already uses the internal header.
 * A map renames external headers and converts units. Cumulative columns go
 * through the wrap-safe delta in rate.c. Missing columns stay blank.
 * Detection does not see which reader produced the rows. */
int replay_read(const char *csv_path, const char *map_path, stored_sample **rows, size_t *count,
                char *err, size_t err_sz);

void replay_rows_free(stored_sample *rows);

#ifdef __cplusplus
}
#endif

#endif
