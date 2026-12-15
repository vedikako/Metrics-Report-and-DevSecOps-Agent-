#ifndef METRICS_CSV_STORE_H
#define METRICS_CSV_STORE_H

#include "sample.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CSV_STORE_HEADER                                                       \
    "timestamp_ms,scope,pid,process_name,cpu_percent,mem_rss_bytes,mem_vms_bytes," \
    "mem_percent,disk_read_bps,disk_write_bps,net_rx_bps,net_tx_bps,net_rx_pps," \
    "net_tx_pps,net_rx_errors,net_tx_errors,net_rx_drops,net_tx_drops,tcp_established"

typedef struct csv_store csv_store;

int csv_store_open(csv_store **out, const char *path);
int csv_store_append(csv_store *store, const stored_sample *row);
void csv_store_close(csv_store *store);

int csv_store_read(const char *path, stored_sample **rows, size_t *count);
void csv_store_rows_free(stored_sample *rows);

#ifdef __cplusplus
}
#endif

#endif
