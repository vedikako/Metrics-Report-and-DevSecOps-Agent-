#ifndef METRICS_SAMPLE_H
#define METRICS_SAMPLE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ok == 0 means the field was not read. value is then meaningless
 * and must not be written as zero. ok == 1 and value == 0 is a real zero. */
typedef struct metric_u64 {
    int ok;
    uint64_t value;
} metric_u64;

typedef struct metric_f64 {
    int ok;
    double value;
} metric_f64;

/* Cumulative counters and CPU tick totals, before rate conversion. */
typedef struct raw_sample {
    uint64_t timestamp_ms;
    char scope[16];
    int pid_ok;
    unsigned long pid;
    char process_name[260];

    metric_u64 cpu_used;
    metric_u64 cpu_total;

    metric_u64 mem_rss_bytes;
    metric_u64 mem_vms_bytes;
    /* System physical total. Not a CSV column; session meta records it. */
    metric_u64 mem_total_bytes;
    metric_f64 mem_percent;

    metric_u64 disk_read_bytes;
    metric_u64 disk_write_bytes;
    /* Already bytes/sec (Windows PDH). When ok, these replace the byte delta. */
    metric_f64 disk_read_rate;
    metric_f64 disk_write_rate;

    metric_u64 net_rx_bytes;
    metric_u64 net_tx_bytes;
    metric_u64 net_rx_packets;
    metric_u64 net_tx_packets;
    metric_u64 net_rx_errors;
    metric_u64 net_tx_errors;
    metric_u64 net_rx_drops;
    metric_u64 net_tx_drops;

    metric_u64 tcp_established;
} raw_sample;

/* One CSV row. Byte and packet fields are per second. Error and drop fields
 * are counts over the sample interval. Gauges are copied as read. */
typedef struct stored_sample {
    uint64_t timestamp_ms;
    char scope[16];
    int pid_ok;
    unsigned long pid;
    char process_name[260];

    metric_f64 cpu_percent;
    metric_u64 mem_rss_bytes;
    metric_u64 mem_vms_bytes;
    metric_f64 mem_percent;
    metric_f64 disk_read_bps;
    metric_f64 disk_write_bps;
    metric_f64 net_rx_bps;
    metric_f64 net_tx_bps;
    metric_f64 net_rx_pps;
    metric_f64 net_tx_pps;
    metric_f64 net_rx_errors;
    metric_f64 net_tx_errors;
    metric_f64 net_rx_drops;
    metric_f64 net_tx_drops;
    metric_u64 tcp_established;
} stored_sample;

#ifdef __cplusplus
}
#endif

#endif
