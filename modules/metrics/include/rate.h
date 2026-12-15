#ifndef METRICS_RATE_H
#define METRICS_RATE_H

#include "sample.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct rate_tracker {
    int have_prev;
    uint64_t prev;
} rate_tracker;

typedef struct rate_bank {
    rate_tracker cpu_used;
    rate_tracker cpu_total;
    rate_tracker disk_read;
    rate_tracker disk_write;
    rate_tracker net_rx_bytes;
    rate_tracker net_tx_bytes;
    rate_tracker net_rx_pkts;
    rate_tracker net_tx_pkts;
    rate_tracker net_rx_err;
    rate_tracker net_tx_err;
    rate_tracker net_rx_drop;
    rate_tracker net_tx_drop;
} rate_bank;

void rates_reset(rate_bank *bank);

/* First reading, a failed read, and a decrease all leave the rate blank.
 * A decrease becomes the next baseline. Byte and packet rates are per second.
 * Error and drop counts are the delta over the interval. A disk_*_rate that
 * is already bytes/sec is copied through, including when it falls. */
void rates_apply(rate_bank *bank, const raw_sample *raw, uint64_t dt_ms, stored_sample *out);

#ifdef __cplusplus
}
#endif

#endif
