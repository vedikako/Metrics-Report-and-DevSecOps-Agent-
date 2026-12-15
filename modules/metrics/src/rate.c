#include "rate.h"

#include <string.h>

void rates_reset(rate_bank *bank)
{
    if (bank == NULL) {
        return;
    }
    memset(bank, 0, sizeof(*bank));
}

/* A decrease is a wrap or reset: blank this sample and keep the new reading.
 * per_second scales the delta to a one-second rate. Otherwise the value is
 * the count over this interval. */
static metric_f64 counter_delta(rate_tracker *t, metric_u64 raw, uint64_t dt_ms, int per_second)
{
    metric_f64 out;
    uint64_t delta;

    out.ok = 0;
    out.value = 0;
    if (t == NULL) {
        return out;
    }
    if (!raw.ok) {
        return out;
    }
    if (!t->have_prev) {
        t->have_prev = 1;
        t->prev = raw.value;
        return out;
    }
    if (raw.value < t->prev) {
        t->prev = raw.value;
        return out;
    }
    if (dt_ms == 0) {
        return out;
    }
    delta = raw.value - t->prev;
    out.ok = 1;
    if (per_second) {
        out.value = (double)delta * 1000.0 / (double)dt_ms;
    } else {
        out.value = (double)delta;
    }
    t->prev = raw.value;
    return out;
}

static metric_f64 cpu_update(rate_tracker *used_t, rate_tracker *total_t,
                             metric_u64 used, metric_u64 total)
{
    metric_f64 out;
    uint64_t used_delta;
    uint64_t total_delta;
    double pct;

    out.ok = 0;
    out.value = 0;
    if (used_t == NULL || total_t == NULL) {
        return out;
    }
    if (!used.ok || !total.ok) {
        return out;
    }
    if (!used_t->have_prev || !total_t->have_prev) {
        used_t->have_prev = 1;
        total_t->have_prev = 1;
        used_t->prev = used.value;
        total_t->prev = total.value;
        return out;
    }
    if (used.value < used_t->prev || total.value < total_t->prev) {
        used_t->prev = used.value;
        total_t->prev = total.value;
        return out;
    }
    total_delta = total.value - total_t->prev;
    used_delta = used.value - used_t->prev;
    used_t->prev = used.value;
    total_t->prev = total.value;
    if (total_delta == 0) {
        return out;
    }
    pct = 100.0 * (double)used_delta / (double)total_delta;
    if (pct < 0.0) {
        pct = 0.0;
    }
    if (pct > 100.0) {
        pct = 100.0;
    }
    out.ok = 1;
    out.value = pct;
    return out;
}

void rates_apply(rate_bank *bank, const raw_sample *raw, uint64_t dt_ms, stored_sample *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (bank == NULL || raw == NULL) {
        return;
    }

    out->timestamp_ms = raw->timestamp_ms;
    memcpy(out->scope, raw->scope, sizeof(out->scope));
    out->scope[sizeof(out->scope) - 1] = '\0';
    out->pid_ok = raw->pid_ok;
    out->pid = raw->pid;
    memcpy(out->process_name, raw->process_name, sizeof(out->process_name));
    out->process_name[sizeof(out->process_name) - 1] = '\0';

    out->mem_rss_bytes = raw->mem_rss_bytes;
    out->mem_vms_bytes = raw->mem_vms_bytes;
    out->mem_percent = raw->mem_percent;
    out->tcp_established = raw->tcp_established;

    out->cpu_percent = cpu_update(&bank->cpu_used, &bank->cpu_total, raw->cpu_used, raw->cpu_total);
    if (raw->disk_read_rate.ok) {
        out->disk_read_bps = raw->disk_read_rate;
    } else {
        out->disk_read_bps = counter_delta(&bank->disk_read, raw->disk_read_bytes, dt_ms, 1);
    }
    if (raw->disk_write_rate.ok) {
        out->disk_write_bps = raw->disk_write_rate;
    } else {
        out->disk_write_bps = counter_delta(&bank->disk_write, raw->disk_write_bytes, dt_ms, 1);
    }
    out->net_rx_bps = counter_delta(&bank->net_rx_bytes, raw->net_rx_bytes, dt_ms, 1);
    out->net_tx_bps = counter_delta(&bank->net_tx_bytes, raw->net_tx_bytes, dt_ms, 1);
    out->net_rx_pps = counter_delta(&bank->net_rx_pkts, raw->net_rx_packets, dt_ms, 1);
    out->net_tx_pps = counter_delta(&bank->net_tx_pkts, raw->net_tx_packets, dt_ms, 1);
    out->net_rx_errors = counter_delta(&bank->net_rx_err, raw->net_rx_errors, dt_ms, 0);
    out->net_tx_errors = counter_delta(&bank->net_tx_err, raw->net_tx_errors, dt_ms, 0);
    out->net_rx_drops = counter_delta(&bank->net_rx_drop, raw->net_rx_drops, dt_ms, 0);
    out->net_tx_drops = counter_delta(&bank->net_tx_drop, raw->net_tx_drops, dt_ms, 0);
}
