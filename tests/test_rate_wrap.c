#include "assert_harness.h"
#include "rate.h"

#include <stdio.h>
#include <string.h>

static void expect_rate(const metric_f64 *m, int present, double value, const char *name)
{
    double delta;

    ASSERT_EQ_INT(m->ok, present);
    if (!m->ok) {
        return;
    }
    if (m->value < 0.0) {
        fprintf(stderr, "negative rate in %s: %f\n", name, m->value);
        g_assert_fails++;
        return;
    }
    if (!present) {
        return;
    }
    delta = m->value - value;
    if (delta < 0.0) {
        delta = -delta;
    }
    if (delta > 0.001) {
        fprintf(stderr, "rate %s expected %f got %f\n", name, value, m->value);
        g_assert_fails++;
    }
}

static void fill_counters(raw_sample *raw, uint64_t value, int present)
{
    raw->disk_read_bytes.ok = present;
    raw->disk_read_bytes.value = value;
    raw->disk_write_bytes.ok = present;
    raw->disk_write_bytes.value = value;
    raw->net_rx_bytes.ok = present;
    raw->net_rx_bytes.value = value;
    raw->net_tx_bytes.ok = present;
    raw->net_tx_bytes.value = value;
    raw->net_rx_packets.ok = present;
    raw->net_rx_packets.value = value;
    raw->net_tx_packets.ok = present;
    raw->net_tx_packets.value = value;
    raw->net_rx_errors.ok = present;
    raw->net_rx_errors.value = value;
    raw->net_tx_errors.ok = present;
    raw->net_tx_errors.value = value;
    raw->net_rx_drops.ok = present;
    raw->net_rx_drops.value = value;
    raw->net_tx_drops.ok = present;
    raw->net_tx_drops.value = value;
}

static void check_all(const stored_sample *row, int present, double value)
{
    expect_rate(&row->disk_read_bps, present, value, "disk_read_bps");
    expect_rate(&row->disk_write_bps, present, value, "disk_write_bps");
    expect_rate(&row->net_rx_bps, present, value, "net_rx_bps");
    expect_rate(&row->net_tx_bps, present, value, "net_tx_bps");
    expect_rate(&row->net_rx_pps, present, value, "net_rx_pps");
    expect_rate(&row->net_tx_pps, present, value, "net_tx_pps");
    expect_rate(&row->net_rx_errors, present, value, "net_rx_errors");
    expect_rate(&row->net_tx_errors, present, value, "net_tx_errors");
    expect_rate(&row->net_rx_drops, present, value, "net_rx_drops");
    expect_rate(&row->net_tx_drops, present, value, "net_tx_drops");
}

static void test_rise_then_drop(void)
{
    /* 100, 250, 250, 400, then a drop to 50, then 80. dt = 1s. */
    static const uint64_t series[] = {100, 250, 250, 400, 50, 80};
    static const int present[] = {0, 1, 1, 1, 0, 1};
    static const double expect[] = {0, 150, 0, 150, 0, 30};
    rate_bank bank;
    int i;

    rates_reset(&bank);
    for (i = 0; i < 6; i++) {
        raw_sample raw;
        stored_sample stored;

        memset(&raw, 0, sizeof(raw));
        snprintf(raw.scope, sizeof(raw.scope), "system");
        raw.timestamp_ms = 1000ULL * (uint64_t)(i + 1);
        raw.mem_rss_bytes.ok = 1;
        raw.mem_rss_bytes.value = 42;
        raw.tcp_established.ok = 1;
        raw.tcp_established.value = (uint64_t)i;
        fill_counters(&raw, series[i], 1);
        rates_apply(&bank, &raw, i == 0 ? 0 : 1000, &stored);
        check_all(&stored, present[i], expect[i]);
        ASSERT_EQ_INT(stored.mem_rss_bytes.ok, 1);
        ASSERT_TRUE(stored.mem_rss_bytes.value == 42);
        ASSERT_EQ_INT(stored.tcp_established.ok, 1);
        ASSERT_TRUE(stored.tcp_established.value == (uint64_t)i);
        ASSERT_EQ_INT(stored.cpu_percent.ok, 0);
    }
}

static void test_failed_read_keeps_baseline(void)
{
    rate_bank bank;
    raw_sample raw;
    stored_sample stored;

    rates_reset(&bank);
    memset(&raw, 0, sizeof(raw));
    fill_counters(&raw, 100, 1);
    rates_apply(&bank, &raw, 1000, &stored);
    check_all(&stored, 0, 0);

    memset(&raw, 0, sizeof(raw));
    fill_counters(&raw, 0, 0);
    rates_apply(&bank, &raw, 1000, &stored);
    check_all(&stored, 0, 0);

    memset(&raw, 0, sizeof(raw));
    fill_counters(&raw, 300, 1);
    rates_apply(&bank, &raw, 1000, &stored);
    check_all(&stored, 1, 200);
}

static void test_cpu_decrease_is_blank(void)
{
    rate_bank bank;
    raw_sample raw;
    stored_sample stored;

    rates_reset(&bank);
    memset(&raw, 0, sizeof(raw));
    raw.cpu_used.ok = 1;
    raw.cpu_used.value = 100;
    raw.cpu_total.ok = 1;
    raw.cpu_total.value = 1000;
    rates_apply(&bank, &raw, 1000, &stored);
    ASSERT_EQ_INT(stored.cpu_percent.ok, 0);

    raw.cpu_used.value = 200;
    raw.cpu_total.value = 2000;
    rates_apply(&bank, &raw, 1000, &stored);
    expect_rate(&stored.cpu_percent, 1, 10.0, "cpu");

    raw.cpu_used.value = 150;
    raw.cpu_total.value = 3000;
    rates_apply(&bank, &raw, 1000, &stored);
    ASSERT_EQ_INT(stored.cpu_percent.ok, 0);

    raw.cpu_used.value = 250;
    raw.cpu_total.value = 4000;
    rates_apply(&bank, &raw, 1000, &stored);
    expect_rate(&stored.cpu_percent, 1, 10.0, "cpu-after-drop");
}

static void test_direct_disk_rate_is_copied(void)
{
    rate_bank bank;
    raw_sample raw;
    stored_sample stored;

    rates_reset(&bank);
    memset(&raw, 0, sizeof(raw));
    raw.disk_read_rate.ok = 1;
    raw.disk_read_rate.value = 1000;
    raw.disk_write_rate.ok = 1;
    raw.disk_write_rate.value = 250;
    rates_apply(&bank, &raw, 1000, &stored);
    expect_rate(&stored.disk_read_bps, 1, 1000, "direct-read");
    expect_rate(&stored.disk_write_bps, 1, 250, "direct-write");

    raw.disk_read_rate.value = 10;
    raw.disk_write_rate.value = 0;
    rates_apply(&bank, &raw, 1000, &stored);
    expect_rate(&stored.disk_read_bps, 1, 10, "direct-read-dip");
    expect_rate(&stored.disk_write_bps, 1, 0, "direct-write-zero");
}

int main(void)
{
    test_rise_then_drop();
    test_failed_read_keeps_baseline();
    test_cpu_decrease_is_blank();
    test_direct_disk_rate_is_copied();
    if (g_assert_fails != 0) {
        fprintf(stderr, "rate_wrap failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("rate_wrap: rise then drop leaves a blank rate and no negative rate\n");
    return 0;
}
