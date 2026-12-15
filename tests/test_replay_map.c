#include "assert_harness.h"
#include "collector_replay.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void expect_f(const metric_f64 *m, int ok, double value, const char *name)
{
    double delta;

    ASSERT_EQ_INT(m->ok, ok);
    if (!ok || m == NULL) {
        return;
    }
    delta = m->value - value;
    if (delta < 0.0) {
        delta = -delta;
    }
    if (delta > 0.0001) {
        fprintf(stderr, "%s expected %f got %f\n", name, value, m->value);
        g_assert_fails++;
    }
}

static void expect_u(const metric_u64 *m, int ok, uint64_t value, const char *name)
{
    ASSERT_EQ_INT(m->ok, ok);
    if (!ok || m == NULL) {
        return;
    }
    if (m->value != value) {
        fprintf(stderr, "%s expected %llu got %llu\n", name, (unsigned long long)value,
                (unsigned long long)m->value);
        g_assert_fails++;
    }
}

static int join_path(char *dst, size_t n, const char *dir, const char *leaf)
{
    int wrote = snprintf(dst, n, "%s/%s", dir, leaf);

    return (wrote > 0 && (size_t)wrote < n) ? 0 : -1;
}

int main(int argc, char **argv)
{
    char csv[1024];
    char map[1024];
    char err[512];
    stored_sample *rows = NULL;
    size_t count = 0;
    const char *src;

    if (argc < 2 || argv[1] == NULL || argv[1][0] == '\0') {
        fprintf(stderr, "usage: test_replay_map <source-dir>\n");
        return 1;
    }
    src = argv[1];
    ASSERT_EQ_INT(join_path(csv, sizeof(csv), src, "tests/fixtures/external_sample.csv"), 0);
    ASSERT_EQ_INT(join_path(map, sizeof(map), src, "tests/fixtures/external_sample.map.json"), 0);
    err[0] = '\0';
    if (replay_read(csv, map, &rows, &count, err, sizeof(err)) != 0) {
        fprintf(stderr, "replay_read failed: %s\n", err);
        return 1;
    }
    ASSERT_EQ_INT((int)count, 4);
    if (count == 4) {
        ASSERT_EQ_INT((int)rows[0].timestamp_ms, 0);
        ASSERT_EQ_INT((int)rows[1].timestamp_ms, 1000);
        ASSERT_EQ_INT((int)rows[2].timestamp_ms, 2000);
        ASSERT_EQ_INT((int)rows[3].timestamp_ms, 3000);
        ASSERT_STREQ(rows[0].scope, "system");
        ASSERT_EQ_INT(rows[0].pid_ok, 0);
        ASSERT_STREQ(rows[0].process_name, "");

        expect_f(&rows[0].net_rx_bps, 1, 100000.0, "rx0");
        expect_f(&rows[1].net_rx_bps, 1, 100000.0, "rx1");
        expect_f(&rows[2].net_rx_bps, 1, 200000.0, "rx2");
        expect_f(&rows[3].net_rx_bps, 1, 100000.0, "rx3");
        expect_f(&rows[0].net_tx_bps, 1, 200000.0, "tx0");
        expect_f(&rows[3].net_tx_bps, 1, 200000.0, "tx3");

        expect_f(&rows[0].net_rx_errors, 0, 0.0, "err0");
        expect_f(&rows[1].net_rx_errors, 1, 0.0, "err1");
        expect_f(&rows[2].net_rx_errors, 1, 5.0, "err2");
        expect_f(&rows[3].net_rx_errors, 0, 0.0, "err3");

        expect_f(&rows[0].disk_read_bps, 0, 0.0, "disk0");
        expect_f(&rows[1].disk_read_bps, 1, 0.0, "disk1");
        expect_f(&rows[2].disk_read_bps, 1, 0.5, "disk2");
        expect_f(&rows[3].disk_read_bps, 0, 0.0, "disk3");

        expect_u(&rows[0].mem_rss_bytes, 1, 5000000ULL, "rss0");
        expect_u(&rows[2].mem_rss_bytes, 1, 5000000ULL, "rss2");
        expect_f(&rows[0].cpu_percent, 0, 0.0, "cpu");
        expect_f(&rows[0].net_tx_errors, 0, 0.0, "txerr");
        expect_f(&rows[1].disk_write_bps, 0, 0.0, "disk_w");
        expect_u(&rows[0].tcp_established, 0, 0, "tcp");
    }
    replay_rows_free(rows);

    if (g_assert_fails != 0) {
        fprintf(stderr, "replay map test failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("replay map conversion passed\n");
    return 0;
}
