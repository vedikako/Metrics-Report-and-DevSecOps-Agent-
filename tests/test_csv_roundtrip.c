#include "assert_harness.h"
#include "csv_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *k_header =
    "timestamp_ms,scope,pid,process_name,cpu_percent,mem_rss_bytes,mem_vms_bytes,"
    "mem_percent,disk_read_bps,disk_write_bps,net_rx_bps,net_tx_bps,net_rx_pps,"
    "net_tx_pps,net_rx_errors,net_tx_errors,net_rx_drops,net_tx_drops,tcp_established";

static int near(double a, double b)
{
    double d = a - b;

    if (d < 0) {
        d = -d;
    }
    return d < 0.0001;
}

static void fill_process_row(stored_sample *row)
{
    memset(row, 0, sizeof(*row));
    row->timestamp_ms = 1700000000123ULL;
    snprintf(row->scope, sizeof(row->scope), "process");
    row->pid_ok = 1;
    row->pid = 4242;
    snprintf(row->process_name, sizeof(row->process_name), "we\"ird,name");
    row->cpu_percent.ok = 1;
    row->cpu_percent.value = 12.5;
    row->mem_rss_bytes.ok = 1;
    row->mem_rss_bytes.value = 8000000000ULL;
    row->mem_vms_bytes.ok = 1;
    row->mem_vms_bytes.value = 9000000000ULL;
    row->mem_percent.ok = 1;
    row->mem_percent.value = 41.25;
    row->disk_read_bps.ok = 1;
    row->disk_read_bps.value = 100;
    row->disk_write_bps.ok = 1;
    row->disk_write_bps.value = 0;
    row->net_rx_bps.ok = 0;
    row->net_tx_bps.ok = 1;
    row->net_tx_bps.value = 50;
    row->net_rx_pps.ok = 1;
    row->net_rx_pps.value = 1;
    row->net_tx_pps.ok = 1;
    row->net_tx_pps.value = 2;
    row->net_rx_errors.ok = 0;
    row->net_tx_errors.ok = 1;
    row->net_tx_errors.value = 0;
    row->net_rx_drops.ok = 1;
    row->net_rx_drops.value = 3;
    row->net_tx_drops.ok = 1;
    row->net_tx_drops.value = 4;
    row->tcp_established.ok = 1;
    row->tcp_established.value = 7;
}

static void fill_blank_row(stored_sample *row)
{
    memset(row, 0, sizeof(*row));
    row->timestamp_ms = 1700000000456ULL;
    snprintf(row->scope, sizeof(row->scope), "system");
}

int main(void)
{
    const char *path = "csv_roundtrip_tmp.csv";
    csv_store *store = NULL;
    stored_sample written[2];
    stored_sample *rows = NULL;
    size_t count = 0;
    FILE *fp;
    char header[512];
    const stored_sample *a;
    const stored_sample *b;

    fill_process_row(&written[0]);
    fill_blank_row(&written[1]);

    ASSERT_EQ_INT(csv_store_open(&store, path), 0);
    ASSERT_TRUE(store != NULL);
    if (store == NULL) {
        return 1;
    }
    ASSERT_EQ_INT(csv_store_append(store, &written[0]), 0);
    ASSERT_EQ_INT(csv_store_append(store, &written[1]), 0);
    csv_store_close(store);

    fp = fopen(path, "rb");
    ASSERT_TRUE(fp != NULL);
    if (fp == NULL) {
        remove(path);
        return 1;
    }
    ASSERT_TRUE(fgets(header, sizeof(header), fp) != NULL);
    fclose(fp);
    header[strcspn(header, "\r\n")] = '\0';
    ASSERT_STREQ(header, k_header);
    ASSERT_STREQ(header, CSV_STORE_HEADER);

    ASSERT_EQ_INT(csv_store_read(path, &rows, &count), 0);
    ASSERT_EQ_INT((int)count, 2);
    if (count < 2 || rows == NULL) {
        csv_store_rows_free(rows);
        remove(path);
        fprintf(stderr, "csv_roundtrip failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    a = &rows[0];
    b = &rows[1];

    ASSERT_TRUE(a->timestamp_ms == 1700000000123ULL);
    ASSERT_STREQ(a->scope, "process");
    ASSERT_EQ_INT(a->pid_ok, 1);
    ASSERT_EQ_INT((int)a->pid, 4242);
    ASSERT_STREQ(a->process_name, "we\"ird,name");
    ASSERT_EQ_INT(a->cpu_percent.ok, 1);
    ASSERT_TRUE(near(a->cpu_percent.value, 12.5));
    ASSERT_EQ_INT(a->mem_rss_bytes.ok, 1);
    ASSERT_TRUE(a->mem_rss_bytes.value == 8000000000ULL);
    ASSERT_EQ_INT(a->mem_vms_bytes.ok, 1);
    ASSERT_TRUE(a->mem_vms_bytes.value == 9000000000ULL);
    ASSERT_EQ_INT(a->mem_percent.ok, 1);
    ASSERT_TRUE(near(a->mem_percent.value, 41.25));
    ASSERT_EQ_INT(a->disk_read_bps.ok, 1);
    ASSERT_TRUE(near(a->disk_read_bps.value, 100));
    ASSERT_EQ_INT(a->disk_write_bps.ok, 1);
    ASSERT_TRUE(near(a->disk_write_bps.value, 0));
    ASSERT_EQ_INT(a->net_rx_bps.ok, 0);
    ASSERT_EQ_INT(a->net_tx_bps.ok, 1);
    ASSERT_TRUE(near(a->net_tx_bps.value, 50));
    ASSERT_EQ_INT(a->net_rx_pps.ok, 1);
    ASSERT_TRUE(near(a->net_rx_pps.value, 1));
    ASSERT_EQ_INT(a->net_tx_pps.ok, 1);
    ASSERT_TRUE(near(a->net_tx_pps.value, 2));
    ASSERT_EQ_INT(a->net_rx_errors.ok, 0);
    ASSERT_EQ_INT(a->net_tx_errors.ok, 1);
    ASSERT_TRUE(near(a->net_tx_errors.value, 0));
    ASSERT_EQ_INT(a->net_rx_drops.ok, 1);
    ASSERT_TRUE(near(a->net_rx_drops.value, 3));
    ASSERT_EQ_INT(a->net_tx_drops.ok, 1);
    ASSERT_TRUE(near(a->net_tx_drops.value, 4));
    ASSERT_EQ_INT(a->tcp_established.ok, 1);
    ASSERT_TRUE(a->tcp_established.value == 7);

    ASSERT_TRUE(b->timestamp_ms == 1700000000456ULL);
    ASSERT_STREQ(b->scope, "system");
    ASSERT_EQ_INT(b->pid_ok, 0);
    ASSERT_STREQ(b->process_name, "");
    ASSERT_EQ_INT(b->cpu_percent.ok, 0);
    ASSERT_EQ_INT(b->mem_rss_bytes.ok, 0);
    ASSERT_EQ_INT(b->mem_vms_bytes.ok, 0);
    ASSERT_EQ_INT(b->mem_percent.ok, 0);
    ASSERT_EQ_INT(b->disk_read_bps.ok, 0);
    ASSERT_EQ_INT(b->disk_write_bps.ok, 0);
    ASSERT_EQ_INT(b->net_rx_bps.ok, 0);
    ASSERT_EQ_INT(b->net_tx_bps.ok, 0);
    ASSERT_EQ_INT(b->net_rx_pps.ok, 0);
    ASSERT_EQ_INT(b->net_tx_pps.ok, 0);
    ASSERT_EQ_INT(b->net_rx_errors.ok, 0);
    ASSERT_EQ_INT(b->net_tx_errors.ok, 0);
    ASSERT_EQ_INT(b->net_rx_drops.ok, 0);
    ASSERT_EQ_INT(b->net_tx_drops.ok, 0);
    ASSERT_EQ_INT(b->tcp_established.ok, 0);

    csv_store_rows_free(rows);
    remove(path);
    if (g_assert_fails != 0) {
        fprintf(stderr, "csv_roundtrip failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("csv_roundtrip: header, blanks, a real zero, and a quoted name round-tripped\n");
    return 0;
}
