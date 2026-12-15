#include "assert_harness.h"
#include "meta_units.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void)
{
    FILE *fp;
    char *buf;
    long n;
    static const char *needles[] = {
        "\"net_rx_bps\": \"bytes per second\"",
        "\"net_tx_bps\": \"bytes per second\"",
        "\"disk_read_bps\": \"bytes per second\"",
        "\"disk_write_bps\": \"bytes per second\"",
        "\"net_rx_pps\": \"packets per second\"",
        "\"net_tx_pps\": \"packets per second\"",
        "\"net_rx_errors\": \"count per interval\"",
        "\"net_tx_errors\": \"count per interval\"",
        "\"net_rx_drops\": \"count per interval\"",
        "\"net_tx_drops\": \"count per interval\"",
        "\"mem_rss_bytes\": \"bytes\"",
        "\"mem_vms_bytes\": \"bytes\"",
        "\"mem_percent\": \"percent\"",
    };
    size_t i;

    fp = tmpfile();
    if (fp == NULL) {
        fprintf(stderr, "tmpfile failed\n");
        return 1;
    }
    ASSERT_EQ_INT(meta_write_units_object(fp), 0);
    ASSERT_EQ_INT(fseek(fp, 0, SEEK_END), 0);
    n = ftell(fp);
    ASSERT_TRUE(n > 0);
    buf = malloc((size_t)n + 1);
    ASSERT_TRUE(buf != NULL);
    ASSERT_EQ_INT(fseek(fp, 0, SEEK_SET), 0);
    ASSERT_TRUE(fread(buf, 1, (size_t)n, fp) == (size_t)n);
    buf[n] = '\0';
    for (i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
        if (strstr(buf, needles[i]) == NULL) {
            fprintf(stderr, "units object missing %s\n", needles[i]);
            g_assert_fails++;
        }
    }
    free(buf);
    fclose(fp);
    if (g_assert_fails != 0) {
        fprintf(stderr, "meta_units failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("meta_units: units object names bytes, packets, interval counts, and percent\n");
    return 0;
}
