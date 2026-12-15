#include "meta_units.h"

int meta_write_units_object(FILE *fp)
{
    if (fp == NULL) {
        return -1;
    }
    fputs("{\n", fp);
    fputs("    \"net_rx_bps\": \"bytes per second\",\n", fp);
    fputs("    \"net_tx_bps\": \"bytes per second\",\n", fp);
    fputs("    \"disk_read_bps\": \"bytes per second\",\n", fp);
    fputs("    \"disk_write_bps\": \"bytes per second\",\n", fp);
    fputs("    \"net_rx_pps\": \"packets per second\",\n", fp);
    fputs("    \"net_tx_pps\": \"packets per second\",\n", fp);
    fputs("    \"net_rx_errors\": \"count per interval\",\n", fp);
    fputs("    \"net_tx_errors\": \"count per interval\",\n", fp);
    fputs("    \"net_rx_drops\": \"count per interval\",\n", fp);
    fputs("    \"net_tx_drops\": \"count per interval\",\n", fp);
    fputs("    \"mem_rss_bytes\": \"bytes\",\n", fp);
    fputs("    \"mem_vms_bytes\": \"bytes\",\n", fp);
    fputs("    \"mem_percent\": \"percent\"\n", fp);
    fputs("  }", fp);
    if (ferror(fp)) {
        return -1;
    }
    return 0;
}
