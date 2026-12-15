/* Write modules/metrics/data/demo.csv.
 * The generator uses a fixed LCG seed so the file is identical on Linux and
 * Windows. libc rand() is not used.
 *
 * 180 one-second timestamps, system row then process row:
 *   noisy system baseline (CPU, memory, disk, and ~100 KB/s network)
 *   net_rx_bps plateau at samples 80..89, about 50 MB/s
 *   net_rx_errors of 5 at samples 130..134 (25 errors inside 10 seconds)
 *   process pid 4242 RSS flat, then a strict ramp to about 5x with no drop
 */
#include "csv_store.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEMO_SEED 0x4E434544u
#define DEMO_N 180
#define DEMO_T0 1700000000000ULL

static uint32_t g_rng = DEMO_SEED;

static uint32_t rng_u(void)
{
    g_rng = g_rng * 1664525u + 1013904223u;
    return g_rng;
}

static int noise_pm(int span)
{
    if (span <= 0) {
        return 0;
    }
    return (int)(rng_u() % (uint32_t)(span * 2 + 1)) - span;
}

static int comma_count(const char *s)
{
    int n = 0;

    if (s == NULL) {
        return -1;
    }
    for (; *s != '\0'; s++) {
        if (*s == ',') {
            n++;
        }
    }
    return n;
}

static int write_system(FILE *fp, int i)
{
    char line[1024];
    uint64_t ts = DEMO_T0 + (uint64_t)i * 1000ULL;
    int cpu = 80 + noise_pm(12);
    int mem = 420 + noise_pm(4);
    int rss_n = noise_pm(2000000);
    int vms_n = noise_pm(2000000);
    int disk_r_n = noise_pm(20000);
    int disk_w_n = noise_pm(20000);
    int tx_n = noise_pm(8000);
    int rx_pps = 100 + noise_pm(10);
    int tx_pps = 80 + noise_pm(10);
    uint64_t rss;
    uint64_t vms;
    uint64_t disk_r;
    uint64_t disk_w;
    uint64_t rx;
    uint64_t tx;
    int errors;
    int wrote;

    rss = (uint64_t)(2000000000LL + (long long)rss_n);
    vms = 4000000000ULL + (uint64_t)(vms_n + 2000000) - 2000000ULL;
    disk_r = (uint64_t)(200000 + disk_r_n);
    disk_w = (uint64_t)(150000 + disk_w_n);
    if (i >= 80 && i <= 89) {
        rx = (uint64_t)(50000000LL + (long long)noise_pm(200000));
    } else {
        rx = (uint64_t)(102400 + noise_pm(15000));
    }
    tx = (uint64_t)(80000 + tx_n);
    errors = (i >= 130 && i <= 134) ? 5 : 0;
    wrote = snprintf(line, sizeof(line),
                     "%llu,system,,,%d.%d,%llu,%llu,%d.%d,%llu,%llu,%llu,%llu,%d,%d,%d,0,0,0,40",
                     (unsigned long long)ts, cpu / 10, cpu % 10, (unsigned long long)rss,
                     (unsigned long long)vms, mem / 10, mem % 10, (unsigned long long)disk_r,
                     (unsigned long long)disk_w, (unsigned long long)rx, (unsigned long long)tx, rx_pps,
                     tx_pps, errors);
    if (wrote < 0 || (size_t)wrote >= sizeof(line) || comma_count(line) != 18) {
        fprintf(stderr, "system row %d is not 19 fields\n", i);
        return -1;
    }
    if (fprintf(fp, "%s\n", line) < 0) {
        return -1;
    }
    return 0;
}

static int write_process(FILE *fp, int i)
{
    char line[1024];
    uint64_t ts = DEMO_T0 + (uint64_t)i * 1000ULL;
    int cpu = 20 + noise_pm(3);
    int mem = 15 + noise_pm(2);
    uint64_t rss;
    uint64_t vms;
    int wrote;

    if (i < 40) {
        rss = 20000000ULL;
    } else {
        rss = 20000000ULL + (uint64_t)(i - 39) * 571429ULL;
    }
    vms = rss * 2ULL;
    wrote = snprintf(line, sizeof(line), "%llu,process,4242,demo-worker,%d.%d,%llu,%llu,%d.%d,,,,,,,,,,,",
                     (unsigned long long)ts, cpu / 10, cpu % 10, (unsigned long long)rss,
                     (unsigned long long)vms, mem / 10, mem % 10);
    if (wrote < 0 || (size_t)wrote >= sizeof(line) || comma_count(line) != 18) {
        fprintf(stderr, "process row %d is not 19 fields\n", i);
        return -1;
    }
    if (fprintf(fp, "%s\n", line) < 0) {
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *path = "modules/metrics/data/demo.csv";
    FILE *fp;
    int i;

    if (argc >= 2 && argv[1] != NULL && argv[1][0] != '\0') {
        path = argv[1];
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        fprintf(stderr, "could not write %s\n", path);
        return 1;
    }
    if (fprintf(fp, "%s\n", CSV_STORE_HEADER) < 0) {
        fclose(fp);
        return 1;
    }
    g_rng = DEMO_SEED;
    for (i = 0; i < DEMO_N; i++) {
        if (write_system(fp, i) != 0 || write_process(fp, i) != 0) {
            fclose(fp);
            return 1;
        }
    }
    if (fclose(fp) != 0) {
        return 1;
    }
    printf("wrote %s seed %u timestamps %d rows %d\n", path, (unsigned)DEMO_SEED, DEMO_N, DEMO_N * 2);
    return 0;
}
