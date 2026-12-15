#ifndef METRICS_PROC_PARSE_H
#define METRICS_PROC_PARSE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Parsers for /proc text. They do not open files. */

typedef struct proc_meminfo {
    int total_ok;
    int available_ok;
    int free_ok;
    int buffers_ok;
    int cached_ok;
    int committed_ok;
    uint64_t total_kb;
    uint64_t available_kb;
    uint64_t free_kb;
    uint64_t buffers_kb;
    uint64_t cached_kb;
    uint64_t committed_kb;
} proc_meminfo;

typedef struct proc_cpu_times {
    int ok;
    uint64_t user;
    uint64_t nice;
    uint64_t system;
    uint64_t idle;
    uint64_t iowait;
    uint64_t irq;
    uint64_t softirq;
    uint64_t steal;
    uint64_t total;
    uint64_t idle_all;
    uint64_t busy;
} proc_cpu_times;

typedef struct proc_net_totals {
    int ok;
    uint64_t rx_bytes;
    uint64_t rx_packets;
    uint64_t rx_errors;
    uint64_t rx_drops;
    uint64_t tx_bytes;
    uint64_t tx_packets;
    uint64_t tx_errors;
    uint64_t tx_drops;
} proc_net_totals;

typedef struct proc_pid_stat {
    int ok;
    int rss_ok;
    char comm[64];
    uint64_t utime;
    uint64_t stime;
    uint64_t rss_pages;
} proc_pid_stat;

typedef struct proc_pid_status {
    int rss_ok;
    int size_ok;
    uint64_t vm_rss_kb;
    uint64_t vm_size_kb;
} proc_pid_status;

typedef struct proc_pid_io {
    int read_ok;
    int write_ok;
    uint64_t read_bytes;
    uint64_t write_bytes;
} proc_pid_io;

typedef struct proc_tcp_info {
    int ok;
    uint64_t established;
    uint64_t *inodes;
    size_t inode_n;
    size_t inode_cap;
} proc_tcp_info;

int proc_parse_meminfo(const char *text, proc_meminfo *out);

/* Prefer MemAvailable. Otherwise MemTotal - MemFree - Buffers - Cached. */
int proc_meminfo_used_kb(const proc_meminfo *info, uint64_t *used_kb);

/* (total - available) / total * 100. Fails if total is 0 or available > total. */
int mem_used_percent(uint64_t total, uint64_t available, double *percent);

typedef struct proc_diskstats {
    int ok;
    uint64_t read_bytes;
    uint64_t write_bytes;
} proc_diskstats;

/* Sum whole-disk sectors from /proc/diskstats text and convert with * 512.
 * Partitions, loop, ram, floppy, cdrom, and device-mapper rows are skipped. */
int proc_parse_diskstats(const char *text, proc_diskstats *out);
int proc_parse_stat_cpu(const char *text, proc_cpu_times *out);
int proc_parse_net_dev(const char *text, proc_net_totals *out);
int proc_parse_pid_stat(const char *text, proc_pid_stat *out);
int proc_parse_pid_status(const char *text, proc_pid_status *out);
int proc_parse_pid_io(const char *text, proc_pid_io *out);
int proc_parse_net_tcp(const char *text, proc_tcp_info *out);
void proc_tcp_info_free(proc_tcp_info *info);

#ifdef __cplusplus
}
#endif

#endif
