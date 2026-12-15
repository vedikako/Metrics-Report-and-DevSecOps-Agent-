#include "collector.h"
#include "proc_parse.h"
#include "process_match.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct collector {
    unsigned long pid;
    int have_pid;
    char process_name[260];
    collector_family families[COLLECTOR_FAM_COUNT];
    int logged[COLLECTOR_FAM_COUNT];
};

static const char *const k_apis[COLLECTOR_FAM_COUNT] = {
    "/proc/meminfo",
    "/proc/stat",
    "/proc/<pid>/status",
    "/proc/<pid>/stat",
    "/proc/net/dev",
    "/proc/net/dev",
    "/proc/net/dev",
    "/proc/net/tcp",
    "/proc/<pid>/fd",
    "/proc/diskstats",
    "/proc/<pid>/io"};

static void set_u64(metric_u64 *m, uint64_t value)
{
    m->ok = 1;
    m->value = value;
}

static void mark(collector *c, int id, int status, long err)
{
    collector_family_mark(c->families, c->logged, id, status, err);
}

static int read_all(const char *path, char **out, long *err_out)
{
    FILE *fp;
    char *buf;
    size_t cap = 4096;
    size_t len = 0;

    *out = NULL;
    *err_out = 0;
    fp = fopen(path, "rb");
    if (fp == NULL) {
        *err_out = errno;
        return -1;
    }
    buf = malloc(cap);
    if (buf == NULL) {
        fclose(fp);
        *err_out = ENOMEM;
        return -1;
    }
    for (;;) {
        size_t n;
        size_t room;

        if (len + 2048 + 1 > cap) {
            size_t ncap = cap * 2;
            char *grown;

            if (ncap > 4u * 1024u * 1024u) {
                free(buf);
                fclose(fp);
                *err_out = EFBIG;
                return -1;
            }
            grown = realloc(buf, ncap);
            if (grown == NULL) {
                free(buf);
                fclose(fp);
                *err_out = ENOMEM;
                return -1;
            }
            buf = grown;
            cap = ncap;
        }
        room = cap - len - 1;
        n = fread(buf + len, 1, room, fp);
        len += n;
        if (n == 0) {
            break;
        }
    }
    if (ferror(fp)) {
        *err_out = errno != 0 ? errno : EIO;
        free(buf);
        fclose(fp);
        return -1;
    }
    buf[len] = '\0';
    fclose(fp);
    *out = buf;
    return 0;
}

static void sample_system_memory(collector *c, raw_sample *out)
{
    char *text = NULL;
    long err = 0;
    proc_meminfo info;
    uint64_t used = 0;

    if (read_all("/proc/meminfo", &text, &err) != 0) {
        mark(c, COLLECTOR_FAM_SYS_MEM, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (proc_parse_meminfo(text, &info) != 0 || proc_meminfo_used_kb(&info, &used) != 0 ||
        !info.total_ok || info.total_kb == 0) {
        free(text);
        mark(c, COLLECTOR_FAM_SYS_MEM, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    set_u64(&out->mem_rss_bytes, used * 1024ULL);
    if (info.total_kb <= UINT64_MAX / 1024ULL) {
        set_u64(&out->mem_total_bytes, info.total_kb * 1024ULL);
    }
    if (info.committed_ok) {
        set_u64(&out->mem_vms_bytes, info.committed_kb * 1024ULL);
    }
    out->mem_percent.ok = 1;
    if (info.available_ok) {
        if (mem_used_percent(info.total_kb, info.available_kb, &out->mem_percent.value) != 0) {
            out->mem_percent.ok = 0;
        }
    } else if (mem_used_percent(info.total_kb, info.total_kb - used, &out->mem_percent.value) != 0) {
        out->mem_percent.ok = 0;
    }
    free(text);
    mark(c, COLLECTOR_FAM_SYS_MEM, COLLECTOR_STATUS_OK, 0);
}

static int read_cpu_times(proc_cpu_times *times, long *err)
{
    char *text = NULL;

    memset(times, 0, sizeof(*times));
    if (read_all("/proc/stat", &text, err) != 0) {
        return -1;
    }
    if (proc_parse_stat_cpu(text, times) != 0 || !times->ok) {
        free(text);
        *err = 0;
        return -2;
    }
    free(text);
    return 0;
}

static void sample_system_cpu(collector *c, raw_sample *out)
{
    proc_cpu_times times;
    long err = 0;
    int rc;

    rc = read_cpu_times(&times, &err);
    if (rc == -1) {
        mark(c, COLLECTOR_FAM_SYS_CPU, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (rc != 0) {
        mark(c, COLLECTOR_FAM_SYS_CPU, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    set_u64(&out->cpu_used, times.busy);
    set_u64(&out->cpu_total, times.total);
    mark(c, COLLECTOR_FAM_SYS_CPU, COLLECTOR_STATUS_OK, 0);
}

static void sample_interfaces(collector *c, raw_sample *out)
{
    char *text = NULL;
    long err = 0;
    proc_net_totals net;

    if (read_all("/proc/net/dev", &text, &err) != 0) {
        mark(c, COLLECTOR_FAM_IF_BYTES, COLLECTOR_STATUS_ERROR, err);
        mark(c, COLLECTOR_FAM_IF_ERRORS, COLLECTOR_STATUS_ERROR, err);
        mark(c, COLLECTOR_FAM_IF_DROPS, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (proc_parse_net_dev(text, &net) != 0 || !net.ok) {
        free(text);
        mark(c, COLLECTOR_FAM_IF_BYTES, COLLECTOR_STATUS_BLANK, 0);
        mark(c, COLLECTOR_FAM_IF_ERRORS, COLLECTOR_STATUS_BLANK, 0);
        mark(c, COLLECTOR_FAM_IF_DROPS, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    set_u64(&out->net_rx_bytes, net.rx_bytes);
    set_u64(&out->net_tx_bytes, net.tx_bytes);
    set_u64(&out->net_rx_packets, net.rx_packets);
    set_u64(&out->net_tx_packets, net.tx_packets);
    set_u64(&out->net_rx_errors, net.rx_errors);
    set_u64(&out->net_tx_errors, net.tx_errors);
    set_u64(&out->net_rx_drops, net.rx_drops);
    set_u64(&out->net_tx_drops, net.tx_drops);
    free(text);
    mark(c, COLLECTOR_FAM_IF_BYTES, COLLECTOR_STATUS_OK, 0);
    mark(c, COLLECTOR_FAM_IF_ERRORS, COLLECTOR_STATUS_OK, 0);
    mark(c, COLLECTOR_FAM_IF_DROPS, COLLECTOR_STATUS_OK, 0);
}

static int load_tcp(const char *path, proc_tcp_info *info, long *err)
{
    char *text = NULL;

    memset(info, 0, sizeof(*info));
    if (read_all(path, &text, err) != 0) {
        return -1;
    }
    if (proc_parse_net_tcp(text, info) != 0) {
        free(text);
        *err = ENOMEM;
        return -1;
    }
    free(text);
    if (!info->ok) {
        proc_tcp_info_free(info);
        return -2;
    }
    return 0;
}

static int inode_listed(const proc_tcp_info *info, uint64_t inode)
{
    size_t i;

    if (info == NULL || !info->ok) {
        return 0;
    }
    for (i = 0; i < info->inode_n; i++) {
        if (info->inodes[i] == inode) {
            return 1;
        }
    }
    return 0;
}

static void sample_tcp_system(collector *c, raw_sample *out)
{
    proc_tcp_info v4;
    proc_tcp_info v6;
    long err4 = 0;
    long err6 = 0;
    int rc4;
    int rc6;
    uint64_t estab = 0;

    rc4 = load_tcp("/proc/net/tcp", &v4, &err4);
    rc6 = load_tcp("/proc/net/tcp6", &v6, &err6);
    if (rc4 == 0) {
        estab += v4.established;
    }
    if (rc6 == 0) {
        estab += v6.established;
    }
    proc_tcp_info_free(&v4);
    proc_tcp_info_free(&v6);
    if (rc4 == 0 || rc6 == 0) {
        set_u64(&out->tcp_established, estab);
        mark(c, COLLECTOR_FAM_TCP, COLLECTOR_STATUS_OK, 0);
        return;
    }
    if (rc4 == -1 || rc6 == -1) {
        mark(c, COLLECTOR_FAM_TCP, COLLECTOR_STATUS_ERROR, err4 != 0 ? err4 : err6);
        return;
    }
    mark(c, COLLECTOR_FAM_TCP, COLLECTOR_STATUS_BLANK, 0);
}

static void sample_tcp_process(collector *c, raw_sample *out)
{
    proc_tcp_info v4;
    proc_tcp_info v6;
    long err = 0;
    int rc4;
    int rc6;
    char dirpath[64];
    DIR *dir;
    struct dirent *ent;
    uint64_t owned = 0;

    if (!c->have_pid) {
        mark(c, COLLECTOR_FAM_PROC_TCP, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    rc4 = load_tcp("/proc/net/tcp", &v4, &err);
    rc6 = load_tcp("/proc/net/tcp6", &v6, &err);
    if (rc4 != 0 && rc6 != 0) {
        proc_tcp_info_free(&v4);
        proc_tcp_info_free(&v6);
        mark(c, COLLECTOR_FAM_PROC_TCP, COLLECTOR_STATUS_ERROR, err != 0 ? err : ENOENT);
        return;
    }
    snprintf(dirpath, sizeof(dirpath), "/proc/%lu/fd", c->pid);
    dir = opendir(dirpath);
    if (dir == NULL) {
        err = errno;
        proc_tcp_info_free(&v4);
        proc_tcp_info_free(&v6);
        mark(c, COLLECTOR_FAM_PROC_TCP, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    while ((ent = readdir(dir)) != NULL) {
        char linkpath[320];
        char target[128];
        ssize_t n;
        unsigned long long inode = 0;

        snprintf(linkpath, sizeof(linkpath), "%s/%s", dirpath, ent->d_name);
        n = readlink(linkpath, target, sizeof(target) - 1);
        if (n < 0) {
            continue;
        }
        target[n] = '\0';
        if (sscanf(target, "socket:[%llu]", &inode) != 1) {
            continue;
        }
        if (inode_listed(&v4, (uint64_t)inode) || inode_listed(&v6, (uint64_t)inode)) {
            owned++;
        }
    }
    closedir(dir);
    proc_tcp_info_free(&v4);
    proc_tcp_info_free(&v6);
    set_u64(&out->tcp_established, owned);
    mark(c, COLLECTOR_FAM_PROC_TCP, COLLECTOR_STATUS_OK, 0);
}

static void sample_process_memory(collector *c, raw_sample *out)
{
    char path[64];
    char *text = NULL;
    long err = 0;
    proc_pid_status status;
    proc_meminfo mem;
    char *mem_text = NULL;

    snprintf(path, sizeof(path), "/proc/%lu/status", c->pid);
    if (read_all(path, &text, &err) != 0) {
        mark(c, COLLECTOR_FAM_PROC_MEM, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (proc_parse_pid_status(text, &status) != 0 || (!status.rss_ok && !status.size_ok)) {
        free(text);
        mark(c, COLLECTOR_FAM_PROC_MEM, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    if (status.rss_ok) {
        set_u64(&out->mem_rss_bytes, status.vm_rss_kb * 1024ULL);
    } else {
        char stat_path[64];
        char *stat_text = NULL;
        proc_pid_stat st;
        long page;

        snprintf(stat_path, sizeof(stat_path), "/proc/%lu/stat", c->pid);
        if (read_all(stat_path, &stat_text, &err) == 0 &&
            proc_parse_pid_stat(stat_text, &st) == 0 && st.rss_ok) {
            page = sysconf(_SC_PAGESIZE);
            if (page > 0) {
                set_u64(&out->mem_rss_bytes, st.rss_pages * (uint64_t)page);
            }
        }
        free(stat_text);
    }
    if (status.size_ok) {
        set_u64(&out->mem_vms_bytes, status.vm_size_kb * 1024ULL);
    }
    if (out->mem_rss_bytes.ok && read_all("/proc/meminfo", &mem_text, &err) == 0 &&
        proc_parse_meminfo(mem_text, &mem) == 0 && mem.total_ok && mem.total_kb > 0) {
        out->mem_percent.ok = 1;
        out->mem_percent.value =
            100.0 * (double)(out->mem_rss_bytes.value / 1024ULL) / (double)mem.total_kb;
    }
    free(mem_text);
    free(text);
    if (!out->mem_rss_bytes.ok && !out->mem_vms_bytes.ok) {
        mark(c, COLLECTOR_FAM_PROC_MEM, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    mark(c, COLLECTOR_FAM_PROC_MEM, COLLECTOR_STATUS_OK, 0);
}

static void sample_process_cpu(collector *c, raw_sample *out)
{
    char path[64];
    char *text = NULL;
    long err = 0;
    proc_pid_stat st;
    proc_cpu_times times;
    int rc;

    snprintf(path, sizeof(path), "/proc/%lu/stat", c->pid);
    if (read_all(path, &text, &err) != 0) {
        mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (proc_parse_pid_stat(text, &st) != 0 || !st.ok) {
        free(text);
        mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    free(text);
    rc = read_cpu_times(&times, &err);
    if (rc == -1) {
        mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (rc != 0) {
        mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    set_u64(&out->cpu_used, st.utime + st.stime);
    set_u64(&out->cpu_total, times.total);
    mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_OK, 0);
}

static void sample_process_disk(collector *c, raw_sample *out)
{
    char path[64];
    char *text = NULL;
    long err = 0;
    proc_pid_io io;

    snprintf(path, sizeof(path), "/proc/%lu/io", c->pid);
    if (read_all(path, &text, &err) != 0) {
        mark(c, COLLECTOR_FAM_PROC_DISK, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (proc_parse_pid_io(text, &io) != 0 || (!io.read_ok && !io.write_ok)) {
        free(text);
        mark(c, COLLECTOR_FAM_PROC_DISK, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    if (io.read_ok) {
        set_u64(&out->disk_read_bytes, io.read_bytes);
    }
    if (io.write_ok) {
        set_u64(&out->disk_write_bytes, io.write_bytes);
    }
    free(text);
    mark(c, COLLECTOR_FAM_PROC_DISK, COLLECTOR_STATUS_OK, 0);
}

static void sample_system_disk(collector *c, raw_sample *out)
{
    char *text = NULL;
    long err = 0;
    proc_diskstats disk;

    if (read_all("/proc/diskstats", &text, &err) != 0) {
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_ERROR, err);
        return;
    }
    if (proc_parse_diskstats(text, &disk) != 0 || !disk.ok) {
        free(text);
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    set_u64(&out->disk_read_bytes, disk.read_bytes);
    set_u64(&out->disk_write_bytes, disk.write_bytes);
    free(text);
    mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_OK, 0);
}

static void fill_identity(collector *c, raw_sample *out, int scope)
{
    if (scope == COLLECTOR_SCOPE_PROCESS) {
        snprintf(out->scope, sizeof(out->scope), "process");
        out->pid_ok = 1;
        out->pid = c->pid;
        snprintf(out->process_name, sizeof(out->process_name), "%s", c->process_name);
        return;
    }
    snprintf(out->scope, sizeof(out->scope), "system");
}

int collector_open(collector **out, unsigned long pid, const char *process_name)
{
    collector *c;

    if (out == NULL) {
        return -1;
    }
    *out = NULL;
    c = calloc(1, sizeof(*c));
    if (c == NULL) {
        return -1;
    }
    c->pid = pid;
    c->have_pid = pid != 0 ? 1 : 0;
    if (process_name != NULL && process_name[0] != '\0') {
        snprintf(c->process_name, sizeof(c->process_name), "%s", process_name);
    } else if (c->have_pid) {
        process_lookup_name(pid, c->process_name, sizeof(c->process_name));
    }
    collector_family_setup(c->families, k_apis);
    *out = c;
    return 0;
}

int collector_sample(collector *c, int scope, raw_sample *out)
{
    if (c == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (scope == COLLECTOR_SCOPE_SYSTEM) {
        fill_identity(c, out, scope);
        sample_system_memory(c, out);
        sample_system_cpu(c, out);
        sample_interfaces(c, out);
        sample_tcp_system(c, out);
        sample_system_disk(c, out);
        return 0;
    }
    if (scope == COLLECTOR_SCOPE_PROCESS) {
        if (!c->have_pid) {
            return -1;
        }
        fill_identity(c, out, scope);
        sample_process_memory(c, out);
        sample_process_cpu(c, out);
        sample_process_disk(c, out);
        sample_tcp_process(c, out);
        return 0;
    }
    return -1;
}

void collector_close(collector *c)
{
    free(c);
}

void collector_families(const collector *c, collector_family out[COLLECTOR_FAM_COUNT])
{
    int i;

    if (c == NULL || out == NULL) {
        return;
    }
    for (i = 0; i < COLLECTOR_FAM_COUNT; i++) {
        out[i] = c->families[i];
    }
}
