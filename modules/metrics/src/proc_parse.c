#include "proc_parse.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int copy_line(const char **pp, char *buf, size_t cap)
{
    const char *p;
    size_t n = 0;

    if (pp == NULL || *pp == NULL || buf == NULL || cap == 0) {
        return 0;
    }
    p = *pp;
    if (*p == '\0') {
        return 0;
    }
    while (*p != '\0' && *p != '\n' && n + 1 < cap) {
        buf[n++] = *p++;
    }
    while (*p != '\0' && *p != '\n') {
        p++;
    }
    if (*p == '\n') {
        p++;
    }
    buf[n] = '\0';
    if (n > 0 && buf[n - 1] == '\r') {
        buf[--n] = '\0';
    }
    *pp = p;
    return 1;
}

static const char *skip_ws(const char *s)
{
    while (*s == ' ' || *s == '\t') {
        s++;
    }
    return s;
}

static int key_rest(const char *line, const char *key, const char **rest)
{
    size_t k;

    line = skip_ws(line);
    k = strlen(key);
    if (strncmp(line, key, k) != 0 || line[k] != ':') {
        return 0;
    }
    *rest = line + k + 1;
    return 1;
}

static int parse_u64(const char *s, uint64_t *out)
{
    char *end;
    unsigned long long v;

    s = skip_ws(s);
    if (*s == '\0') {
        return -1;
    }
    errno = 0;
    v = strtoull(s, &end, 10);
    if (end == s || errno == ERANGE) {
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

static int next_token(const char **pp, char *buf, size_t cap)
{
    const char *p;
    size_t n = 0;

    p = skip_ws(*pp);
    if (*p == '\0') {
        *pp = p;
        return 0;
    }
    while (*p != '\0' && *p != ' ' && *p != '\t' && n + 1 < cap) {
        buf[n++] = *p++;
    }
    while (*p != '\0' && *p != ' ' && *p != '\t') {
        p++;
    }
    buf[n] = '\0';
    *pp = p;
    return 1;
}

int proc_parse_meminfo(const char *text, proc_meminfo *out)
{
    const char *p;
    char line[2048];

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    p = text;
    while (copy_line(&p, line, sizeof(line))) {
        const char *rest = NULL;
        uint64_t v = 0;

        if (key_rest(line, "MemTotal", &rest) && parse_u64(rest, &v) == 0) {
            out->total_ok = 1;
            out->total_kb = v;
        } else if (key_rest(line, "MemAvailable", &rest) && parse_u64(rest, &v) == 0) {
            out->available_ok = 1;
            out->available_kb = v;
        } else if (key_rest(line, "MemFree", &rest) && parse_u64(rest, &v) == 0) {
            out->free_ok = 1;
            out->free_kb = v;
        } else if (key_rest(line, "Buffers", &rest) && parse_u64(rest, &v) == 0) {
            out->buffers_ok = 1;
            out->buffers_kb = v;
        } else if (key_rest(line, "Cached", &rest) && parse_u64(rest, &v) == 0) {
            out->cached_ok = 1;
            out->cached_kb = v;
        } else if (key_rest(line, "Committed_AS", &rest) && parse_u64(rest, &v) == 0) {
            out->committed_ok = 1;
            out->committed_kb = v;
        }
    }
    return 0;
}

int proc_meminfo_used_kb(const proc_meminfo *info, uint64_t *used_kb)
{
    uint64_t reclaim;

    if (info == NULL || used_kb == NULL) {
        return -1;
    }
    if (info->total_ok && info->available_ok && info->total_kb >= info->available_kb) {
        *used_kb = info->total_kb - info->available_kb;
        return 0;
    }
    if (info->total_ok && info->free_ok && info->buffers_ok && info->cached_ok) {
        reclaim = info->free_kb + info->buffers_kb + info->cached_kb;
        if (info->total_kb >= reclaim) {
            *used_kb = info->total_kb - reclaim;
            return 0;
        }
    }
    return -1;
}

int mem_used_percent(uint64_t total, uint64_t available, double *percent)
{
    if (percent == NULL || total == 0 || available > total) {
        return -1;
    }
    *percent = (double)(total - available) / (double)total * 100.0;
    return 0;
}

/* Whole disks only. Partitions and virtual devices double-count physical IO. */
static int diskstats_whole_disk(const char *name)
{
    size_t n;
    size_t i;

    if (name == NULL || name[0] == '\0') {
        return 0;
    }
    if (strncmp(name, "loop", 4) == 0 || strncmp(name, "ram", 3) == 0 ||
        strncmp(name, "fd", 2) == 0 || strncmp(name, "sr", 2) == 0 ||
        strncmp(name, "dm-", 3) == 0 || strncmp(name, "md", 2) == 0) {
        return 0;
    }
    n = strlen(name);
    if (strncmp(name, "nvme", 4) == 0 || strncmp(name, "mmcblk", 6) == 0) {
        for (i = 0; i + 1 < n; i++) {
            if (name[i] == 'p' && isdigit((unsigned char)name[i + 1])) {
                return 0;
            }
        }
        return 1;
    }
    if (isdigit((unsigned char)name[n - 1])) {
        return 0;
    }
    return 1;
}

static int add_sectors(uint64_t *total, unsigned long long sectors)
{
    uint64_t bytes;

    if (sectors > (UINT64_MAX / 512ULL)) {
        return -1;
    }
    bytes = (uint64_t)sectors * 512ULL;
    if (*total > UINT64_MAX - bytes) {
        return -1;
    }
    *total += bytes;
    return 0;
}

int proc_parse_diskstats(const char *text, proc_diskstats *out)
{
    const char *p;
    char line[2048];
    int saw = 0;

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    p = text;
    while (copy_line(&p, line, sizeof(line))) {
        unsigned int major = 0;
        unsigned int minor = 0;
        char name[64];
        unsigned long long rd_ios = 0;
        unsigned long long rd_merges = 0;
        unsigned long long rd_sectors = 0;
        unsigned long long rd_ticks = 0;
        unsigned long long wr_ios = 0;
        unsigned long long wr_merges = 0;
        unsigned long long wr_sectors = 0;
        int n;

        name[0] = '\0';
        n = sscanf(line, "%u %u %63s %llu %llu %llu %llu %llu %llu %llu", &major, &minor, name,
                   &rd_ios, &rd_merges, &rd_sectors, &rd_ticks, &wr_ios, &wr_merges, &wr_sectors);
        if (n < 10 || !diskstats_whole_disk(name)) {
            continue;
        }
        if (add_sectors(&out->read_bytes, rd_sectors) != 0 ||
            add_sectors(&out->write_bytes, wr_sectors) != 0) {
            continue;
        }
        saw = 1;
    }
    out->ok = saw;
    return 0;
}

int proc_parse_stat_cpu(const char *text, proc_cpu_times *out)
{
    const char *p;
    char line[2048];

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    p = text;
    while (copy_line(&p, line, sizeof(line))) {
        unsigned long long user = 0;
        unsigned long long nice = 0;
        unsigned long long system = 0;
        unsigned long long idle = 0;
        unsigned long long iowait = 0;
        unsigned long long irq = 0;
        unsigned long long softirq = 0;
        unsigned long long steal = 0;
        int n;

        if (strncmp(line, "cpu ", 4) != 0 && strncmp(line, "cpu\t", 4) != 0) {
            continue;
        }
        n = sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &user, &nice, &system, &idle, &iowait, &irq, &softirq, &steal);
        if (n < 4) {
            return 0;
        }
        out->user = (uint64_t)user;
        out->nice = (uint64_t)nice;
        out->system = (uint64_t)system;
        out->idle = (uint64_t)idle;
        out->iowait = (uint64_t)iowait;
        out->irq = (uint64_t)irq;
        out->softirq = (uint64_t)softirq;
        out->steal = (uint64_t)steal;
        out->total = out->user + out->nice + out->system + out->idle + out->iowait +
                     out->irq + out->softirq + out->steal;
        out->idle_all = out->idle + out->iowait;
        if (out->idle_all > out->total) {
            memset(out, 0, sizeof(*out));
            return 0;
        }
        out->busy = out->total - out->idle_all;
        out->ok = 1;
        return 0;
    }
    return 0;
}

static int is_name_char(unsigned char c)
{
    return isalnum(c) || c == '_' || c == '-' || c == '.';
}

int proc_parse_net_dev(const char *text, proc_net_totals *out)
{
    const char *p;
    char line[2048];
    int any = 0;

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    p = text;
    while (copy_line(&p, line, sizeof(line))) {
        const char *s = skip_ws(line);
        const char *colon;
        char name[64];
        size_t nlen;
        unsigned long long rx_b, rx_p, rx_e, rx_d, skip_a, skip_b, skip_c, skip_d;
        unsigned long long tx_b, tx_p, tx_e, tx_d, skip_e, skip_f, skip_g, skip_h;
        int got;

        colon = strchr(s, ':');
        if (colon == NULL || colon == s) {
            continue;
        }
        nlen = (size_t)(colon - s);
        if (nlen == 0 || nlen >= sizeof(name)) {
            continue;
        }
        memcpy(name, s, nlen);
        name[nlen] = '\0';
        if (!is_name_char((unsigned char)name[0])) {
            continue;
        }
        if (strcmp(name, "lo") == 0) {
            continue;
        }
        got = sscanf(colon + 1,
                     "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                     &rx_b, &rx_p, &rx_e, &rx_d, &skip_a, &skip_b, &skip_c, &skip_d,
                     &tx_b, &tx_p, &tx_e, &tx_d, &skip_e, &skip_f, &skip_g, &skip_h);
        if (got != 16) {
            continue;
        }
        out->rx_bytes += (uint64_t)rx_b;
        out->rx_packets += (uint64_t)rx_p;
        out->rx_errors += (uint64_t)rx_e;
        out->rx_drops += (uint64_t)rx_d;
        out->tx_bytes += (uint64_t)tx_b;
        out->tx_packets += (uint64_t)tx_p;
        out->tx_errors += (uint64_t)tx_e;
        out->tx_drops += (uint64_t)tx_d;
        any = 1;
    }
    out->ok = any;
    return 0;
}

int proc_parse_pid_stat(const char *text, proc_pid_stat *out)
{
    const char *lparen;
    const char *rparen;
    const char *p;
    char tok[64];
    int idx = 0;
    int have_utime = 0;
    int have_stime = 0;
    size_t comm_n;

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    lparen = strchr(text, '(');
    rparen = strrchr(text, ')');
    if (lparen == NULL || rparen == NULL || rparen < lparen) {
        return 0;
    }
    comm_n = (size_t)(rparen - lparen - 1);
    if (comm_n >= sizeof(out->comm)) {
        comm_n = sizeof(out->comm) - 1;
    }
    memcpy(out->comm, lparen + 1, comm_n);
    out->comm[comm_n] = '\0';

    /* Fields after comm, 0-based: 11 utime, 12 stime, 21 rss. */
    p = rparen + 1;
    while (next_token(&p, tok, sizeof(tok))) {
        if (idx == 11) {
            if (parse_u64(tok, &out->utime) != 0) {
                return 0;
            }
            have_utime = 1;
        } else if (idx == 12) {
            if (parse_u64(tok, &out->stime) != 0) {
                return 0;
            }
            have_stime = 1;
        } else if (idx == 21) {
            if (parse_u64(tok, &out->rss_pages) == 0) {
                out->rss_ok = 1;
            }
        }
        idx++;
    }
    out->ok = have_utime && have_stime;
    return 0;
}

int proc_parse_pid_status(const char *text, proc_pid_status *out)
{
    const char *p;
    char line[2048];

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    p = text;
    while (copy_line(&p, line, sizeof(line))) {
        const char *rest = NULL;
        uint64_t v = 0;

        if (key_rest(line, "VmRSS", &rest) && parse_u64(rest, &v) == 0) {
            out->rss_ok = 1;
            out->vm_rss_kb = v;
        } else if (key_rest(line, "VmSize", &rest) && parse_u64(rest, &v) == 0) {
            out->size_ok = 1;
            out->vm_size_kb = v;
        }
    }
    return 0;
}

int proc_parse_pid_io(const char *text, proc_pid_io *out)
{
    const char *p;
    char line[2048];

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    p = text;
    while (copy_line(&p, line, sizeof(line))) {
        const char *rest = NULL;
        uint64_t v = 0;

        if (key_rest(line, "read_bytes", &rest) && parse_u64(rest, &v) == 0) {
            out->read_ok = 1;
            out->read_bytes = v;
        } else if (key_rest(line, "write_bytes", &rest) && parse_u64(rest, &v) == 0) {
            out->write_ok = 1;
            out->write_bytes = v;
        }
    }
    return 0;
}

static int push_inode(proc_tcp_info *info, uint64_t inode)
{
    if (info->inode_n >= 65536) {
        return 0;
    }
    if (info->inode_n == info->inode_cap) {
        size_t ncap = info->inode_cap == 0 ? 32 : info->inode_cap * 2;
        uint64_t *grown;

        if (ncap > 65536) {
            ncap = 65536;
        }
        grown = realloc(info->inodes, ncap * sizeof(*grown));
        if (grown == NULL) {
            return -1;
        }
        info->inodes = grown;
        info->inode_cap = ncap;
    }
    info->inodes[info->inode_n++] = inode;
    return 0;
}

void proc_tcp_info_free(proc_tcp_info *info)
{
    if (info == NULL) {
        return;
    }
    free(info->inodes);
    info->inodes = NULL;
    info->inode_n = 0;
    info->inode_cap = 0;
}

int proc_parse_net_tcp(const char *text, proc_tcp_info *out)
{
    const char *p;
    char line[2048];
    int saw = 0;

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (text == NULL) {
        return -1;
    }
    p = text;
    while (copy_line(&p, line, sizeof(line))) {
        const char *tp = line;
        char tok[12][64];
        int n = 0;
        uint64_t inode = 0;

        if (strstr(line, "local_address") != NULL) {
            saw = 1;
            continue;
        }
        while (n < 12 && next_token(&tp, tok[n], sizeof(tok[n]))) {
            n++;
        }
        if (n < 10) {
            continue;
        }
        saw = 1;
        if (strcmp(tok[3], "01") != 0) {
            continue;
        }
        if (parse_u64(tok[9], &inode) != 0) {
            continue;
        }
        out->established++;
        if (push_inode(out, inode) != 0) {
            proc_tcp_info_free(out);
            memset(out, 0, sizeof(*out));
            return -1;
        }
    }
    out->ok = saw;
    return 0;
}
