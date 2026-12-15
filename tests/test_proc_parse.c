#include "assert_harness.h"
#include "proc_parse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *read_file(const char *path)
{
    FILE *fp;
    long n;
    char *buf;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    n = ftell(fp);
    if (n < 0) {
        fclose(fp);
        return NULL;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    buf = malloc((size_t)n + 1);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    if (fread(buf, 1, (size_t)n, fp) != (size_t)n) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    buf[n] = '\0';
    fclose(fp);
    return buf;
}

static char *join_path(const char *dir, const char *name)
{
    size_t n;
    char *path;

    n = strlen(dir) + 1 + strlen(name) + 1;
    path = malloc(n);
    if (path == NULL) {
        return NULL;
    }
    snprintf(path, n, "%s/%s", dir, name);
    return path;
}

static int load(const char *dir, const char *name, char **text)
{
    char *path = join_path(dir, name);

    if (path == NULL) {
        return -1;
    }
    *text = read_file(path);
    free(path);
    return *text != NULL ? 0 : -1;
}

static int has_inode(const proc_tcp_info *info, uint64_t inode)
{
    size_t i;

    for (i = 0; i < info->inode_n; i++) {
        if (info->inodes[i] == inode) {
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    char *text = NULL;
    proc_meminfo mem;
    proc_cpu_times cpu;
    proc_net_totals net;
    proc_pid_stat st;
    proc_pid_status status;
    proc_pid_io io;
    proc_tcp_info tcp;
    proc_diskstats disk;
    uint64_t used = 0;
    double pct = 0;
    const char *dir;

    if (argc < 2 || argv[1] == NULL || argv[1][0] == '\0') {
        fprintf(stderr, "usage: test_proc_parse <fixture-dir>\n");
        return 1;
    }
    dir = argv[1];

    ASSERT_EQ_INT(load(dir, "meminfo", &text), 0);
    ASSERT_EQ_INT(proc_parse_meminfo(text, &mem), 0);
    ASSERT_EQ_INT(mem.total_ok, 1);
    ASSERT_TRUE(mem.total_kb == 16384000ULL);
    ASSERT_EQ_INT(mem.available_ok, 1);
    ASSERT_TRUE(mem.available_kb == 8192000ULL);
    ASSERT_EQ_INT(mem.committed_ok, 1);
    ASSERT_TRUE(mem.committed_kb == 12000000ULL);
    ASSERT_EQ_INT(proc_meminfo_used_kb(&mem, &used), 0);
    ASSERT_TRUE(used == 8192000ULL);
    ASSERT_EQ_INT(mem_used_percent(mem.total_kb, mem.available_kb, &pct), 0);
    ASSERT_TRUE(pct > 49.999 && pct < 50.001);
    ASSERT_EQ_INT(mem_used_percent(1000, 1, &pct), 0);
    ASSERT_TRUE(pct > 99.89 && pct < 99.91);
    ASSERT_EQ_INT(mem_used_percent(0, 0, &pct), -1);
    ASSERT_EQ_INT(mem_used_percent(10, 11, &pct), -1);
    free(text);

    ASSERT_EQ_INT(proc_parse_meminfo(
                      "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 50 kB\n", &mem),
                  0);
    ASSERT_EQ_INT(mem.available_ok, 0);
    ASSERT_EQ_INT(proc_meminfo_used_kb(&mem, &used), 0);
    ASSERT_TRUE(used == 800ULL);

    ASSERT_EQ_INT(load(dir, "stat", &text), 0);
    ASSERT_EQ_INT(proc_parse_stat_cpu(text, &cpu), 0);
    ASSERT_EQ_INT(cpu.ok, 1);
    ASSERT_TRUE(cpu.user == 1000ULL);
    ASSERT_TRUE(cpu.idle == 4000ULL);
    ASSERT_TRUE(cpu.iowait == 500ULL);
    ASSERT_TRUE(cpu.total == 6350ULL);
    ASSERT_TRUE(cpu.idle_all == 4500ULL);
    ASSERT_TRUE(cpu.busy == 1850ULL);
    free(text);

    ASSERT_EQ_INT(load(dir, "net_dev", &text), 0);
    ASSERT_EQ_INT(proc_parse_net_dev(text, &net), 0);
    ASSERT_EQ_INT(net.ok, 1);
    ASSERT_TRUE(net.rx_bytes == 6500ULL);
    ASSERT_TRUE(net.rx_packets == 65ULL);
    ASSERT_TRUE(net.rx_errors == 1ULL);
    ASSERT_TRUE(net.rx_drops == 3ULL);
    ASSERT_TRUE(net.tx_bytes == 10500ULL);
    ASSERT_TRUE(net.tx_packets == 105ULL);
    ASSERT_TRUE(net.tx_errors == 3ULL);
    ASSERT_TRUE(net.tx_drops == 4ULL);
    free(text);

    ASSERT_EQ_INT(load(dir, "pid_stat", &text), 0);
    ASSERT_EQ_INT(proc_parse_pid_stat(text, &st), 0);
    ASSERT_EQ_INT(st.ok, 1);
    ASSERT_STREQ(st.comm, "fixture-proc");
    ASSERT_TRUE(st.utime == 100ULL);
    ASSERT_TRUE(st.stime == 50ULL);
    ASSERT_EQ_INT(st.rss_ok, 1);
    ASSERT_TRUE(st.rss_pages == 200ULL);
    free(text);

    ASSERT_EQ_INT(load(dir, "pid_status", &text), 0);
    ASSERT_EQ_INT(proc_parse_pid_status(text, &status), 0);
    ASSERT_EQ_INT(status.rss_ok, 1);
    ASSERT_TRUE(status.vm_rss_kb == 12345ULL);
    ASSERT_EQ_INT(status.size_ok, 1);
    ASSERT_TRUE(status.vm_size_kb == 964508ULL);
    free(text);

    ASSERT_EQ_INT(load(dir, "pid_io", &text), 0);
    ASSERT_EQ_INT(proc_parse_pid_io(text, &io), 0);
    ASSERT_EQ_INT(io.read_ok, 1);
    ASSERT_TRUE(io.read_bytes == 4096ULL);
    ASSERT_EQ_INT(io.write_ok, 1);
    ASSERT_TRUE(io.write_bytes == 8192ULL);
    free(text);

    ASSERT_EQ_INT(load(dir, "net_tcp", &text), 0);
    memset(&tcp, 0, sizeof(tcp));
    ASSERT_EQ_INT(proc_parse_net_tcp(text, &tcp), 0);
    ASSERT_EQ_INT(tcp.ok, 1);
    ASSERT_TRUE(tcp.established == 2ULL);
    ASSERT_EQ_INT((int)tcp.inode_n, 2);
    ASSERT_TRUE(has_inode(&tcp, 200));
    ASSERT_TRUE(has_inode(&tcp, 300));
    ASSERT_TRUE(!has_inode(&tcp, 100));
    proc_tcp_info_free(&tcp);
    free(text);

    memset(&tcp, 0, sizeof(tcp));
    ASSERT_EQ_INT(proc_parse_net_tcp(
                      "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
                      &tcp),
                  0);
    ASSERT_EQ_INT(tcp.ok, 1);
    ASSERT_TRUE(tcp.established == 0ULL);
    proc_tcp_info_free(&tcp);

    memset(&tcp, 0, sizeof(tcp));
    ASSERT_EQ_INT(proc_parse_net_tcp("", &tcp), 0);
    ASSERT_EQ_INT(tcp.ok, 0);
    proc_tcp_info_free(&tcp);

    ASSERT_EQ_INT(load(dir, "diskstats", &text), 0);
    ASSERT_EQ_INT(proc_parse_diskstats(text, &disk), 0);
    ASSERT_EQ_INT(disk.ok, 1);
    ASSERT_TRUE(disk.read_bytes == 2100ULL * 512ULL);
    ASSERT_TRUE(disk.write_bytes == 840ULL * 512ULL);
    free(text);
    ASSERT_EQ_INT(proc_parse_diskstats("", &disk), 0);
    ASSERT_EQ_INT(disk.ok, 0);
    ASSERT_EQ_INT(proc_parse_diskstats(NULL, &disk), -1);

    if (g_assert_fails != 0) {
        fprintf(stderr, "proc_parse failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("proc_parse: fixture files parsed without reading live /proc\n");
    return 0;
}
