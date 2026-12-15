#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <pdh.h>
#include <pdhmsg.h>

#include "collector.h"
#include "proc_parse.h"
#include "process_match.h"

#include <stdlib.h>
#include <string.h>

struct collector {
    unsigned long pid;
    int have_pid;
    char process_name[260];
    HANDLE process;
    PDH_HQUERY pdh_query;
    PDH_HCOUNTER pdh_read;
    PDH_HCOUNTER pdh_write;
    int pdh_ready;
    int pdh_primed;
    collector_family families[COLLECTOR_FAM_COUNT];
    int logged[COLLECTOR_FAM_COUNT];
};

static const char *const k_apis[COLLECTOR_FAM_COUNT] = {
    "GlobalMemoryStatusEx",
    "GetSystemTimes",
    "GetProcessMemoryInfo",
    "GetProcessTimes",
    "GetIfTable2",
    "GetIfTable2",
    "GetIfTable2",
    "GetExtendedTcpTable",
    "GetExtendedTcpTable",
    "PDH \\PhysicalDisk(_Total)\\Disk Read Bytes/sec and Disk Write Bytes/sec",
    "GetProcessIoCounters"};

static void set_u64(metric_u64 *m, uint64_t value)
{
    m->ok = 1;
    m->value = value;
}

static uint64_t filetime_u64(const FILETIME *ft)
{
    ULARGE_INTEGER u;

    u.LowPart = ft->dwLowDateTime;
    u.HighPart = ft->dwHighDateTime;
    return (uint64_t)u.QuadPart;
}

static void mark(collector *c, int id, int status, long err)
{
    collector_family_mark(c->families, c->logged, id, status, err);
}

static int ensure_process(collector *c)
{
    if (!c->have_pid) {
        return -1;
    }
    if (c->process != NULL) {
        return 0;
    }
    c->process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, (DWORD)c->pid);
    if (c->process == NULL) {
        c->process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE,
                                 (DWORD)c->pid);
    }
    if (c->process == NULL) {
        return -1;
    }
    return 0;
}

static void sample_system_memory(collector *c, raw_sample *out)
{
    MEMORYSTATUSEX ms;

    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (!GlobalMemoryStatusEx(&ms)) {
        mark(c, COLLECTOR_FAM_SYS_MEM, COLLECTOR_STATUS_ERROR, (long)GetLastError());
        return;
    }
    if (ms.ullTotalPhys == 0 || ms.ullAvailPhys > ms.ullTotalPhys) {
        mark(c, COLLECTOR_FAM_SYS_MEM, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    set_u64(&out->mem_total_bytes, (uint64_t)ms.ullTotalPhys);
    set_u64(&out->mem_rss_bytes, (uint64_t)(ms.ullTotalPhys - ms.ullAvailPhys));
    if (ms.ullTotalPageFile >= ms.ullAvailPageFile) {
        set_u64(&out->mem_vms_bytes, (uint64_t)(ms.ullTotalPageFile - ms.ullAvailPageFile));
    }
    out->mem_percent.ok = 1;
    if (mem_used_percent((uint64_t)ms.ullTotalPhys, (uint64_t)ms.ullAvailPhys,
                         &out->mem_percent.value) != 0) {
        out->mem_percent.ok = 0;
        out->mem_percent.value = 0;
    }
    mark(c, COLLECTOR_FAM_SYS_MEM, COLLECTOR_STATUS_OK, 0);
}

static void sample_system_cpu(collector *c, raw_sample *out)
{
    FILETIME idle_ft;
    FILETIME kernel_ft;
    FILETIME user_ft;
    uint64_t idle;
    uint64_t kernel;
    uint64_t user;
    uint64_t total;

    /* Kernel time includes idle time. */
    if (!GetSystemTimes(&idle_ft, &kernel_ft, &user_ft)) {
        mark(c, COLLECTOR_FAM_SYS_CPU, COLLECTOR_STATUS_ERROR, (long)GetLastError());
        return;
    }
    idle = filetime_u64(&idle_ft);
    kernel = filetime_u64(&kernel_ft);
    user = filetime_u64(&user_ft);
    total = kernel + user;
    if (idle > total) {
        mark(c, COLLECTOR_FAM_SYS_CPU, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    set_u64(&out->cpu_used, total - idle);
    set_u64(&out->cpu_total, total);
    mark(c, COLLECTOR_FAM_SYS_CPU, COLLECTOR_STATUS_OK, 0);
}

static void sample_interfaces(collector *c, raw_sample *out)
{
    PMIB_IF_TABLE2 table = NULL;
    DWORD rc;
    ULONG i;
    uint64_t rx_b = 0;
    uint64_t tx_b = 0;
    uint64_t rx_p = 0;
    uint64_t tx_p = 0;
    uint64_t rx_e = 0;
    uint64_t tx_e = 0;
    uint64_t rx_d = 0;
    uint64_t tx_d = 0;

    rc = GetIfTable2(&table);
    if (rc != NO_ERROR || table == NULL) {
        mark(c, COLLECTOR_FAM_IF_BYTES, COLLECTOR_STATUS_ERROR, (long)rc);
        mark(c, COLLECTOR_FAM_IF_ERRORS, COLLECTOR_STATUS_ERROR, (long)rc);
        mark(c, COLLECTOR_FAM_IF_DROPS, COLLECTOR_STATUS_ERROR, (long)rc);
        return;
    }
    for (i = 0; i < table->NumEntries; i++) {
        MIB_IF_ROW2 *row = &table->Table[i];

        if (row->Type == IF_TYPE_SOFTWARE_LOOPBACK) {
            continue;
        }
        rx_b += (uint64_t)row->InOctets;
        tx_b += (uint64_t)row->OutOctets;
        rx_p += (uint64_t)row->InUcastPkts + (uint64_t)row->InNUcastPkts;
        tx_p += (uint64_t)row->OutUcastPkts + (uint64_t)row->OutNUcastPkts;
        rx_e += (uint64_t)row->InErrors;
        tx_e += (uint64_t)row->OutErrors;
        rx_d += (uint64_t)row->InDiscards;
        tx_d += (uint64_t)row->OutDiscards;
    }
    FreeMibTable(table);
    set_u64(&out->net_rx_bytes, rx_b);
    set_u64(&out->net_tx_bytes, tx_b);
    set_u64(&out->net_rx_packets, rx_p);
    set_u64(&out->net_tx_packets, tx_p);
    set_u64(&out->net_rx_errors, rx_e);
    set_u64(&out->net_tx_errors, tx_e);
    set_u64(&out->net_rx_drops, rx_d);
    set_u64(&out->net_tx_drops, tx_d);
    mark(c, COLLECTOR_FAM_IF_BYTES, COLLECTOR_STATUS_OK, 0);
    mark(c, COLLECTOR_FAM_IF_ERRORS, COLLECTOR_STATUS_OK, 0);
    mark(c, COLLECTOR_FAM_IF_DROPS, COLLECTOR_STATUS_OK, 0);
}

static int tally_tcp(void *buf, int family, unsigned long pid, int have_pid,
                     uint64_t *estab, uint64_t *owned)
{
    DWORD i;

    if (family == AF_INET) {
        MIB_TCPTABLE_OWNER_PID *table = (MIB_TCPTABLE_OWNER_PID *)buf;

        for (i = 0; i < table->dwNumEntries; i++) {
            if (table->table[i].dwState != MIB_TCP_STATE_ESTAB) {
                continue;
            }
            (*estab)++;
            if (have_pid && (unsigned long)table->table[i].dwOwningPid == pid) {
                (*owned)++;
            }
        }
        return 0;
    }
    if (family == AF_INET6) {
        MIB_TCP6TABLE_OWNER_PID *table = (MIB_TCP6TABLE_OWNER_PID *)buf;

        for (i = 0; i < table->dwNumEntries; i++) {
            if (table->table[i].dwState != MIB_TCP_STATE_ESTAB) {
                continue;
            }
            (*estab)++;
            if (have_pid && (unsigned long)table->table[i].dwOwningPid == pid) {
                (*owned)++;
            }
        }
        return 0;
    }
    return -1;
}

static int query_owner_tcp(int family, unsigned long pid, int have_pid,
                           uint64_t *estab, uint64_t *owned, long *err)
{
    int attempt;

    *err = 0;
    for (attempt = 0; attempt < 3; attempt++) {
        DWORD sz = 0;
        DWORD rc;
        void *buf;

        rc = GetExtendedTcpTable(NULL, &sz, FALSE, (ULONG)family, TCP_TABLE_OWNER_PID_ALL, 0);
        if (rc != ERROR_INSUFFICIENT_BUFFER) {
            if (rc == NO_ERROR) {
                return 0;
            }
            *err = (long)rc;
            return -1;
        }
        if (sz == 0 || sz > 64u * 1024u * 1024u) {
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return -1;
        }
        buf = malloc(sz);
        if (buf == NULL) {
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return -1;
        }
        rc = GetExtendedTcpTable(buf, &sz, FALSE, (ULONG)family, TCP_TABLE_OWNER_PID_ALL, 0);
        if (rc == NO_ERROR) {
            tally_tcp(buf, family, pid, have_pid, estab, owned);
            free(buf);
            return 0;
        }
        free(buf);
        if (rc != ERROR_INSUFFICIENT_BUFFER) {
            *err = (long)rc;
            return -1;
        }
    }
    *err = ERROR_INSUFFICIENT_BUFFER;
    return -1;
}

static int query_basic_tcp(uint64_t *estab, long *err)
{
    ULONG sz = 0;
    DWORD rc;
    MIB_TCPTABLE *table;
    DWORD i;
    int attempt;

    *err = 0;
    for (attempt = 0; attempt < 3; attempt++) {
        sz = 0;
        rc = GetTcpTable(NULL, &sz, FALSE);
        if (rc != ERROR_INSUFFICIENT_BUFFER) {
            if (rc == NO_ERROR) {
                return 0;
            }
            *err = (long)rc;
            return -1;
        }
        if (sz == 0 || sz > 64u * 1024u * 1024u) {
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return -1;
        }
        table = malloc(sz);
        if (table == NULL) {
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return -1;
        }
        rc = GetTcpTable(table, &sz, FALSE);
        if (rc == NO_ERROR) {
            for (i = 0; i < table->dwNumEntries; i++) {
                if (table->table[i].dwState == MIB_TCP_STATE_ESTAB) {
                    (*estab)++;
                }
            }
            free(table);
            return 0;
        }
        free(table);
        if (rc != ERROR_INSUFFICIENT_BUFFER) {
            *err = (long)rc;
            return -1;
        }
    }
    *err = ERROR_INSUFFICIENT_BUFFER;
    return -1;
}

static void sample_tcp(collector *c, raw_sample *out, int want_owner)
{
    uint64_t estab = 0;
    uint64_t owned = 0;
    long err4 = 0;
    long err6 = 0;
    int ok4;
    int ok6;
    int family = want_owner ? COLLECTOR_FAM_PROC_TCP : COLLECTOR_FAM_TCP;

    ok4 = query_owner_tcp(AF_INET, c->pid, c->have_pid, &estab, &owned, &err4);
    ok6 = query_owner_tcp(AF_INET6, c->pid, c->have_pid, &estab, &owned, &err6);
    if (ok4 == 0 || ok6 == 0) {
        if (want_owner) {
            if (!c->have_pid) {
                mark(c, family, COLLECTOR_STATUS_BLANK, 0);
                return;
            }
            set_u64(&out->tcp_established, owned);
            mark(c, family, COLLECTOR_STATUS_OK, 0);
            return;
        }
        set_u64(&out->tcp_established, estab);
        mark(c, family, COLLECTOR_STATUS_OK, 0);
        return;
    }
    if (!want_owner) {
        estab = 0;
        if (query_basic_tcp(&estab, &err4) == 0) {
            set_u64(&out->tcp_established, estab);
            c->families[COLLECTOR_FAM_TCP].api = "GetTcpTable";
            mark(c, COLLECTOR_FAM_TCP, COLLECTOR_STATUS_OK, 0);
            return;
        }
    }
    mark(c, family, COLLECTOR_STATUS_ERROR, err4 != 0 ? err4 : err6);
}

static void mark_open_failure(collector *c, int id)
{
    DWORD err = GetLastError();

    c->families[id].api = "OpenProcess";
    mark(c, id, COLLECTOR_STATUS_ERROR, (long)err);
}

static void sample_process_memory(collector *c, raw_sample *out)
{
    PROCESS_MEMORY_COUNTERS pmc;
    MEMORYSTATUSEX ms;

    if (ensure_process(c) != 0) {
        mark_open_failure(c, COLLECTOR_FAM_PROC_MEM);
        return;
    }
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (!GetProcessMemoryInfo(c->process, &pmc, sizeof(pmc))) {
        mark(c, COLLECTOR_FAM_PROC_MEM, COLLECTOR_STATUS_ERROR, (long)GetLastError());
        return;
    }
    set_u64(&out->mem_rss_bytes, (uint64_t)pmc.WorkingSetSize);
    set_u64(&out->mem_vms_bytes, (uint64_t)pmc.PagefileUsage);
    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys > 0) {
        out->mem_percent.ok = 1;
        out->mem_percent.value = 100.0 * (double)pmc.WorkingSetSize / (double)ms.ullTotalPhys;
    }
    mark(c, COLLECTOR_FAM_PROC_MEM, COLLECTOR_STATUS_OK, 0);
}

static void sample_process_cpu(collector *c, raw_sample *out)
{
    FILETIME create_ft;
    FILETIME exit_ft;
    FILETIME kernel_ft;
    FILETIME user_ft;
    FILETIME idle_ft;
    FILETIME sys_kernel_ft;
    FILETIME sys_user_ft;
    uint64_t proc;
    uint64_t total;

    if (ensure_process(c) != 0) {
        mark_open_failure(c, COLLECTOR_FAM_PROC_CPU);
        return;
    }
    if (!GetProcessTimes(c->process, &create_ft, &exit_ft, &kernel_ft, &user_ft)) {
        mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_ERROR, (long)GetLastError());
        return;
    }
    if (!GetSystemTimes(&idle_ft, &sys_kernel_ft, &sys_user_ft)) {
        mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_ERROR, (long)GetLastError());
        return;
    }
    proc = filetime_u64(&kernel_ft) + filetime_u64(&user_ft);
    total = filetime_u64(&sys_kernel_ft) + filetime_u64(&sys_user_ft);
    set_u64(&out->cpu_used, proc);
    set_u64(&out->cpu_total, total);
    mark(c, COLLECTOR_FAM_PROC_CPU, COLLECTOR_STATUS_OK, 0);
}

static void sample_process_disk(collector *c, raw_sample *out)
{
    IO_COUNTERS io;

    if (ensure_process(c) != 0) {
        mark_open_failure(c, COLLECTOR_FAM_PROC_DISK);
        return;
    }
    if (!GetProcessIoCounters(c->process, &io)) {
        mark(c, COLLECTOR_FAM_PROC_DISK, COLLECTOR_STATUS_ERROR, (long)GetLastError());
        return;
    }
    set_u64(&out->disk_read_bytes, (uint64_t)io.ReadTransferCount);
    set_u64(&out->disk_write_bytes, (uint64_t)io.WriteTransferCount);
    mark(c, COLLECTOR_FAM_PROC_DISK, COLLECTOR_STATUS_OK, 0);
}

static int pdh_rate_ok(PDH_STATUS st, const PDH_FMT_COUNTERVALUE *v)
{
    if (v == NULL) {
        return 0;
    }
    if (st != ERROR_SUCCESS && st != PDH_CSTATUS_NEW_DATA) {
        return 0;
    }
    if (v->CStatus != PDH_CSTATUS_VALID_DATA && v->CStatus != PDH_CSTATUS_NEW_DATA) {
        return 0;
    }
    if (v->doubleValue < 0.0) {
        return 0;
    }
    return 1;
}

static void note_pdh_error(collector *c, long err)
{
    if (c->logged[COLLECTOR_FAM_SYS_DISK]) {
        return;
    }
    fprintf(stderr, "metrics: %s via %s failed: error %ld\n",
            c->families[COLLECTOR_FAM_SYS_DISK].name,
            c->families[COLLECTOR_FAM_SYS_DISK].api != NULL ? c->families[COLLECTOR_FAM_SYS_DISK].api
                                                           : "?",
            err);
    c->logged[COLLECTOR_FAM_SYS_DISK] = 1;
}

static int ensure_pdh(collector *c)
{
    PDH_STATUS st;

    if (c->pdh_ready) {
        return 0;
    }
    st = PdhOpenQueryW(NULL, 0, &c->pdh_query);
    if (st != ERROR_SUCCESS) {
        c->pdh_query = NULL;
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_ERROR, (long)st);
        return -1;
    }
    st = PdhAddEnglishCounterW(c->pdh_query, L"\\PhysicalDisk(_Total)\\Disk Read Bytes/sec", 0,
                               &c->pdh_read);
    if (st != ERROR_SUCCESS) {
        PdhCloseQuery(c->pdh_query);
        c->pdh_query = NULL;
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_ERROR, (long)st);
        return -1;
    }
    st = PdhAddEnglishCounterW(c->pdh_query, L"\\PhysicalDisk(_Total)\\Disk Write Bytes/sec", 0,
                               &c->pdh_write);
    if (st != ERROR_SUCCESS) {
        PdhCloseQuery(c->pdh_query);
        c->pdh_query = NULL;
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_ERROR, (long)st);
        return -1;
    }
    c->pdh_ready = 1;
    return 0;
}

static void sample_system_disk(collector *c, raw_sample *out)
{
    PDH_STATUS st;
    PDH_STATUS read_st;
    PDH_STATUS write_st;
    PDH_FMT_COUNTERVALUE rd;
    PDH_FMT_COUNTERVALUE wr;
    int read_ok;
    int write_ok;

    if (ensure_pdh(c) != 0) {
        return;
    }
    st = PdhCollectQueryData(c->pdh_query);
    if (st != ERROR_SUCCESS) {
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_ERROR, (long)st);
        return;
    }
    /* The first collect only establishes the rate baseline. */
    if (!c->pdh_primed) {
        c->pdh_primed = 1;
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_BLANK, 0);
        return;
    }
    memset(&rd, 0, sizeof(rd));
    memset(&wr, 0, sizeof(wr));
    read_st = PdhGetFormattedCounterValue(c->pdh_read, PDH_FMT_DOUBLE, NULL, &rd);
    write_st = PdhGetFormattedCounterValue(c->pdh_write, PDH_FMT_DOUBLE, NULL, &wr);
    read_ok = pdh_rate_ok(read_st, &rd);
    write_ok = pdh_rate_ok(write_st, &wr);
    if (read_ok) {
        out->disk_read_rate.ok = 1;
        out->disk_read_rate.value = rd.doubleValue;
    }
    if (write_ok) {
        out->disk_write_rate.ok = 1;
        out->disk_write_rate.value = wr.doubleValue;
    }
    if (read_ok || write_ok) {
        if (!read_ok) {
            note_pdh_error(c, (long)read_st);
        } else if (!write_ok) {
            note_pdh_error(c, (long)write_st);
        }
        mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_OK, 0);
        return;
    }
    mark(c, COLLECTOR_FAM_SYS_DISK, COLLECTOR_STATUS_ERROR,
         (long)(read_st != ERROR_SUCCESS ? read_st : write_st));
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
        sample_tcp(c, out, 0);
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
        sample_tcp(c, out, 1);
        return 0;
    }
    return -1;
}

void collector_close(collector *c)
{
    if (c == NULL) {
        return;
    }
    if (c->process != NULL) {
        CloseHandle(c->process);
    }
    if (c->pdh_query != NULL) {
        PdhCloseQuery(c->pdh_query);
    }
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
