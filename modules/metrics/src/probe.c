#include "probe.h"

#include "collector.h"
#include "os_util.h"
#include "process_match.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define PROBE_MS 30000u

typedef struct family_agg {
    const char *name;
    const char *api;
    int saw_ok;
    int saw_error;
    long error_code;
    char last_value[160];
} family_agg;

static void consider(family_agg *agg, const collector_family *family)
{
    agg->name = family->name;
    if (family->status == COLLECTOR_STATUS_OK) {
        agg->saw_ok = 1;
        if (family->api != NULL) {
            agg->api = family->api;
        }
    } else if (family->status == COLLECTOR_STATUS_ERROR) {
        agg->saw_error = 1;
        agg->error_code = family->error_code;
        if (!agg->saw_ok && family->api != NULL) {
            agg->api = family->api;
        }
    } else if (!agg->saw_ok && !agg->saw_error && family->api != NULL) {
        agg->api = family->api;
    }
}

static void set_last(family_agg *agg, const char *text)
{
    if (text == NULL || text[0] == '\0') {
        return;
    }
    snprintf(agg->last_value, sizeof(agg->last_value), "%s", text);
}

static void note_disk(family_agg *agg, const raw_sample *raw);

static void note_sample(family_agg *aggs, int scope, const raw_sample *raw,
                        const collector_family *families)
{
    char buf[160];
    int i;

    for (i = 0; i < COLLECTOR_FAM_COUNT; i++) {
        consider(&aggs[i], &families[i]);
    }
    if (scope == COLLECTOR_SCOPE_SYSTEM) {
        if (raw->mem_rss_bytes.ok) {
            snprintf(buf, sizeof(buf), "%" PRIu64, raw->mem_rss_bytes.value);
            set_last(&aggs[COLLECTOR_FAM_SYS_MEM], buf);
        }
        if (raw->cpu_total.ok) {
            snprintf(buf, sizeof(buf), "ticks=%" PRIu64, raw->cpu_total.value);
            set_last(&aggs[COLLECTOR_FAM_SYS_CPU], buf);
        }
        if (raw->net_rx_bytes.ok || raw->net_tx_bytes.ok) {
            if (raw->net_rx_bytes.ok && raw->net_tx_bytes.ok) {
                snprintf(buf, sizeof(buf), "rx=%" PRIu64 " tx=%" PRIu64, raw->net_rx_bytes.value,
                         raw->net_tx_bytes.value);
            } else if (raw->net_rx_bytes.ok) {
                snprintf(buf, sizeof(buf), "rx=%" PRIu64, raw->net_rx_bytes.value);
            } else {
                snprintf(buf, sizeof(buf), "tx=%" PRIu64, raw->net_tx_bytes.value);
            }
            set_last(&aggs[COLLECTOR_FAM_IF_BYTES], buf);
        }
        if (raw->net_rx_errors.ok || raw->net_tx_errors.ok) {
            snprintf(buf, sizeof(buf), "rx=%" PRIu64 " tx=%" PRIu64,
                     raw->net_rx_errors.ok ? raw->net_rx_errors.value : 0,
                     raw->net_tx_errors.ok ? raw->net_tx_errors.value : 0);
            if (raw->net_rx_errors.ok && raw->net_tx_errors.ok) {
                set_last(&aggs[COLLECTOR_FAM_IF_ERRORS], buf);
            }
        }
        if (raw->net_rx_drops.ok && raw->net_tx_drops.ok) {
            snprintf(buf, sizeof(buf), "rx=%" PRIu64 " tx=%" PRIu64, raw->net_rx_drops.value,
                     raw->net_tx_drops.value);
            set_last(&aggs[COLLECTOR_FAM_IF_DROPS], buf);
        }
        if (raw->tcp_established.ok) {
            snprintf(buf, sizeof(buf), "%" PRIu64, raw->tcp_established.value);
            set_last(&aggs[COLLECTOR_FAM_TCP], buf);
        }
        note_disk(&aggs[COLLECTOR_FAM_SYS_DISK], raw);
        return;
    }
    if (raw->mem_rss_bytes.ok) {
        snprintf(buf, sizeof(buf), "%" PRIu64, raw->mem_rss_bytes.value);
        set_last(&aggs[COLLECTOR_FAM_PROC_MEM], buf);
    }
    if (raw->cpu_used.ok) {
        snprintf(buf, sizeof(buf), "ticks=%" PRIu64, raw->cpu_used.value);
        set_last(&aggs[COLLECTOR_FAM_PROC_CPU], buf);
    }
    if (raw->tcp_established.ok) {
        snprintf(buf, sizeof(buf), "%" PRIu64, raw->tcp_established.value);
        set_last(&aggs[COLLECTOR_FAM_PROC_TCP], buf);
    }
    note_disk(&aggs[COLLECTOR_FAM_PROC_DISK], raw);
}

static void note_disk(family_agg *agg, const raw_sample *raw)
{
    char buf[160];

    if (raw->disk_read_rate.ok && raw->disk_write_rate.ok) {
        snprintf(buf, sizeof(buf), "read=%.0f write=%.0f", raw->disk_read_rate.value,
                 raw->disk_write_rate.value);
        set_last(agg, buf);
        return;
    }
    if (raw->disk_read_bytes.ok && raw->disk_write_bytes.ok) {
        snprintf(buf, sizeof(buf), "read=%" PRIu64 " write=%" PRIu64, raw->disk_read_bytes.value,
                 raw->disk_write_bytes.value);
        set_last(agg, buf);
    }
}

static void result_text(const family_agg *agg, char *buf, size_t n)
{
    if (agg->saw_ok) {
        snprintf(buf, n, "ok");
    } else if (agg->saw_error) {
        snprintf(buf, n, "error %ld", agg->error_code);
    } else {
        snprintf(buf, n, "blank");
    }
}

static int write_notes(const char *path, const family_agg *aggs, unsigned long pid,
                       const char *process_name, int elevated, int samples)
{
    FILE *fp;
    int i;
    char stamp[40];
    int blocker = 0;

    if (!aggs[COLLECTOR_FAM_SYS_MEM].saw_ok || !aggs[COLLECTOR_FAM_IF_BYTES].saw_ok) {
        blocker = 1;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    os_utc_compact(stamp, sizeof(stamp));
    fputs("# Windows counter notes\n\n", fp);
    fputs("Draft generated by `metricsctl probe` from the current process token.\n", fp);
    fputs("A second elevated trial was not run. Fill that column where a non-admin result\n", fp);
    fputs("is blank or an error and you want to record whether elevation changes it.\n\n", fp);
    fprintf(fp, "- Generated: %s\n", stamp[0] != '\0' ? stamp : "unknown");
    fprintf(fp, "- Duration: about %u seconds, %d samples\n", PROBE_MS / 1000u, samples);
    fprintf(fp, "- Attached pid: %lu", pid);
    if (process_name != NULL && process_name[0] != '\0') {
        fprintf(fp, " (%s)", process_name);
    }
    fputs("\n", fp);
    if (elevated == 1) {
        fputs("- Token: elevated\n", fp);
    } else if (elevated == 0) {
        fputs("- Token: standard user (not elevated)\n", fp);
    } else {
        fputs("- Token: unknown\n", fp);
    }
    fputs("\n", fp);
    fputs("`ok` means the API returned a value, including a real zero. `blank` means the\n", fp);
    fputs("field was left empty. `error N` is the operating-system code. A blank cell is\n", fp);
    fputs("not zero traffic.\n\n", fp);
    fputs("| Family | API | Result | Last value | Elevated trial |\n", fp);
    fputs("| --- | --- | --- | --- | --- |\n", fp);
    for (i = 0; i < COLLECTOR_FAM_COUNT; i++) {
        char result[64];

        result_text(&aggs[i], result, sizeof(result));
        fprintf(fp, "| %s | %s | %s | %s | not run |\n",
                aggs[i].name != NULL ? aggs[i].name : "unknown",
                aggs[i].api != NULL ? aggs[i].api : "(none)", result,
                aggs[i].last_value[0] != '\0' ? aggs[i].last_value : "");
    }
    fputs("\n", fp);
    if (blocker) {
        fputs("BLOCKER: system memory or interface bytes did not succeed on this token.\n", fp);
        fputs("Do not start phase 2 until that is understood.\n", fp);
    } else {
        fputs("System memory and interface bytes succeeded on this token.\n", fp);
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return blocker ? 2 : 0;
}

int probe_run(void)
{
    collector *col = NULL;
    family_agg aggs[COLLECTOR_FAM_COUNT];
    unsigned long pid;
    char process_name[260];
    uint64_t start;
    uint64_t next_beat;
    int samples = 0;
    int elevated;
    int i;
    int rc;
    const char *notes = "docs/windows-counter-notes.md";

    memset(aggs, 0, sizeof(aggs));
    for (i = 0; i < COLLECTOR_FAM_COUNT; i++) {
        aggs[i].name = collector_family_name(i);
    }
    pid = os_current_pid();
    process_name[0] = '\0';
    process_lookup_name(pid, process_name, sizeof(process_name));
    elevated = os_is_elevated();
    if (os_mkdir_p("docs") != 0) {
        fprintf(stderr, "metrics: could not create docs/\n");
        return 1;
    }
    if (collector_open(&col, pid, process_name) != 0 || col == NULL) {
        fprintf(stderr, "metrics: collector_open failed\n");
        rc = write_notes(notes, aggs, pid, process_name, elevated, 0);
        if (rc < 0) {
            fprintf(stderr, "metrics: could not write %s\n", notes);
            return 1;
        }
        return 1;
    }

    fprintf(stderr, "metrics: probe sampling for %u seconds as pid %lu\n", PROBE_MS / 1000u, pid);
    start = os_mono_ms();
    next_beat = start + 5000u;
    while (os_mono_ms() - start < PROBE_MS) {
        raw_sample raw;
        collector_family families[COLLECTOR_FAM_COUNT];
        uint64_t now;
        uint64_t elapsed;

        if (collector_sample(col, COLLECTOR_SCOPE_SYSTEM, &raw) == 0) {
            collector_families(col, families);
            note_sample(aggs, COLLECTOR_SCOPE_SYSTEM, &raw, families);
        }
        if (collector_sample(col, COLLECTOR_SCOPE_PROCESS, &raw) == 0) {
            collector_families(col, families);
            note_sample(aggs, COLLECTOR_SCOPE_PROCESS, &raw, families);
        }
        samples++;
        now = os_mono_ms();
        elapsed = now - start;
        if (now >= next_beat && elapsed < PROBE_MS) {
            fprintf(stderr, "metrics: probe %u s / %u s\n", (unsigned)(elapsed / 1000u),
                    PROBE_MS / 1000u);
            next_beat = now + 5000u;
        }
        if (elapsed >= PROBE_MS) {
            break;
        }
        {
            uint64_t remain = PROBE_MS - elapsed;
            uint64_t slice = remain > 1000u ? 1000u : remain;

            os_sleep_ms((unsigned)slice);
        }
    }
    collector_close(col);

    printf("%-28s %-24s %-12s %s\n", "family", "api", "result", "last value");
    for (i = 0; i < COLLECTOR_FAM_COUNT; i++) {
        char result[64];

        result_text(&aggs[i], result, sizeof(result));
        printf("%-28s %-24s %-12s %s\n", aggs[i].name != NULL ? aggs[i].name : "unknown",
               aggs[i].api != NULL ? aggs[i].api : "(none)", result, aggs[i].last_value);
    }
    rc = write_notes(notes, aggs, pid, process_name, elevated, samples);
    if (rc < 0) {
        fprintf(stderr, "metrics: could not write %s\n", notes);
        return 1;
    }
    printf("wrote %s\n", notes);
    return rc;
}
