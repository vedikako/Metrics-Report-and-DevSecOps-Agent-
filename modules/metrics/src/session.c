#include "metrics.h"

#include "analyze.h"
#include "collector.h"
#include "collector_replay.h"
#include "csv_store.h"
#include "meta_units.h"
#include "os_util.h"
#include "process_match.h"
#include "rate.h"

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

static int g_inited;
static int g_running;
static int g_interval_ms;
static int g_have_pid;
static unsigned long g_pid;
static char g_process_name[260];
static char g_session_dir[1024];
static char g_csv_path[1200];
static char g_meta_path[1200];
static char g_started_utc[40];
static char g_stopped_utc[40];
static char g_error[1024];
static collector *g_col;
static csv_store *g_csv;
static rate_bank g_sys_rates;
static rate_bank g_proc_rates;
static uint64_t g_sys_prev_ts;
static uint64_t g_proc_prev_ts;
static int g_sys_have_ts;
static int g_proc_have_ts;
static atomic_int g_run;
static atomic_uint_fast64_t g_rows;
static int g_mem_total_ok;
static uint64_t g_mem_total;

#ifdef _WIN32
static HANDLE g_thread;
#else
static pthread_t g_thread;
static int g_thread_started;
#endif

static void set_error(const char *msg)
{
    snprintf(g_error, sizeof(g_error), "%s", msg != NULL ? msg : "");
}

static void clear_error(void)
{
    g_error[0] = '\0';
}

const char *metrics_last_error(void)
{
    return g_error;
}

static int path_join(char *dst, size_t n, const char *dir, const char *leaf)
{
    int wrote;

    wrote = snprintf(dst, n, "%s/%s", dir, leaf);
    if (wrote < 0 || (size_t)wrote >= n) {
        return -1;
    }
    return 0;
}

static void json_escape(FILE *fp, const char *s)
{
    size_t i;

    if (s == NULL) {
        return;
    }
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c == '\\' || c == '"') {
            fputc('\\', fp);
            fputc((int)c, fp);
        } else if (c == '\n') {
            fputs("\\n", fp);
        } else if (c < 0x20) {
            fprintf(fp, "\\u%04x", c);
        } else {
            fputc((int)c, fp);
        }
    }
}

static int write_meta(unsigned long long rows)
{
    FILE *fp;

    fp = fopen(g_meta_path, "wb");
    if (fp == NULL) {
        return -1;
    }
    fputs("{\n", fp);
    fputs("  \"started_utc\": \"", fp);
    json_escape(fp, g_started_utc);
    fputs("\",\n", fp);
    fputs("  \"stopped_utc\": \"", fp);
    json_escape(fp, g_stopped_utc);
    fputs("\",\n", fp);
    fprintf(fp, "  \"interval_ms\": %d,\n", g_interval_ms);
    if (g_have_pid) {
        fprintf(fp, "  \"pid\": %lu,\n", g_pid);
    } else {
        fputs("  \"pid\": null,\n", fp);
    }
    fputs("  \"process_name\": \"", fp);
    json_escape(fp, g_process_name);
    fputs("\",\n", fp);
#ifdef _WIN32
    fputs("  \"platform\": \"windows\",\n", fp);
#else
    fputs("  \"platform\": \"linux\",\n", fp);
#endif
    if (g_mem_total_ok) {
        fprintf(fp, "  \"mem_total_bytes\": %" PRIu64 ",\n", g_mem_total);
    } else {
        fputs("  \"mem_total_bytes\": null,\n", fp);
    }
    fputs("  \"units\": ", fp);
    if (meta_write_units_object(fp) != 0) {
        fclose(fp);
        return -1;
    }
    fputs(",\n", fp);
    fprintf(fp, "  \"rows\": %llu\n", (unsigned long long)rows);
    fputs("}\n", fp);
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

static void session_loop(void)
{
    uint64_t next = os_mono_ms();

    while (atomic_load(&g_run)) {
        uint64_t ts = os_now_ms();
        raw_sample raw;
        stored_sample stored;
        uint64_t dt;

        if (collector_sample(g_col, COLLECTOR_SCOPE_SYSTEM, &raw) == 0) {
            if (raw.mem_total_bytes.ok) {
                g_mem_total_ok = 1;
                g_mem_total = raw.mem_total_bytes.value;
            }
            raw.timestamp_ms = ts;
            dt = (g_sys_have_ts && ts >= g_sys_prev_ts) ? (ts - g_sys_prev_ts) : 0;
            g_sys_prev_ts = ts;
            g_sys_have_ts = 1;
            rates_apply(&g_sys_rates, &raw, dt, &stored);
            if (csv_store_append(g_csv, &stored) == 0) {
                atomic_fetch_add(&g_rows, 1);
            }
        }
        if (g_have_pid && collector_sample(g_col, COLLECTOR_SCOPE_PROCESS, &raw) == 0) {
            raw.timestamp_ms = ts;
            dt = (g_proc_have_ts && ts >= g_proc_prev_ts) ? (ts - g_proc_prev_ts) : 0;
            g_proc_prev_ts = ts;
            g_proc_have_ts = 1;
            rates_apply(&g_proc_rates, &raw, dt, &stored);
            if (csv_store_append(g_csv, &stored) == 0) {
                atomic_fetch_add(&g_rows, 1);
            }
        }

        next += (uint64_t)g_interval_ms;
        while (atomic_load(&g_run)) {
            uint64_t now = os_mono_ms();
            uint64_t remain;

            if (now >= next) {
                break;
            }
            remain = next - now;
            os_sleep_ms(remain > 50 ? 50u : (unsigned)remain);
        }
        if (os_mono_ms() > next + (uint64_t)g_interval_ms * 5ULL) {
            next = os_mono_ms();
        }
    }
}

#ifdef _WIN32
static DWORD WINAPI sample_thread(LPVOID arg)
{
    (void)arg;
    session_loop();
    return 0;
}
#else
static void *sample_thread(void *arg)
{
    (void)arg;
    session_loop();
    return NULL;
}
#endif

static void join_sampler(void)
{
#ifdef _WIN32
    if (g_thread != NULL) {
        WaitForSingleObject(g_thread, INFINITE);
        CloseHandle(g_thread);
        g_thread = NULL;
    }
#else
    if (g_thread_started) {
        pthread_join(g_thread, NULL);
        g_thread_started = 0;
    }
#endif
}

static void release_handles(void)
{
    if (g_csv != NULL) {
        csv_store_close(g_csv);
        g_csv = NULL;
    }
    if (g_col != NULL) {
        collector_close(g_col);
        g_col = NULL;
    }
}

static int resolve_name(const char *name)
{
    unsigned long pids[128];
    size_t n = 0;
    int truncated = 0;
    size_t i;
    size_t used;
    int wrote;

    if (process_find_name(name, pids, 128, &n, &truncated) != 0) {
        set_error("process list failed");
        return -1;
    }
    if (truncated || n > 1) {
        wrote = snprintf(g_error, sizeof(g_error),
                         "process name '%s' matched %s%llu processes; aborting. PIDs:", name,
                         truncated ? "at least " : "", (unsigned long long)n);
        if (wrote < 0) {
            wrote = 0;
        }
        used = (size_t)wrote;
        for (i = 0; i < n && used + 1 < sizeof(g_error); i++) {
            int extra = snprintf(g_error + used, sizeof(g_error) - used, "\n%lu", pids[i]);

            if (extra < 0 || (size_t)extra >= sizeof(g_error) - used) {
                break;
            }
            used += (size_t)extra;
        }
        return -1;
    }
    if (n == 0) {
        snprintf(g_error, sizeof(g_error), "process name '%s' was not found", name);
        return -1;
    }
    g_pid = pids[0];
    g_have_pid = 1;
    if (process_lookup_name(g_pid, g_process_name, sizeof(g_process_name)) != 0) {
        snprintf(g_process_name, sizeof(g_process_name), "%s", name);
    }
    return 0;
}

int metrics_init(const metrics_options *opt)
{
    metrics_options local;
    char stamp[40];
    int interval;

    if (g_inited) {
        set_error("session already active");
        return METRICS_ERR;
    }
    memset(&local, 0, sizeof(local));
    if (opt != NULL) {
        local = *opt;
    }
    interval = local.interval_ms;
    if (interval <= 0) {
        interval = 1000;
    } else if (interval < 100) {
        interval = 100;
    } else if (interval > 86400000) {
        interval = 86400000;
    }

    g_interval_ms = interval;
    g_have_pid = 0;
    g_pid = 0;
    g_process_name[0] = '\0';
    g_session_dir[0] = '\0';
    g_running = 0;
    g_sys_have_ts = 0;
    g_proc_have_ts = 0;
    g_mem_total_ok = 0;
    g_mem_total = 0;
    atomic_store(&g_run, 0);
    atomic_store(&g_rows, 0);
    rates_reset(&g_sys_rates);
    rates_reset(&g_proc_rates);

    if (local.pid != 0) {
        if (!process_exists(local.pid)) {
            snprintf(g_error, sizeof(g_error), "pid %lu was not found", local.pid);
            return METRICS_ERR;
        }
        g_pid = local.pid;
        g_have_pid = 1;
        if (process_lookup_name(g_pid, g_process_name, sizeof(g_process_name)) != 0) {
            if (local.process_name != NULL) {
                snprintf(g_process_name, sizeof(g_process_name), "%s", local.process_name);
            }
        }
    } else if (local.process_name != NULL && local.process_name[0] != '\0') {
        if (resolve_name(local.process_name) != 0) {
            return METRICS_ERR;
        }
    }

    os_utc_compact(g_started_utc, sizeof(g_started_utc));
    if (local.output_dir != NULL && local.output_dir[0] != '\0') {
        if (strlen(local.output_dir) >= sizeof(g_session_dir)) {
            set_error("output directory path is too long");
            return METRICS_ERR;
        }
        memcpy(g_session_dir, local.output_dir, strlen(local.output_dir) + 1);
    } else {
        os_utc_compact(stamp, sizeof(stamp));
        if (stamp[0] == '\0') {
            set_error("could not format the session timestamp");
            return METRICS_ERR;
        }
        snprintf(g_session_dir, sizeof(g_session_dir), "sessions/%s", stamp);
    }
    if (os_mkdir_p(g_session_dir) != 0) {
        set_error("could not create the session directory");
        return METRICS_ERR;
    }
    if (path_join(g_csv_path, sizeof(g_csv_path), g_session_dir, "samples.csv") != 0 ||
        path_join(g_meta_path, sizeof(g_meta_path), g_session_dir, "meta.json") != 0) {
        set_error("session path is too long");
        return METRICS_ERR;
    }
    if (csv_store_open(&g_csv, g_csv_path) != 0) {
        set_error("could not open samples.csv");
        return METRICS_ERR;
    }
    if (collector_open(&g_col, g_have_pid ? g_pid : 0, g_process_name) != 0) {
        release_handles();
        set_error("could not open the collector");
        return METRICS_ERR;
    }
    g_inited = 1;
    clear_error();
    return METRICS_OK;
}

int metrics_start(void)
{
    if (!g_inited) {
        set_error("metrics_init was not called");
        return METRICS_ERR;
    }
    if (g_running) {
        set_error("capture is already running");
        return METRICS_ERR;
    }
    atomic_store(&g_run, 1);
#ifdef _WIN32
    g_thread = CreateThread(NULL, 0, sample_thread, NULL, 0, NULL);
    if (g_thread == NULL) {
        atomic_store(&g_run, 0);
        set_error("could not start the sampler");
        return METRICS_ERR;
    }
#else
    if (pthread_create(&g_thread, NULL, sample_thread, NULL) != 0) {
        atomic_store(&g_run, 0);
        set_error("could not start the sampler");
        return METRICS_ERR;
    }
    g_thread_started = 1;
#endif
    g_running = 1;
    clear_error();
    return METRICS_OK;
}

int metrics_stop(void)
{
    stored_sample *rows = NULL;
    size_t count = 0;
    char err[1024];

    if (!g_running) {
        set_error("not running");
        return METRICS_ERR;
    }
    atomic_store(&g_run, 0);
    join_sampler();
    g_running = 0;
    os_utc_compact(g_stopped_utc, sizeof(g_stopped_utc));
    release_handles();

    if (csv_store_read(g_csv_path, &rows, &count) != 0) {
        set_error("could not read samples.csv");
        return METRICS_ERR;
    }
    atomic_store(&g_rows, (uint64_t)count);
    csv_store_rows_free(rows);
    if (write_meta(count) != 0) {
        set_error("could not write meta.json");
        return METRICS_ERR;
    }
    if (analyze_run(g_session_dir, err, sizeof(err)) != 0) {
        set_error(err[0] != '\0' ? err : "analysis failed");
        return METRICS_ERR;
    }
    clear_error();
    return METRICS_OK;
}

int metrics_analyze_session(const char *session_dir)
{
    char err[1024];

    if (session_dir == NULL || session_dir[0] == '\0') {
        set_error("session directory is required");
        return METRICS_ERR;
    }
    if (analyze_run(session_dir, err, sizeof(err)) != 0) {
        set_error(err[0] != '\0' ? err : "analysis failed");
        return METRICS_ERR;
    }
    clear_error();
    return METRICS_OK;
}

static const char *path_base(const char *path)
{
    const char *base = path;
    const char *p;

    if (path == NULL) {
        return "";
    }
    for (p = path; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            base = p + 1;
        }
    }
    return base;
}

static void format_utc_ms(char *buf, size_t n, uint64_t ms)
{
    time_t sec;
    struct tm tmv;

    if (buf == NULL || n == 0) {
        return;
    }
    buf[0] = '\0';
    sec = (time_t)(ms / 1000ULL);
#ifdef _WIN32
    if (gmtime_s(&tmv, &sec) != 0) {
        return;
    }
#else
    if (gmtime_r(&sec, &tmv) == NULL) {
        return;
    }
#endif
    strftime(buf, n, "%Y%m%dT%H%M%SZ", &tmv);
}

static int infer_interval_ms(const stored_sample *rows, size_t count)
{
    size_t i;

    for (i = 1; i < count; i++) {
        if (rows[i].timestamp_ms > rows[i - 1].timestamp_ms) {
            uint64_t dt = rows[i].timestamp_ms - rows[i - 1].timestamp_ms;

            if (dt > 0 && dt <= 86400000ULL) {
                return (int)dt;
            }
        }
    }
    return 1000;
}

static int write_replay_meta(const char *path, const char *input_file, const stored_sample *rows,
                             size_t count)
{
    FILE *fp;
    char started[40];
    char stopped[40];
    char pname[260];
    int have_pid = 0;
    unsigned long pid = 0;
    size_t i;
    int interval;

    started[0] = '\0';
    stopped[0] = '\0';
    pname[0] = '\0';
    interval = infer_interval_ms(rows, count);
    if (count > 0) {
        format_utc_ms(started, sizeof(started), rows[0].timestamp_ms);
        format_utc_ms(stopped, sizeof(stopped), rows[count - 1].timestamp_ms);
    }
    for (i = 0; i < count; i++) {
        if (rows[i].pid_ok) {
            have_pid = 1;
            pid = rows[i].pid;
            snprintf(pname, sizeof(pname), "%s", rows[i].process_name);
            break;
        }
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    fputs("{\n", fp);
    fputs("  \"source\": \"replay\",\n", fp);
    fputs("  \"input_file\": \"", fp);
    json_escape(fp, input_file);
    fputs("\",\n", fp);
    fputs("  \"started_utc\": \"", fp);
    json_escape(fp, started);
    fputs("\",\n", fp);
    fputs("  \"stopped_utc\": \"", fp);
    json_escape(fp, stopped);
    fputs("\",\n", fp);
    fprintf(fp, "  \"interval_ms\": %d,\n", interval);
    if (have_pid) {
        fprintf(fp, "  \"pid\": %lu,\n", pid);
    } else {
        fputs("  \"pid\": null,\n", fp);
    }
    fputs("  \"process_name\": \"", fp);
    json_escape(fp, pname);
    fputs("\",\n", fp);
    fputs("  \"platform\": \"replay\",\n", fp);
    fputs("  \"mem_total_bytes\": null,\n", fp);
    fputs("  \"units\": ", fp);
    if (meta_write_units_object(fp) != 0) {
        fclose(fp);
        return -1;
    }
    fputs(",\n", fp);
    fprintf(fp, "  \"rows\": %llu\n", (unsigned long long)count);
    fputs("}\n", fp);
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

int metrics_replay(const char *csv_path, const char *map_path, const char *out_dir)
{
    stored_sample *rows = NULL;
    size_t count = 0;
    csv_store *store = NULL;
    char err[1024];
    char csv_out[1200];
    char meta_out[1200];
    const char *base;
    size_t i;

    if (csv_path == NULL || csv_path[0] == '\0' || out_dir == NULL || out_dir[0] == '\0') {
        set_error("replay needs --csv and --out");
        return METRICS_ERR;
    }
    base = path_base(csv_path);
    if (base[0] == '\0') {
        set_error("replay CSV path has no file name");
        return METRICS_ERR;
    }
    err[0] = '\0';
    if (replay_read(csv_path, map_path, &rows, &count, err, sizeof(err)) != 0) {
        set_error(err[0] != '\0' ? err : "could not read the replay CSV");
        return METRICS_ERR;
    }
    if (os_mkdir_p(out_dir) != 0) {
        replay_rows_free(rows);
        set_error("could not create the session directory");
        return METRICS_ERR;
    }
    if (path_join(csv_out, sizeof(csv_out), out_dir, "samples.csv") != 0 ||
        path_join(meta_out, sizeof(meta_out), out_dir, "meta.json") != 0) {
        replay_rows_free(rows);
        set_error("session path is too long");
        return METRICS_ERR;
    }
    if (csv_store_open(&store, csv_out) != 0) {
        replay_rows_free(rows);
        set_error("could not open samples.csv");
        return METRICS_ERR;
    }
    for (i = 0; i < count; i++) {
        if (csv_store_append(store, &rows[i]) != 0) {
            csv_store_close(store);
            replay_rows_free(rows);
            set_error("could not write samples.csv");
            return METRICS_ERR;
        }
    }
    csv_store_close(store);
    if (write_replay_meta(meta_out, base, rows, count) != 0) {
        replay_rows_free(rows);
        set_error("could not write meta.json");
        return METRICS_ERR;
    }
    replay_rows_free(rows);
    if (analyze_run(out_dir, err, sizeof(err)) != 0) {
        set_error(err[0] != '\0' ? err : "analysis failed");
        return METRICS_ERR;
    }
    clear_error();
    return METRICS_OK;
}

void metrics_shutdown(void)
{
    if (g_running) {
        metrics_stop();
    }
    release_handles();
    g_inited = 0;
    g_running = 0;
}

int metrics_get_status(metrics_status *out)
{
    if (out == NULL) {
        return METRICS_ERR;
    }
    memset(out, 0, sizeof(*out));
    out->inited = g_inited;
    out->running = g_running;
    out->rows = (unsigned long long)atomic_load(&g_rows);
    out->interval_ms = g_interval_ms;
    out->pid_ok = g_have_pid;
    out->pid = g_pid;
    snprintf(out->process_name, sizeof(out->process_name), "%s", g_process_name);
    snprintf(out->session_dir, sizeof(out->session_dir), "%s", g_session_dir);
    return METRICS_OK;
}
