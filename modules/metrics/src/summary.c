#include "summary.h"

#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmp_double(const void *va, const void *vb)
{
    double a = *(const double *)va;
    double b = *(const double *)vb;

    if (a < b) {
        return -1;
    }
    if (a > b) {
        return 1;
    }
    return 0;
}

static size_t p95_index(size_t n)
{
    double rank;
    size_t idx;

    if (n == 0) {
        return 0;
    }
    rank = 0.95 * (double)n;
    idx = (size_t)rank;
    if ((double)idx + 1e-9 < rank) {
        idx++;
    }
    if (idx == 0) {
        return 0;
    }
    idx -= 1;
    if (idx >= n) {
        idx = n - 1;
    }
    return idx;
}

static int system_metric(const stored_sample *row, const char *name, double *out)
{
    if (strcmp(row->scope, "system") != 0) {
        return 0;
    }
    if (strcmp(name, "cpu_percent") == 0 && row->cpu_percent.ok) {
        *out = row->cpu_percent.value;
        return 1;
    }
    if (strcmp(name, "mem_rss_bytes") == 0 && row->mem_rss_bytes.ok) {
        *out = (double)row->mem_rss_bytes.value;
        return 1;
    }
    if (strcmp(name, "mem_percent") == 0 && row->mem_percent.ok) {
        *out = row->mem_percent.value;
        return 1;
    }
    if (strcmp(name, "net_rx_bps") == 0 && row->net_rx_bps.ok) {
        *out = row->net_rx_bps.value;
        return 1;
    }
    if (strcmp(name, "net_tx_bps") == 0 && row->net_tx_bps.ok) {
        *out = row->net_tx_bps.value;
        return 1;
    }
    if (strcmp(name, "disk_read_bps") == 0 && row->disk_read_bps.ok) {
        *out = row->disk_read_bps.value;
        return 1;
    }
    if (strcmp(name, "disk_write_bps") == 0 && row->disk_write_bps.ok) {
        *out = row->disk_write_bps.value;
        return 1;
    }
    return 0;
}

static void fill_stat(metric_stat *st, const char *name, const stored_sample *rows, size_t count)
{
    double *vals;
    size_t n = 0;
    size_t i;
    double sum = 0;

    memset(st, 0, sizeof(*st));
    snprintf(st->name, sizeof(st->name), "%s", name);
    if (count == 0 || rows == NULL) {
        return;
    }
    vals = (double *)malloc(count * sizeof(double));
    if (vals == NULL) {
        return;
    }
    for (i = 0; i < count; i++) {
        double v = 0;

        if (!system_metric(&rows[i], name, &v)) {
            continue;
        }
        vals[n++] = v;
        sum += v;
    }
    st->n = (int)n;
    if (n == 0) {
        free(vals);
        return;
    }
    st->min_v = vals[0];
    st->max_v = vals[0];
    for (i = 1; i < n; i++) {
        if (vals[i] < st->min_v) {
            st->min_v = vals[i];
        }
        if (vals[i] > st->max_v) {
            st->max_v = vals[i];
        }
    }
    st->mean = sum / (double)n;
    qsort(vals, n, sizeof(double), cmp_double);
    st->p95 = vals[p95_index(n)];
    free(vals);
}

typedef struct proc_acc {
    unsigned long pid;
    char name[260];
    double cpu_sum;
    int cpu_n;
    double rss_sum;
    int rss_n;
} proc_acc;

static void fill_top(session_summary *stats, const stored_sample *rows, size_t count)
{
    proc_acc *acc = NULL;
    size_t n = 0;
    size_t cap = 0;
    size_t i;
    int any_cpu = 0;
    double best = -1;
    size_t best_i = 0;
    int have = 0;

    stats->top_ok = 0;
    stats->top_pid = 0;
    stats->top_name[0] = '\0';
    stats->top_cpu_mean = 0;
    for (i = 0; i < count; i++) {
        size_t k;
        int found = 0;

        if (strcmp(rows[i].scope, "process") != 0 || !rows[i].pid_ok) {
            continue;
        }
        for (k = 0; k < n; k++) {
            if (acc[k].pid == rows[i].pid) {
                found = 1;
                break;
            }
        }
        if (!found) {
            if (n == cap) {
                size_t ncap = cap == 0 ? 4 : cap * 2;
                proc_acc *grown = (proc_acc *)realloc(acc, ncap * sizeof(*grown));

                if (grown == NULL) {
                    free(acc);
                    return;
                }
                acc = grown;
                cap = ncap;
            }
            memset(&acc[n], 0, sizeof(acc[n]));
            acc[n].pid = rows[i].pid;
            snprintf(acc[n].name, sizeof(acc[n].name), "%s", rows[i].process_name);
            k = n;
            n++;
        }
        if (rows[i].cpu_percent.ok) {
            acc[k].cpu_sum += rows[i].cpu_percent.value;
            acc[k].cpu_n++;
        }
        if (rows[i].mem_rss_bytes.ok) {
            acc[k].rss_sum += (double)rows[i].mem_rss_bytes.value;
            acc[k].rss_n++;
        }
        if (acc[k].name[0] == '\0' && rows[i].process_name[0] != '\0') {
            snprintf(acc[k].name, sizeof(acc[k].name), "%s", rows[i].process_name);
        }
    }
    for (i = 0; i < n; i++) {
        if (acc[i].cpu_n > 0) {
            any_cpu = 1;
            break;
        }
    }
    for (i = 0; i < n; i++) {
        double score;

        if (any_cpu) {
            if (acc[i].cpu_n == 0) {
                continue;
            }
            score = acc[i].cpu_sum / (double)acc[i].cpu_n;
        } else if (acc[i].rss_n > 0) {
            score = acc[i].rss_sum / (double)acc[i].rss_n;
        } else {
            continue;
        }
        if (!have || score > best) {
            best = score;
            best_i = i;
            have = 1;
        }
    }
    if (have) {
        stats->top_ok = 1;
        stats->top_pid = acc[best_i].pid;
        snprintf(stats->top_name, sizeof(stats->top_name), "%s", acc[best_i].name);
        if (acc[best_i].cpu_n > 0) {
            stats->top_cpu_mean = acc[best_i].cpu_sum / (double)acc[best_i].cpu_n;
        }
    }
    free(acc);
}

static void add_evidence(cJSON *ev, const anomaly_rec *rec)
{
    cJSON_AddNumberToObject(ev, "start_ms", (double)rec->evidence.start_ms);
    cJSON_AddNumberToObject(ev, "end_ms", (double)rec->evidence.end_ms);
    cJSON_AddNumberToObject(ev, "duration_ms", (double)rec->evidence.duration_ms);
    if (strcmp(rec->method, "spike") == 0) {
        cJSON_AddNumberToObject(ev, "z", rec->evidence.z);
        cJSON_AddNumberToObject(ev, "median", rec->evidence.median);
        cJSON_AddNumberToObject(ev, "scale", rec->evidence.scale);
        cJSON_AddNumberToObject(ev, "peak_value", rec->evidence.peak_value);
        cJSON_AddNumberToObject(ev, "peak_z", rec->evidence.peak_z);
    } else if (strcmp(rec->method, "leak") == 0) {
        cJSON_AddNumberToObject(ev, "slope", rec->evidence.slope);
        cJSON_AddNumberToObject(ev, "rise_ratio", rec->evidence.rise_ratio);
        cJSON_AddNumberToObject(ev, "spearman_rho", rec->evidence.spearman_rho);
        cJSON_AddNumberToObject(ev, "start", rec->evidence.start_value);
        cJSON_AddNumberToObject(ev, "end", rec->evidence.end_value);
    } else {
        cJSON_AddNumberToObject(ev, "window_sum", rec->evidence.window_sum);
        cJSON_AddNumberToObject(ev, "threshold", rec->evidence.threshold);
    }
}

static void add_anomaly_json(cJSON *arr, const anomaly_rec *rec)
{
    cJSON *obj = cJSON_CreateObject();
    cJSON *ev = cJSON_CreateObject();
    double before = 0;
    double after = 0;

    if (obj == NULL || ev == NULL) {
        cJSON_Delete(ev);
        cJSON_Delete(obj);
        return;
    }
    if (strcmp(rec->method, "spike") == 0) {
        before = rec->evidence.median;
        after = rec->evidence.peak_value;
    } else if (strcmp(rec->method, "leak") == 0) {
        before = rec->evidence.start_value;
        after = rec->evidence.end_value;
    } else {
        before = rec->evidence.threshold;
        after = rec->evidence.window_sum;
    }
    cJSON_AddStringToObject(obj, "id", rec->id);
    cJSON_AddStringToObject(obj, "method", rec->method);
    cJSON_AddStringToObject(obj, "metric", rec->metric);
    cJSON_AddStringToObject(obj, "scope", rec->scope);
    if (rec->pid_ok) {
        cJSON_AddNumberToObject(obj, "pid", (double)rec->pid);
    } else {
        cJSON_AddNullToObject(obj, "pid");
    }
    cJSON_AddNumberToObject(obj, "timestamp_ms", (double)rec->timestamp_ms);
    cJSON_AddNumberToObject(obj, "score", rec->score);
    cJSON_AddNumberToObject(obj, "before", before);
    cJSON_AddNumberToObject(obj, "after", after);
    add_evidence(ev, rec);
    cJSON_AddItemToObject(obj, "evidence", ev);
    cJSON_AddItemToArray(arr, obj);
}

static char *print_capped(cJSON *root)
{
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(root, "anomalies");
    cJSON *included = cJSON_GetObjectItemCaseSensitive(root, "anomalies_included");
    char *text = cJSON_PrintUnformatted(root);

    while (text != NULL && strlen(text) > 6144 && arr != NULL && cJSON_GetArraySize(arr) > 0) {
        int n = cJSON_GetArraySize(arr);
        cJSON *last = cJSON_GetArrayItem(arr, n - 1);

        if (last != NULL && cJSON_GetObjectItemCaseSensitive(last, "evidence") != NULL) {
            cJSON_DeleteItemFromObject(last, "evidence");
        } else {
            cJSON_DeleteItemFromArray(arr, n - 1);
        }
        if (included != NULL && arr != NULL) {
            cJSON_SetNumberValue(included, (double)cJSON_GetArraySize(arr));
        }
        cJSON_free(text);
        text = cJSON_PrintUnformatted(root);
    }
    return text;
}

static const char *k_metrics[] = {"cpu_percent", "mem_rss_bytes", "mem_percent", "net_rx_bps",
                                  "net_tx_bps",   "disk_read_bps", "disk_write_bps"};

int summary_build(const report_info *info, const stored_sample *rows, size_t count,
                  const anomaly_list *anomalies, session_summary *stats, char **json_out)
{
    cJSON *root;
    cJSON *metrics;
    cJSON *arr;
    size_t i;
    size_t limit;
    int m;

    if (stats == NULL || json_out == NULL) {
        return -1;
    }
    *json_out = NULL;
    memset(stats, 0, sizeof(*stats));
    stats->sample_count = count;
    stats->interval_ms = info != NULL ? info->interval_ms : 0;
    if (count > 0 && rows != NULL) {
        uint64_t tmin = rows[0].timestamp_ms;
        uint64_t tmax = rows[0].timestamp_ms;

        for (i = 1; i < count; i++) {
            if (rows[i].timestamp_ms < tmin) {
                tmin = rows[i].timestamp_ms;
            }
            if (rows[i].timestamp_ms > tmax) {
                tmax = rows[i].timestamp_ms;
            }
        }
        stats->duration_ms = tmax >= tmin ? tmax - tmin : 0;
    }
    stats->metric_count = (int)(sizeof(k_metrics) / sizeof(k_metrics[0]));
    for (m = 0; m < stats->metric_count; m++) {
        fill_stat(&stats->metrics[m], k_metrics[m], rows, count);
    }
    if (rows != NULL) {
        fill_top(stats, rows, count);
    }

    root = cJSON_CreateObject();
    if (root == NULL) {
        return -1;
    }
    cJSON_AddNumberToObject(root, "duration_ms", (double)stats->duration_ms);
    cJSON_AddNumberToObject(root, "sample_count", (double)stats->sample_count);
    cJSON_AddNumberToObject(root, "interval_ms", (double)stats->interval_ms);
    if (stats->top_ok) {
        cJSON *top = cJSON_AddObjectToObject(root, "top_process");

        if (top != NULL) {
            cJSON_AddNumberToObject(top, "pid", (double)stats->top_pid);
            cJSON_AddStringToObject(top, "name", stats->top_name);
            cJSON_AddNumberToObject(top, "cpu_mean", stats->top_cpu_mean);
        }
    } else {
        cJSON_AddNullToObject(root, "top_process");
    }
    metrics = cJSON_AddObjectToObject(root, "metrics");
    if (metrics == NULL) {
        cJSON_Delete(root);
        return -1;
    }
    for (m = 0; m < stats->metric_count; m++) {
        const metric_stat *st = &stats->metrics[m];
        cJSON *obj = cJSON_AddObjectToObject(metrics, st->name);

        if (obj == NULL) {
            continue;
        }
        cJSON_AddNumberToObject(obj, "n", st->n);
        if (st->n == 0) {
            cJSON_AddNullToObject(obj, "min");
            cJSON_AddNullToObject(obj, "max");
            cJSON_AddNullToObject(obj, "mean");
            cJSON_AddNullToObject(obj, "p95");
        } else {
            cJSON_AddNumberToObject(obj, "min", st->min_v);
            cJSON_AddNumberToObject(obj, "max", st->max_v);
            cJSON_AddNumberToObject(obj, "mean", st->mean);
            cJSON_AddNumberToObject(obj, "p95", st->p95);
        }
    }
    cJSON_AddNumberToObject(root, "anomaly_count", anomalies != NULL ? (double)anomalies->count : 0);
    arr = cJSON_AddArrayToObject(root, "anomalies");
    if (arr == NULL) {
        cJSON_Delete(root);
        return -1;
    }
    limit = 0;
    if (anomalies != NULL) {
        limit = anomalies->count;
        if (limit > 20) {
            limit = 20;
        }
        for (i = 0; i < limit; i++) {
            add_anomaly_json(arr, &anomalies->items[i]);
        }
    }
    cJSON_AddNumberToObject(root, "anomalies_included", (double)cJSON_GetArraySize(arr));
    *json_out = print_capped(root);
    cJSON_Delete(root);
    if (*json_out == NULL) {
        return -1;
    }
    return 0;
}

int summary_write(const char *path, const char *json)
{
    FILE *fp;

    if (path == NULL || json == NULL) {
        return -1;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    if (fputs(json, fp) == EOF || fputc('\n', fp) == EOF) {
        fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}
