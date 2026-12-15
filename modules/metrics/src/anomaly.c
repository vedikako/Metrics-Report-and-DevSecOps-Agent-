#include "anomaly.h"

#include "json_util.h"
#include "cJSON.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const double k_z_coeff = 0.6745;

static double dabs(double v)
{
    return v < 0 ? -v : v;
}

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

static double median_copy(double *scratch, const double *src, size_t n)
{
    size_t i;

    if (n == 0) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        scratch[i] = src[i];
    }
    qsort(scratch, n, sizeof(double), cmp_double);
    if ((n % 2u) == 1u) {
        return scratch[n / 2u];
    }
    return (scratch[n / 2u - 1u] + scratch[n / 2u]) * 0.5;
}

void detector_config_defaults(detector_config *cfg)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->z_threshold = 3.0;
    cfg->spike_window = 60;
    cfg->spike_min_samples = 15;
    cfg->noise_floor_net_bps = 1000000.0;
    cfg->noise_floor_disk_bps = 10000000.0;
    cfg->noise_floor_cpu_percent = 20.0;
    cfg->noise_floor_mem_percent = 3.0;
    cfg->min_scale_net_bps = 100000.0;
    cfg->min_scale_disk_bps = 100000.0;
    cfg->min_scale_cpu_percent = 2.0;
    cfg->min_scale_mem_percent = 0.5;
    cfg->merge_gap = 10;
    cfg->max_anomalies = ANOMALY_OVERALL_CAP;
    cfg->leak_min_samples = 30;
    cfg->error_burst_threshold = 20.0;
    cfg->error_burst_window_ms = 10000;
}

static int take_number(const cJSON *obj, const char *key, double *dst)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive((cJSON *)obj, key);

    if (item == NULL) {
        return 0;
    }
    if (!cJSON_IsNumber(item)) {
        return -1;
    }
    *dst = item->valuedouble;
    return 1;
}

static int apply_positive_int(const cJSON *obj, const char *key, int *dst, int min_v)
{
    double v = 0;
    int rc = take_number(obj, key, &v);

    if (rc <= 0) {
        return rc;
    }
    if (v < (double)min_v || v > 1000000000.0) {
        return -1;
    }
    *dst = (int)v;
    return 0;
}

static int apply_nonneg(const cJSON *obj, const char *key, double *dst)
{
    double v = 0;
    int rc = take_number(obj, key, &v);

    if (rc <= 0) {
        return rc;
    }
    if (v < 0) {
        return -1;
    }
    *dst = v;
    return 0;
}

static int overlay_metrics(detector_config *cfg, const cJSON *obj)
{
    double zth = 0;
    int rc;

    rc = take_number(obj, "z_threshold", &zth);
    if (rc < 0 || (rc > 0 && zth <= 0)) {
        return -1;
    }
    if (rc > 0) {
        cfg->z_threshold = zth;
    }
    if (apply_positive_int(obj, "spike_window", &cfg->spike_window, 1) < 0 ||
        apply_positive_int(obj, "spike_min_samples", &cfg->spike_min_samples, 1) < 0 ||
        apply_nonneg(obj, "noise_floor_net_bps", &cfg->noise_floor_net_bps) < 0 ||
        apply_nonneg(obj, "noise_floor_disk_bps", &cfg->noise_floor_disk_bps) < 0 ||
        apply_nonneg(obj, "noise_floor_cpu_percent", &cfg->noise_floor_cpu_percent) < 0 ||
        apply_nonneg(obj, "noise_floor_mem_percent", &cfg->noise_floor_mem_percent) < 0 ||
        apply_nonneg(obj, "min_scale_net_bps", &cfg->min_scale_net_bps) < 0 ||
        apply_nonneg(obj, "min_scale_disk_bps", &cfg->min_scale_disk_bps) < 0 ||
        apply_nonneg(obj, "min_scale_cpu_percent", &cfg->min_scale_cpu_percent) < 0 ||
        apply_nonneg(obj, "min_scale_mem_percent", &cfg->min_scale_mem_percent) < 0 ||
        apply_positive_int(obj, "merge_gap", &cfg->merge_gap, 0) < 0 ||
        apply_positive_int(obj, "max_anomalies", &cfg->max_anomalies, 1) < 0 ||
        apply_positive_int(obj, "leak_min_samples", &cfg->leak_min_samples, 1) < 0 ||
        apply_nonneg(obj, "error_burst_threshold", &cfg->error_burst_threshold) < 0 ||
        apply_positive_int(obj, "error_burst_window_ms", &cfg->error_burst_window_ms, 1) < 0) {
        return -1;
    }
    return 0;
}

static int overlay_file(detector_config *cfg, const char *path, int policy_only)
{
    FILE *probe;
    char *text;
    cJSON *root;
    int rc;

    probe = fopen(path, "rb");
    if (probe == NULL) {
        return 0;
    }
    fclose(probe);
    text = json_util_read_file(path, 65536, NULL);
    if (text == NULL) {
        return -1;
    }
    root = cJSON_Parse(text);
    free(text);
    if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return -1;
    }
    if (policy_only) {
        rc = apply_nonneg(root, "error_burst_threshold", &cfg->error_burst_threshold);
    } else {
        rc = overlay_metrics(cfg, root);
    }
    cJSON_Delete(root);
    return rc < 0 ? -1 : 0;
}

int detector_config_load(detector_config *cfg, const char *path)
{
    const char *metrics_path;

    if (cfg == NULL) {
        return -1;
    }
    detector_config_defaults(cfg);
    metrics_path = (path != NULL && path[0] != '\0') ? path : "config/metrics.json";
    if (overlay_file(cfg, metrics_path, 0) != 0) {
        return -1;
    }
    if (overlay_file(cfg, "config/policy.json", 1) != 0) {
        return -1;
    }
    return 0;
}

typedef struct point {
    uint64_t ts;
    double value;
} point;

typedef struct series_group {
    char scope[16];
    int pid_ok;
    unsigned long pid;
    size_t *idx;
    size_t n;
    size_t cap;
} series_group;

typedef struct flag_pt {
    size_t k;
    uint64_t ts;
    double value;
    double z;
    double median;
    double scale;
    double extra;
} flag_pt;

typedef struct merged_ev {
    uint64_t start_ms;
    uint64_t end_ms;
    uint64_t peak_ts;
    size_t last_k;
    double peak_value;
    double peak_z;
    double median;
    double scale;
    double extra;
} merged_ev;

static int same_group(const stored_sample *row, const series_group *g)
{
    if (strcmp(row->scope, g->scope) != 0) {
        return 0;
    }
    if (row->pid_ok != g->pid_ok) {
        return 0;
    }
    if (row->pid_ok && row->pid != g->pid) {
        return 0;
    }
    return 1;
}

static int group_add(series_group **groups, size_t *ng, size_t *cap, const stored_sample *row,
                     size_t index)
{
    size_t i;
    series_group *g;

    for (i = 0; i < *ng; i++) {
        if (same_group(row, &(*groups)[i])) {
            g = &(*groups)[i];
            if (g->n == g->cap) {
                size_t ncap = g->cap == 0 ? 16 : g->cap * 2;
                size_t *grown = (size_t *)realloc(g->idx, ncap * sizeof(size_t));

                if (grown == NULL) {
                    return -1;
                }
                g->idx = grown;
                g->cap = ncap;
            }
            g->idx[g->n++] = index;
            return 0;
        }
    }
    if (*ng == *cap) {
        size_t ncap = *cap == 0 ? 4 : *cap * 2;
        series_group *grown = (series_group *)realloc(*groups, ncap * sizeof(*grown));

        if (grown == NULL) {
            return -1;
        }
        *groups = grown;
        *cap = ncap;
    }
    g = &(*groups)[*ng];
    memset(g, 0, sizeof(*g));
    snprintf(g->scope, sizeof(g->scope), "%s", row->scope);
    g->pid_ok = row->pid_ok;
    g->pid = row->pid;
    g->idx = (size_t *)malloc(16 * sizeof(size_t));
    if (g->idx == NULL) {
        return -1;
    }
    g->cap = 16;
    g->idx[0] = index;
    g->n = 1;
    (*ng)++;
    return 0;
}

static void groups_free(series_group *groups, size_t n)
{
    size_t i;

    if (groups == NULL) {
        return;
    }
    for (i = 0; i < n; i++) {
        free(groups[i].idx);
    }
    free(groups);
}

static int metric_ok(const stored_sample *row, const char *metric, double *out)
{
    if (strcmp(metric, "cpu_percent") == 0) {
        if (!row->cpu_percent.ok) {
            return 0;
        }
        *out = row->cpu_percent.value;
        return 1;
    }
    if (strcmp(metric, "mem_percent") == 0) {
        if (!row->mem_percent.ok) {
            return 0;
        }
        *out = row->mem_percent.value;
        return 1;
    }
    if (strcmp(metric, "net_rx_bps") == 0) {
        if (!row->net_rx_bps.ok) {
            return 0;
        }
        *out = row->net_rx_bps.value;
        return 1;
    }
    if (strcmp(metric, "net_tx_bps") == 0) {
        if (!row->net_tx_bps.ok) {
            return 0;
        }
        *out = row->net_tx_bps.value;
        return 1;
    }
    if (strcmp(metric, "disk_read_bps") == 0) {
        if (!row->disk_read_bps.ok) {
            return 0;
        }
        *out = row->disk_read_bps.value;
        return 1;
    }
    if (strcmp(metric, "disk_write_bps") == 0) {
        if (!row->disk_write_bps.ok) {
            return 0;
        }
        *out = row->disk_write_bps.value;
        return 1;
    }
    if (strcmp(metric, "mem_rss_bytes") == 0) {
        if (!row->mem_rss_bytes.ok) {
            return 0;
        }
        *out = (double)row->mem_rss_bytes.value;
        return 1;
    }
    return 0;
}

static double metric_floor(const detector_config *cfg, const char *metric)
{
    if (strcmp(metric, "cpu_percent") == 0) {
        return cfg->noise_floor_cpu_percent;
    }
    if (strcmp(metric, "mem_percent") == 0) {
        return cfg->noise_floor_mem_percent;
    }
    if (strcmp(metric, "net_rx_bps") == 0 || strcmp(metric, "net_tx_bps") == 0) {
        return cfg->noise_floor_net_bps;
    }
    if (strcmp(metric, "disk_read_bps") == 0 || strcmp(metric, "disk_write_bps") == 0) {
        return cfg->noise_floor_disk_bps;
    }
    return 0;
}

static double metric_min_scale(const detector_config *cfg, const char *metric)
{
    if (strcmp(metric, "cpu_percent") == 0) {
        return cfg->min_scale_cpu_percent;
    }
    if (strcmp(metric, "mem_percent") == 0) {
        return cfg->min_scale_mem_percent;
    }
    if (strcmp(metric, "net_rx_bps") == 0 || strcmp(metric, "net_tx_bps") == 0) {
        return cfg->min_scale_net_bps;
    }
    if (strcmp(metric, "disk_read_bps") == 0 || strcmp(metric, "disk_write_bps") == 0) {
        return cfg->min_scale_disk_bps;
    }
    return cfg->min_scale_net_bps;
}

static double clamp_z(double z)
{
    if (z > ANOMALY_Z_CAP) {
        return ANOMALY_Z_CAP;
    }
    if (z < -ANOMALY_Z_CAP) {
        return -ANOMALY_Z_CAP;
    }
    return z;
}

static double scale_for(double mad, double median, double min_scale)
{
    double scale = mad;
    double pct = 0.01 * dabs(median);

    if (pct > scale) {
        scale = pct;
    }
    if (min_scale > scale) {
        scale = min_scale;
    }
    return scale;
}

static int error_sample(const stored_sample *row, double *out)
{
    int any = 0;
    double sum = 0;

    if (row->net_rx_errors.ok) {
        sum += row->net_rx_errors.value;
        any = 1;
    }
    if (row->net_tx_errors.ok) {
        sum += row->net_tx_errors.value;
        any = 1;
    }
    if (row->net_rx_drops.ok) {
        sum += row->net_rx_drops.value;
        any = 1;
    }
    if (row->net_tx_drops.ok) {
        sum += row->net_tx_drops.value;
        any = 1;
    }
    if (!any) {
        return 0;
    }
    *out = sum;
    return 1;
}

static int collect_points(const stored_sample *rows, const series_group *g, const char *metric,
                          int errors, point **out, size_t *out_n)
{
    point *pts;
    size_t n = 0;
    size_t i;

    *out = NULL;
    *out_n = 0;
    pts = (point *)malloc(g->n * sizeof(*pts));
    if (pts == NULL) {
        return -1;
    }
    for (i = 0; i < g->n; i++) {
        double v = 0;
        int ok;

        ok = errors ? error_sample(&rows[g->idx[i]], &v) : metric_ok(&rows[g->idx[i]], metric, &v);
        if (!ok) {
            continue;
        }
        pts[n].ts = rows[g->idx[i]].timestamp_ms;
        pts[n].value = v;
        n++;
    }
    *out = pts;
    *out_n = n;
    return 0;
}

static int push_rec(anomaly_list *list, size_t *cap, const anomaly_rec *rec)
{
    if (list->count == *cap) {
        size_t ncap = *cap == 0 ? 16 : *cap * 2;
        anomaly_rec *grown = (anomaly_rec *)realloc(list->items, ncap * sizeof(*grown));

        if (grown == NULL) {
            return -1;
        }
        list->items = grown;
        *cap = ncap;
    }
    list->items[list->count++] = *rec;
    return 0;
}

static void fill_identity(anomaly_rec *rec, const char *method, const char *metric,
                          const series_group *g)
{
    memset(rec, 0, sizeof(*rec));
    snprintf(rec->method, sizeof(rec->method), "%s", method);
    snprintf(rec->metric, sizeof(rec->metric), "%s", metric);
    snprintf(rec->scope, sizeof(rec->scope), "%s", g->scope);
    rec->pid_ok = g->pid_ok;
    rec->pid = g->pid_ok ? g->pid : 0;
}

static uint64_t duration_of(uint64_t start_ms, uint64_t end_ms)
{
    if (end_ms < start_ms) {
        return 0;
    }
    return end_ms - start_ms;
}

static size_t merge_flags(const flag_pt *flags, size_t nflags, int merge_gap, merged_ev *ev)
{
    size_t i;
    size_t n = 0;
    size_t gap = merge_gap < 0 ? 0 : (size_t)merge_gap;

    for (i = 0; i < nflags; i++) {
        if (n > 0 && flags[i].k >= ev[n - 1].last_k && flags[i].k - ev[n - 1].last_k <= gap) {
            ev[n - 1].last_k = flags[i].k;
            ev[n - 1].end_ms = flags[i].ts;
            if (dabs(flags[i].z) > dabs(ev[n - 1].peak_z)) {
                ev[n - 1].peak_ts = flags[i].ts;
                ev[n - 1].peak_value = flags[i].value;
                ev[n - 1].peak_z = flags[i].z;
                ev[n - 1].median = flags[i].median;
                ev[n - 1].scale = flags[i].scale;
                ev[n - 1].extra = flags[i].extra;
            }
        } else {
            ev[n].start_ms = flags[i].ts;
            ev[n].end_ms = flags[i].ts;
            ev[n].peak_ts = flags[i].ts;
            ev[n].last_k = flags[i].k;
            ev[n].peak_value = flags[i].value;
            ev[n].peak_z = flags[i].z;
            ev[n].median = flags[i].median;
            ev[n].scale = flags[i].scale;
            ev[n].extra = flags[i].extra;
            n++;
        }
    }
    return n;
}

static int detect_spikes(const stored_sample *rows, const series_group *g, const char *metric,
                         const detector_config *cfg, anomaly_list *list, size_t *cap)
{
    point *pts = NULL;
    size_t n = 0;
    flag_pt *flags = NULL;
    merged_ev *ev = NULL;
    double *window = NULL;
    double *scratch = NULL;
    size_t nflags = 0;
    size_t ne;
    size_t k;
    int window_n;
    int min_n;
    double floor_v;
    double min_scale;
    int rc = 0;

    if (collect_points(rows, g, metric, 0, &pts, &n) != 0) {
        return -1;
    }
    window_n = cfg->spike_window < 1 ? 60 : cfg->spike_window;
    min_n = cfg->spike_min_samples < 1 ? 15 : cfg->spike_min_samples;
    if (n < (size_t)min_n) {
        free(pts);
        return 0;
    }
    flags = (flag_pt *)calloc(n, sizeof(*flags));
    window = (double *)malloc(n * sizeof(double));
    scratch = (double *)malloc(n * sizeof(double));
    if (flags == NULL || window == NULL || scratch == NULL) {
        free(pts);
        free(flags);
        free(window);
        free(scratch);
        return -1;
    }
    floor_v = metric_floor(cfg, metric);
    min_scale = metric_min_scale(cfg, metric);
    for (k = 0; k < n; k++) {
        size_t wlen = (size_t)window_n;
        size_t start;
        size_t j;
        double med;
        double mad;
        double scale;
        double z;

        if (wlen > k + 1) {
            wlen = k + 1;
        }
        if (wlen < (size_t)min_n) {
            continue;
        }
        start = k + 1 - wlen;
        for (j = 0; j < wlen; j++) {
            window[j] = pts[start + j].value;
        }
        med = median_copy(scratch, window, wlen);
        for (j = 0; j < wlen; j++) {
            window[j] = dabs(pts[start + j].value - med);
        }
        mad = median_copy(scratch, window, wlen);
        scale = scale_for(mad, med, min_scale);
        z = clamp_z(k_z_coeff * (pts[k].value - med) / scale);
        if (dabs(z) >= cfg->z_threshold && dabs(pts[k].value - med) >= floor_v) {
            flags[nflags].k = k;
            flags[nflags].ts = pts[k].ts;
            flags[nflags].value = pts[k].value;
            flags[nflags].z = z;
            flags[nflags].median = med;
            flags[nflags].scale = scale;
            nflags++;
        }
    }
    if (nflags == 0) {
        free(pts);
        free(flags);
        free(window);
        free(scratch);
        return 0;
    }
    ev = (merged_ev *)calloc(nflags, sizeof(*ev));
    if (ev == NULL) {
        free(pts);
        free(flags);
        free(window);
        free(scratch);
        return -1;
    }
    ne = merge_flags(flags, nflags, cfg->merge_gap, ev);
    for (k = 0; k < ne; k++) {
        anomaly_rec rec;

        fill_identity(&rec, "spike", metric, g);
        rec.timestamp_ms = ev[k].peak_ts;
        rec.score = dabs(ev[k].peak_z);
        rec.evidence.z = ev[k].peak_z;
        rec.evidence.median = ev[k].median;
        rec.evidence.scale = ev[k].scale;
        rec.evidence.peak_value = ev[k].peak_value;
        rec.evidence.peak_z = ev[k].peak_z;
        rec.evidence.start_ms = ev[k].start_ms;
        rec.evidence.end_ms = ev[k].end_ms;
        rec.evidence.duration_ms = duration_of(ev[k].start_ms, ev[k].end_ms);
        if (push_rec(list, cap, &rec) != 0) {
            rc = -1;
            break;
        }
    }
    free(ev);
    free(pts);
    free(flags);
    free(window);
    free(scratch);
    return rc;
}

typedef struct rank_pair {
    double value;
    size_t index;
    double rank;
} rank_pair;

static int cmp_rank_pair(const void *va, const void *vb)
{
    const rank_pair *a = (const rank_pair *)va;
    const rank_pair *b = (const rank_pair *)vb;

    if (a->value < b->value) {
        return -1;
    }
    if (a->value > b->value) {
        return 1;
    }
    if (a->index < b->index) {
        return -1;
    }
    if (a->index > b->index) {
        return 1;
    }
    return 0;
}

static void assign_average_ranks(rank_pair *pairs, size_t n)
{
    size_t i = 0;

    while (i < n) {
        size_t j = i + 1;
        double sum;
        size_t k;

        while (j < n && pairs[j].value == pairs[i].value) {
            j++;
        }
        sum = 0;
        for (k = i; k < j; k++) {
            sum += (double)(k + 1);
        }
        sum /= (double)(j - i);
        for (k = i; k < j; k++) {
            pairs[k].rank = sum;
        }
        i = j;
    }
}

static double spearman_rho(const point *pts, size_t n)
{
    rank_pair *x_pairs;
    rank_pair *y_pairs;
    double *rx;
    double *ry;
    size_t i;
    double sum_x = 0;
    double sum_y = 0;
    double sum_xy = 0;
    double sum_x2 = 0;
    double sum_y2 = 0;
    double denom;
    double rho;

    if (n < 2) {
        return 0;
    }
    x_pairs = (rank_pair *)malloc(n * sizeof(*x_pairs));
    y_pairs = (rank_pair *)malloc(n * sizeof(*y_pairs));
    rx = (double *)malloc(n * sizeof(double));
    ry = (double *)malloc(n * sizeof(double));
    if (x_pairs == NULL || y_pairs == NULL || rx == NULL || ry == NULL) {
        free(x_pairs);
        free(y_pairs);
        free(rx);
        free(ry);
        return 0;
    }
    for (i = 0; i < n; i++) {
        x_pairs[i].value = (double)i;
        x_pairs[i].index = i;
        y_pairs[i].value = pts[i].value;
        y_pairs[i].index = i;
    }
    qsort(x_pairs, n, sizeof(*x_pairs), cmp_rank_pair);
    qsort(y_pairs, n, sizeof(*y_pairs), cmp_rank_pair);
    assign_average_ranks(x_pairs, n);
    assign_average_ranks(y_pairs, n);
    for (i = 0; i < n; i++) {
        rx[x_pairs[i].index] = x_pairs[i].rank;
        ry[y_pairs[i].index] = y_pairs[i].rank;
    }
    for (i = 0; i < n; i++) {
        sum_x += rx[i];
        sum_y += ry[i];
        sum_xy += rx[i] * ry[i];
        sum_x2 += rx[i] * rx[i];
        sum_y2 += ry[i] * ry[i];
    }
    denom = ((double)n * sum_x2 - sum_x * sum_x) * ((double)n * sum_y2 - sum_y * sum_y);
    if (denom <= 0) {
        rho = 0;
    } else {
        rho = ((double)n * sum_xy - sum_x * sum_y) / sqrt(denom);
    }
    free(x_pairs);
    free(y_pairs);
    free(rx);
    free(ry);
    return rho;
}

static int detect_leak(const stored_sample *rows, const series_group *g, const detector_config *cfg,
                       anomaly_list *list, size_t *cap)
{
    point *pts = NULL;
    size_t n = 0;
    size_t i;
    double sum_x = 0;
    double sum_y = 0;
    double sum_xy = 0;
    double sum_x2 = 0;
    double slope;
    double denom;
    double first_med;
    double last_med;
    double first;
    double last;
    double ymin;
    double ymax;
    double range;
    double limit;
    double run_max;
    double max_dd;
    double t0;
    double rho;
    double scratch[5];
    double first5[5];
    double last5[5];
    anomaly_rec rec;

    if (collect_points(rows, g, "mem_rss_bytes", 0, &pts, &n) != 0) {
        return -1;
    }
    if (n < (size_t)cfg->leak_min_samples || n < 5) {
        free(pts);
        return 0;
    }
    t0 = (double)pts[0].ts;
    ymin = pts[0].value;
    ymax = pts[0].value;
    for (i = 0; i < n; i++) {
        double x = ((double)pts[i].ts - t0) / 1000.0;
        double y = pts[i].value;

        sum_x += x;
        sum_y += y;
        sum_xy += x * y;
        sum_x2 += x * x;
        if (y < ymin) {
            ymin = y;
        }
        if (y > ymax) {
            ymax = y;
        }
    }
    denom = (double)n * sum_x2 - sum_x * sum_x;
    if (denom > -1e-9 && denom < 1e-9) {
        free(pts);
        return 0;
    }
    slope = ((double)n * sum_xy - sum_x * sum_y) / denom;
    if (!(slope > 0)) {
        free(pts);
        return 0;
    }
    for (i = 0; i < 5; i++) {
        first5[i] = pts[i].value;
        last5[i] = pts[n - 5 + i].value;
    }
    first_med = median_copy(scratch, first5, 5);
    last_med = median_copy(scratch, last5, 5);
    if (!(first_med > 0) || !(last_med >= 1.25 * first_med)) {
        free(pts);
        return 0;
    }
    rho = spearman_rho(pts, n);
    if (!(rho >= 0.75)) {
        free(pts);
        return 0;
    }
    first = pts[0].value;
    last = pts[n - 1].value;
    if (!(last >= 0.90 * ymax)) {
        free(pts);
        return 0;
    }
    range = ymax - ymin;
    limit = 0.10 * range;
    run_max = pts[0].value;
    max_dd = 0;
    for (i = 0; i < n; i++) {
        if (pts[i].value > run_max) {
            run_max = pts[i].value;
        }
        if (run_max - pts[i].value > max_dd) {
            max_dd = run_max - pts[i].value;
        }
    }
    if (max_dd > limit) {
        free(pts);
        return 0;
    }
    fill_identity(&rec, "leak", "mem_rss_bytes", g);
    rec.timestamp_ms = pts[n - 1].ts;
    rec.score = last_med / first_med;
    rec.evidence.slope = slope;
    rec.evidence.rise_ratio = last_med / first_med;
    rec.evidence.spearman_rho = rho;
    rec.evidence.start_value = first;
    rec.evidence.end_value = last;
    rec.evidence.start_ms = pts[0].ts;
    rec.evidence.end_ms = pts[n - 1].ts;
    rec.evidence.duration_ms = duration_of(pts[0].ts, pts[n - 1].ts);
    free(pts);
    return push_rec(list, cap, &rec);
}

static int detect_bursts(const stored_sample *rows, const series_group *g, const detector_config *cfg,
                         anomaly_list *list, size_t *cap)
{
    point *pts = NULL;
    size_t n = 0;
    flag_pt *flags = NULL;
    merged_ev *ev = NULL;
    size_t nflags = 0;
    size_t ne;
    size_t k;
    uint64_t window_ms;
    int rc = 0;

    if (collect_points(rows, g, NULL, 1, &pts, &n) != 0) {
        return -1;
    }
    if (n == 0) {
        free(pts);
        return 0;
    }
    flags = (flag_pt *)calloc(n, sizeof(*flags));
    if (flags == NULL) {
        free(pts);
        return -1;
    }
    window_ms = cfg->error_burst_window_ms > 0 ? (uint64_t)cfg->error_burst_window_ms : 10000u;
    for (k = 0; k < n; k++) {
        uint64_t begin = 0;
        double sum = 0;
        size_t j;

        if (pts[k].ts > window_ms) {
            begin = pts[k].ts - window_ms;
        }
        for (j = 0; j <= k; j++) {
            if (pts[j].ts >= begin && pts[j].ts <= pts[k].ts) {
                sum += pts[j].value;
            }
        }
        if (sum > cfg->error_burst_threshold) {
            flags[nflags].k = k;
            flags[nflags].ts = pts[k].ts;
            flags[nflags].value = sum;
            flags[nflags].z = sum;
            flags[nflags].extra = sum;
            nflags++;
        }
    }
    if (nflags == 0) {
        free(pts);
        free(flags);
        return 0;
    }
    ev = (merged_ev *)calloc(nflags, sizeof(*ev));
    if (ev == NULL) {
        free(pts);
        free(flags);
        return -1;
    }
    ne = merge_flags(flags, nflags, cfg->merge_gap, ev);
    for (k = 0; k < ne; k++) {
        anomaly_rec rec;

        fill_identity(&rec, "error_burst", "net_errors_drops", g);
        rec.timestamp_ms = ev[k].peak_ts;
        rec.score = ev[k].peak_value;
        rec.evidence.window_sum = ev[k].peak_value;
        rec.evidence.threshold = cfg->error_burst_threshold;
        rec.evidence.peak_value = ev[k].peak_value;
        rec.evidence.peak_z = ev[k].peak_value;
        rec.evidence.start_ms = ev[k].start_ms;
        rec.evidence.end_ms = ev[k].end_ms;
        rec.evidence.duration_ms = duration_of(ev[k].start_ms, ev[k].end_ms);
        if (push_rec(list, cap, &rec) != 0) {
            rc = -1;
            break;
        }
    }
    free(ev);
    free(pts);
    free(flags);
    return rc;
}

static double rank_score(const anomaly_rec *rec)
{
    if (strcmp(rec->method, "spike") == 0) {
        return dabs(rec->evidence.peak_z);
    }
    if (strcmp(rec->method, "leak") == 0) {
        return rec->evidence.rise_ratio;
    }
    return dabs(rec->score);
}

static int cmp_by_score_desc(const void *va, const void *vb)
{
    const anomaly_rec *a = (const anomaly_rec *)va;
    const anomaly_rec *b = (const anomaly_rec *)vb;
    double sa = rank_score(a);
    double sb = rank_score(b);

    if (sa > sb) {
        return -1;
    }
    if (sa < sb) {
        return 1;
    }
    if (a->evidence.start_ms < b->evidence.start_ms) {
        return -1;
    }
    if (a->evidence.start_ms > b->evidence.start_ms) {
        return 1;
    }
    return 0;
}

static int cmp_anomaly_time(const void *va, const void *vb)
{
    const anomaly_rec *a = (const anomaly_rec *)va;
    const anomaly_rec *b = (const anomaly_rec *)vb;
    int c;

    if (a->evidence.start_ms < b->evidence.start_ms) {
        return -1;
    }
    if (a->evidence.start_ms > b->evidence.start_ms) {
        return 1;
    }
    if (a->timestamp_ms < b->timestamp_ms) {
        return -1;
    }
    if (a->timestamp_ms > b->timestamp_ms) {
        return 1;
    }
    c = strcmp(a->metric, b->metric);
    if (c != 0) {
        return c;
    }
    c = strcmp(a->scope, b->scope);
    if (c != 0) {
        return c;
    }
    if (a->pid < b->pid) {
        return -1;
    }
    if (a->pid > b->pid) {
        return 1;
    }
    return strcmp(a->method, b->method);
}

static int apply_overall_cap(anomaly_list *list, int max_keep)
{
    size_t i;
    size_t j;
    size_t keep;
    size_t n;
    int *taken;
    anomaly_rec *chosen;
    size_t chosen_n = 0;

    if (max_keep < 1) {
        max_keep = ANOMALY_OVERALL_CAP;
    }
    if (list->count <= (size_t)max_keep) {
        list->suppressed = 0;
        return 0;
    }
    n = list->count;
    taken = (int *)calloc(n, sizeof(int));
    chosen = (anomaly_rec *)calloc((size_t)max_keep, sizeof(*chosen));
    if (taken == NULL || chosen == NULL) {
        free(taken);
        free(chosen);
        return -1;
    }
    /* Highest peak z per metric first. */
    for (i = 0; i < n && chosen_n < (size_t)max_keep; i++) {
        size_t best = (size_t)-1;

        for (j = 0; j < n; j++) {
            size_t k;
            int seen = 0;

            if (taken[j]) {
                continue;
            }
            for (k = 0; k < chosen_n; k++) {
                if (strcmp(chosen[k].metric, list->items[j].metric) == 0) {
                    seen = 1;
                    break;
                }
            }
            if (seen) {
                continue;
            }
            if (best == (size_t)-1 || rank_score(&list->items[j]) > rank_score(&list->items[best])) {
                best = j;
            }
        }
        if (best == (size_t)-1) {
            break;
        }
        chosen[chosen_n++] = list->items[best];
        taken[best] = 1;
    }
    if (chosen_n < (size_t)max_keep) {
        anomaly_rec *rest = (anomaly_rec *)malloc(n * sizeof(*rest));
        size_t rn = 0;

        if (rest == NULL) {
            free(taken);
            free(chosen);
            return -1;
        }
        for (i = 0; i < n; i++) {
            if (!taken[i]) {
                rest[rn++] = list->items[i];
            }
        }
        qsort(rest, rn, sizeof(*rest), cmp_by_score_desc);
        for (i = 0; i < rn && chosen_n < (size_t)max_keep; i++) {
            chosen[chosen_n++] = rest[i];
        }
        free(rest);
    }
    keep = chosen_n;
    list->suppressed = n - keep;
    free(list->items);
    list->items = chosen;
    list->count = keep;
    free(taken);
    return 0;
}

static const char *k_spike_metrics[] = {
    "cpu_percent", "mem_percent", "net_rx_bps", "net_tx_bps", "disk_read_bps", "disk_write_bps"};

int anomaly_detect(const stored_sample *rows, size_t count, const detector_config *cfg,
                   anomaly_list *out)
{
    detector_config local;
    series_group *groups = NULL;
    size_t ng = 0;
    size_t gcap = 0;
    size_t rec_cap = 0;
    size_t i;
    size_t m;
    int rc = 0;

    if (out == NULL) {
        return -1;
    }
    out->items = NULL;
    out->count = 0;
    out->suppressed = 0;
    if (count > 0 && rows == NULL) {
        return -1;
    }
    if (cfg == NULL) {
        detector_config_defaults(&local);
        cfg = &local;
    }
    for (i = 0; i < count; i++) {
        if (group_add(&groups, &ng, &gcap, &rows[i], i) != 0) {
            groups_free(groups, ng);
            return -1;
        }
    }
    for (i = 0; i < ng && rc == 0; i++) {
        for (m = 0; m < sizeof(k_spike_metrics) / sizeof(k_spike_metrics[0]); m++) {
            if (detect_spikes(rows, &groups[i], k_spike_metrics[m], cfg, out, &rec_cap) != 0) {
                rc = -1;
                break;
            }
        }
        if (rc == 0 && detect_leak(rows, &groups[i], cfg, out, &rec_cap) != 0) {
            rc = -1;
        }
        if (rc == 0 && detect_bursts(rows, &groups[i], cfg, out, &rec_cap) != 0) {
            rc = -1;
        }
    }
    groups_free(groups, ng);
    if (rc != 0) {
        free(out->items);
        out->items = NULL;
        out->count = 0;
        out->suppressed = 0;
        return -1;
    }
    if (apply_overall_cap(out, cfg->max_anomalies) != 0) {
        free(out->items);
        out->items = NULL;
        out->count = 0;
        out->suppressed = 0;
        return -1;
    }
    if (out->count > 1) {
        qsort(out->items, out->count, sizeof(out->items[0]), cmp_anomaly_time);
    }
    for (i = 0; i < out->count; i++) {
        snprintf(out->items[i].id, sizeof(out->items[i].id), "A%03d", (int)(i + 1));
    }
    return 0;
}

void anomaly_list_free(anomaly_list *list)
{
    if (list == NULL) {
        return;
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->suppressed = 0;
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
        cJSON_AddNumberToObject(ev, "peak_value", rec->evidence.peak_value);
    }
}

int anomaly_write_json(const char *path, const anomaly_list *list)
{
    cJSON *root;
    cJSON *arr;
    char *text = NULL;
    FILE *fp;
    size_t i;
    int rc = -1;

    if (path == NULL || list == NULL) {
        return -1;
    }
    root = cJSON_CreateObject();
    if (root == NULL) {
        return -1;
    }
    arr = cJSON_AddArrayToObject(root, "anomalies");
    if (arr == NULL) {
        cJSON_Delete(root);
        return -1;
    }
    for (i = 0; i < list->count; i++) {
        const anomaly_rec *rec = &list->items[i];
        cJSON *obj = cJSON_CreateObject();
        cJSON *ev = cJSON_CreateObject();

        if (obj == NULL || ev == NULL) {
            cJSON_Delete(ev);
            cJSON_Delete(obj);
            cJSON_Delete(root);
            return -1;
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
        add_evidence(ev, rec);
        cJSON_AddItemToObject(obj, "evidence", ev);
        cJSON_AddItemToArray(arr, obj);
    }
    cJSON_AddNumberToObject(root, "suppressed", (double)list->suppressed);
    text = cJSON_Print(root);
    cJSON_Delete(root);
    if (text == NULL) {
        return -1;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        cJSON_free(text);
        return -1;
    }
    if (fputs(text, fp) != EOF && fputc('\n', fp) != EOF && ferror(fp) == 0) {
        rc = 0;
    }
    if (fclose(fp) != 0) {
        rc = -1;
    }
    cJSON_free(text);
    return rc;
}
