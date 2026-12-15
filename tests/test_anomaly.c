#include "assert_harness.h"
#include "anomaly.h"
#include "csv_store.h"
#include "explain.h"
#include "report.h"
#include "summary.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void base_row(stored_sample *row, uint64_t ts)
{
    memset(row, 0, sizeof(*row));
    row->timestamp_ms = ts;
    snprintf(row->scope, sizeof(row->scope), "%s", "system");
}

static int detect(const stored_sample *rows, size_t n, anomaly_list *out)
{
    detector_config cfg;

    detector_config_defaults(&cfg);
    return anomaly_detect(rows, n, &cfg, out);
}

static void dump_list(const char *label, const anomaly_list *list)
{
    size_t i;

    fprintf(stderr, "%s count=%llu suppressed=%llu\n", label, (unsigned long long)list->count,
            (unsigned long long)list->suppressed);
    for (i = 0; i < list->count; i++) {
        const anomaly_rec *rec = &list->items[i];

        fprintf(stderr, "  %s %s %s pid=%lu score=%.4f z=%.4f start=%llu\n", rec->id, rec->method,
                rec->metric, rec->pid, rec->score, rec->evidence.z,
                (unsigned long long)rec->evidence.start_ms);
    }
}

static size_t count_method(const anomaly_list *list, const char *method)
{
    size_t i;
    size_t n = 0;

    for (i = 0; i < list->count; i++) {
        if (strcmp(list->items[i].method, method) == 0) {
            n++;
        }
    }
    return n;
}

static size_t count_network(const anomaly_list *list)
{
    size_t i;
    size_t n = 0;

    for (i = 0; i < list->count; i++) {
        const anomaly_rec *rec = &list->items[i];

        if (strcmp(rec->method, "error_burst") == 0 ||
            (strcmp(rec->method, "spike") == 0 &&
             (strcmp(rec->metric, "net_rx_bps") == 0 || strcmp(rec->metric, "net_tx_bps") == 0))) {
            n++;
        }
    }
    return n;
}

static void fill_rss(stored_sample *rows, int n, const double *values)
{
    int i;

    for (i = 0; i < n; i++) {
        base_row(&rows[i], (uint64_t)i * 1000u);
        rows[i].mem_rss_bytes.ok = 1;
        rows[i].mem_rss_bytes.value = (uint64_t)values[i];
    }
}

static void test_flat(void)
{
    enum { N = 20 };
    stored_sample rows[N];
    anomaly_list list;
    int i;

    for (i = 0; i < N; i++) {
        base_row(&rows[i], (uint64_t)i * 1000u);
        rows[i].cpu_percent.ok = 1;
        rows[i].cpu_percent.value = 10;
        rows[i].mem_percent.ok = 1;
        rows[i].mem_percent.value = 40;
        rows[i].mem_rss_bytes.ok = 1;
        rows[i].mem_rss_bytes.value = 5000000;
        rows[i].net_rx_bps.ok = 1;
        rows[i].net_rx_bps.value = 3000;
        rows[i].net_tx_bps.ok = 1;
        rows[i].net_tx_bps.value = 3000;
        rows[i].disk_read_bps.ok = 1;
        rows[i].disk_read_bps.value = 1000;
        rows[i].disk_write_bps.ok = 1;
        rows[i].disk_write_bps.value = 1000;
        rows[i].net_rx_errors.ok = 1;
        rows[i].net_tx_errors.ok = 1;
        rows[i].net_rx_drops.ok = 1;
        rows[i].net_tx_drops.ok = 1;
    }
    ASSERT_EQ_INT(detect(rows, N, &list), 0);
    if (list.count != 0) {
        dump_list("flat", &list);
    }
    ASSERT_EQ_INT((int)list.count, 0);
    anomaly_list_free(&list);
}

static void test_scale_floor(void)
{
    enum { N = 20 };
    stored_sample rows[N];
    anomaly_list list;
    int i;
    size_t k;

    for (i = 0; i < N; i++) {
        base_row(&rows[i], (uint64_t)i * 1000u);
        rows[i].net_rx_bps.ok = 1;
        rows[i].net_rx_bps.value = (i == N - 1) ? 5000000.0 : 0.0;
    }
    ASSERT_EQ_INT(detect(rows, N, &list), 0);
    ASSERT_TRUE(list.count >= 1);
    for (k = 0; k < list.count; k++) {
        ASSERT_TRUE(list.items[k].evidence.z <= ANOMALY_Z_CAP);
        ASSERT_TRUE(list.items[k].evidence.z >= -ANOMALY_Z_CAP);
        ASSERT_TRUE(list.items[k].evidence.scale >= 100000.0);
        ASSERT_TRUE(list.items[k].evidence.z < 1e6);
        ASSERT_TRUE(list.items[k].evidence.z > -1e6);
    }
    anomaly_list_free(&list);
}

static void test_leak_rules(void)
{
    enum { N = 40, SHORT_N = 20 };
    stored_sample flat_ramp[N];
    stored_sample noisy[N];
    stored_sample drop[N];
    stored_sample spike[N];
    stored_sample short_rows[SHORT_N];
    double y[N];
    double short_y[SHORT_N];
    anomaly_list list;
    int i;

    /* Flat, ramp, flat. */
    for (i = 0; i < 10; i++) {
        y[i] = 1000000.0;
    }
    for (i = 10; i < 30; i++) {
        y[i] = 1000000.0 + (double)(i - 10) * 100000.0;
    }
    for (i = 30; i < N; i++) {
        y[i] = 1000000.0 + 19.0 * 100000.0;
    }
    fill_rss(flat_ramp, N, y);
    ASSERT_EQ_INT(detect(flat_ramp, N, &list), 0);
    if (count_method(&list, "leak") != 1) {
        dump_list("flat-ramp-flat", &list);
    }
    ASSERT_EQ_INT((int)count_method(&list, "leak"), 1);
    anomaly_list_free(&list);

    /* Noisy flat. */
    for (i = 0; i < N; i++) {
        y[i] = 1000000.0 + (double)((i % 5) - 2) * 1000.0;
    }
    fill_rss(noisy, N, y);
    ASSERT_EQ_INT(detect(noisy, N, &list), 0);
    ASSERT_EQ_INT((int)count_method(&list, "leak"), 0);
    anomaly_list_free(&list);

    /* Rise then fall back down. */
    for (i = 0; i < 20; i++) {
        y[i] = 1000000.0 + (double)i * 100000.0;
    }
    for (i = 20; i < N; i++) {
        y[i] = 1000000.0 + (double)(N - 1 - i) * 100000.0;
    }
    fill_rss(drop, N, y);
    ASSERT_EQ_INT(detect(drop, N, &list), 0);
    ASSERT_EQ_INT((int)count_method(&list, "leak"), 0);
    anomaly_list_free(&list);

    /* Single spike. */
    for (i = 0; i < N; i++) {
        y[i] = 1000000.0;
    }
    y[20] = 5000000.0;
    fill_rss(spike, N, y);
    ASSERT_EQ_INT(detect(spike, N, &list), 0);
    ASSERT_EQ_INT((int)count_method(&list, "leak"), 0);
    anomaly_list_free(&list);

    for (i = 0; i < SHORT_N; i++) {
        short_y[i] = 1000.0 + (double)i * 100.0;
    }
    fill_rss(short_rows, SHORT_N, short_y);
    ASSERT_EQ_INT(detect(short_rows, SHORT_N, &list), 0);
    ASSERT_EQ_INT((int)count_method(&list, "leak"), 0);
    anomaly_list_free(&list);
}

static void test_plateau(void)
{
    enum { LOW = 40, HIGH = 27, N = LOW + HIGH };
    stored_sample rows[N];
    anomaly_list list;
    int i;

    for (i = 0; i < N; i++) {
        base_row(&rows[i], (uint64_t)i * 1000u);
        rows[i].net_rx_bps.ok = 1;
        rows[i].net_rx_bps.value = (i < LOW) ? 3000.0 : 60000000.0;
    }
    ASSERT_EQ_INT(detect(rows, N, &list), 0);
    if (list.count != 1) {
        dump_list("plateau", &list);
    }
    ASSERT_EQ_INT((int)list.count, 1);
    ASSERT_STREQ(list.items[0].method, "spike");
    ASSERT_STREQ(list.items[0].metric, "net_rx_bps");
    anomaly_list_free(&list);
}

static void test_burst(void)
{
    enum { N = 12 };
    stored_sample hot[N];
    stored_sample cold[N];
    anomaly_list list;
    int i;

    for (i = 0; i < N; i++) {
        base_row(&hot[i], (uint64_t)i * 1000u);
        hot[i].net_rx_errors.ok = 1;
        hot[i].net_rx_errors.value = 3;
        base_row(&cold[i], (uint64_t)i * 1000u);
        cold[i].net_rx_errors.ok = 1;
        cold[i].net_rx_errors.value = 1;
    }
    ASSERT_EQ_INT(detect(hot, N, &list), 0);
    if (list.count != 1) {
        dump_list("burst", &list);
    }
    ASSERT_EQ_INT((int)list.count, 1);
    ASSERT_STREQ(list.items[0].method, "error_burst");
    anomaly_list_free(&list);

    ASSERT_EQ_INT(detect(cold, N, &list), 0);
    ASSERT_EQ_INT((int)list.count, 0);
    anomaly_list_free(&list);
}

static char *read_file(const char *path)
{
    FILE *fp;
    long sz;
    char *buf;
    size_t nread;

    fp = fopen(path, "rb");
    if (fp == NULL) {
        return NULL;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    sz = ftell(fp);
    if (sz < 0) {
        fclose(fp);
        return NULL;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        return NULL;
    }
    buf = (char *)malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(fp);
        return NULL;
    }
    nread = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[nread] = '\0';
    return buf;
}

static size_t ptr_dist(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return (size_t)-1;
    }
    if (a >= b) {
        return (size_t)(a - b);
    }
    return (size_t)(b - a);
}

static void test_injection_and_report(const char *src)
{
    enum { N = 40 };
    stored_sample rows[N];
    anomaly_list list;
    session_summary stats;
    explain_result explained;
    report_info info;
    llm_config cfg;
    char *json = NULL;
    char *html = NULL;
    char *md = NULL;
    char prompt[512];
    char slope_buf[64];
    char ratio_buf[64];
    const anomaly_rec *leak = NULL;
    size_t i;
    int from_model = 0;
    const char *exp;
    const char *slope_at;
    const char *ratio_at;

    memset(&explained, 0, sizeof(explained));
    for (i = 0; i < N; i++) {
        base_row(&rows[i], 1000000u + (uint64_t)i * 1000u);
        rows[i].cpu_percent.ok = 1;
        rows[i].cpu_percent.value = 5;
        rows[i].mem_percent.ok = 1;
        rows[i].mem_percent.value = 40;
        rows[i].mem_rss_bytes.ok = 1;
        rows[i].mem_rss_bytes.value = 100000000u + (uint64_t)i * 1000000u;
        rows[i].disk_read_bps.ok = 1;
        rows[i].disk_read_bps.value = 1000;
        rows[i].disk_write_bps.ok = 1;
        rows[i].disk_write_bps.value = 1000;
        rows[i].net_rx_bps.ok = 1;
        rows[i].net_rx_bps.value = (i == 30) ? 60000000.0 : 3000.0;
        rows[i].net_tx_bps.ok = 1;
        rows[i].net_tx_bps.value = 3000;
        rows[i].net_rx_errors.ok = 1;
        rows[i].net_tx_errors.ok = 1;
        rows[i].net_rx_drops.ok = 1;
        rows[i].net_tx_drops.ok = 1;
    }
    ASSERT_EQ_INT(detect(rows, N, &list), 0);
    if (count_method(&list, "leak") != 1 || count_method(&list, "spike") != 1) {
        dump_list("injection", &list);
    }
    ASSERT_EQ_INT((int)count_method(&list, "leak"), 1);
    ASSERT_EQ_INT((int)count_method(&list, "spike"), 1);
    for (i = 0; i < list.count; i++) {
        if (strcmp(list.items[i].method, "leak") == 0) {
            leak = &list.items[i];
        }
        if (strcmp(list.items[i].method, "spike") == 0) {
            ASSERT_STREQ(list.items[i].metric, "net_rx_bps");
        }
        ASSERT_TRUE(list.items[i].evidence.z <= ANOMALY_Z_CAP);
        ASSERT_TRUE(list.items[i].evidence.z >= -ANOMALY_Z_CAP);
    }
    ASSERT_TRUE(leak != NULL);
    if (leak == NULL) {
        anomaly_list_free(&list);
        return;
    }
    ASSERT_STREQ(leak->metric, "mem_rss_bytes");

    memset(&info, 0, sizeof(info));
    info.session_dir = "injection";
    info.interval_ms = 1000;
    info.rows = N;
    info.started_utc = "t0";
    info.stopped_utc = "t1";
    info.spike_min_samples = 15;
    info.suppressed = list.suppressed;
    ASSERT_EQ_INT(summary_build(&info, rows, N, &list, &stats, &json), 0);
    ASSERT_TRUE(json != NULL);

    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.provider, sizeof(cfg.provider), "%s", "mock");
    snprintf(cfg.model, sizeof(cfg.model), "%s", "mock-model");
    snprintf(cfg.fixture_dir, sizeof(cfg.fixture_dir), "%s/tests/fixtures/llm_ground", src);
    snprintf(cfg.log_path, sizeof(cfg.log_path), "%s", "anomaly_explain.jsonl");
    snprintf(prompt, sizeof(prompt), "%s/shared/prompts/explain.txt", src);
    ASSERT_EQ_INT(explain_run(&cfg, prompt, json, &list, &explained), 0);
    ASSERT_EQ_INT((int)explained.count, (int)list.count);
    for (i = 0; i < explained.count; i++) {
        ASSERT_TRUE(strcmp(explained.items[i].anomaly_id, "A999") != 0);
        ASSERT_TRUE(strstr(explained.items[i].explanation, "invented cause") == NULL);
        if (explained.items[i].from_model) {
            from_model++;
            ASSERT_TRUE(strstr(explained.items[i].explanation, "mock provider, not an LLM") != NULL);
            ASSERT_STREQ(explained.items[i].severity, "info");
        }
    }
    ASSERT_TRUE(from_model >= 1);

    ASSERT_EQ_INT(report_html_write("phase2_leak_report.html", &info, rows, N, &stats, &list,
                                    explained.items, explained.count, explained.summary),
                  0);
    ASSERT_EQ_INT(report_md_write("phase2_leak_report.md", &info, rows, N, &stats, &list, explained.items,
                                  explained.count, explained.summary),
                  0);
    html = read_file("phase2_leak_report.html");
    md = read_file("phase2_leak_report.md");
    ASSERT_TRUE(html != NULL);
    ASSERT_TRUE(md != NULL);
    if (html != NULL) {
        char section_id[32];
        char *section;
        char *section_end;

        snprintf(section_id, sizeof(section_id), "id=\"%s\"", leak->id);
        section = strstr(html, section_id);
        ASSERT_TRUE(section != NULL);
        section_end = section != NULL ? strstr(section + 1, "class=\"anomaly\"") : NULL;
        if (section != NULL && section_end != NULL) {
            *section_end = '\0';
        }
        snprintf(slope_buf, sizeof(slope_buf), "%.6f", leak->evidence.slope);
        snprintf(ratio_buf, sizeof(ratio_buf), "%.4f", leak->evidence.rise_ratio);
        exp = section != NULL ? strstr(section, "mock provider, not an LLM") : NULL;
        slope_at = section != NULL ? strstr(section, slope_buf) : NULL;
        ratio_at = section != NULL ? strstr(section, ratio_buf) : NULL;
        ASSERT_TRUE(exp != NULL);
        ASSERT_TRUE(slope_at != NULL);
        ASSERT_TRUE(ratio_at != NULL);
        ASSERT_TRUE(section != NULL && strstr(section, "Slope") != NULL);
        ASSERT_TRUE(section != NULL && strstr(section, "Rise ratio") != NULL);
        ASSERT_TRUE(ptr_dist(slope_at, exp) < 2500);
        ASSERT_TRUE(ptr_dist(ratio_at, exp) < 2500);
        ASSERT_TRUE(strstr(html, "A999") == NULL);
        ASSERT_TRUE(strstr(html, "invented cause") == NULL);
        ASSERT_TRUE(strstr(html, "System memory in use") != NULL);
        ASSERT_TRUE(strstr(html, "samples where system memory was not available") != NULL);
        ASSERT_TRUE(strstr(html, "first 15 seconds were not analysed") != NULL);
        ASSERT_TRUE(strstr(html, "<h2>Disk</h2>") != NULL);
        free(html);
    }
    if (md != NULL) {
        ASSERT_TRUE(strstr(md, "## Summary") != NULL);
        ASSERT_TRUE(strstr(md, "| Metric |") != NULL);
        ASSERT_TRUE(strstr(md, "### ") != NULL);
        ASSERT_TRUE(strstr(md, "#### Evidence") != NULL);
        ASSERT_TRUE(strstr(md, "#### Explanation") != NULL);
        ASSERT_TRUE(strstr(md, "Charts are in report.html") != NULL);
        ASSERT_TRUE(strstr(md, "<svg") == NULL);
        ASSERT_TRUE(strstr(md, "<h2>") == NULL);
        ASSERT_TRUE(strstr(md, "first 15 seconds were not analysed") != NULL);
        free(md);
    }
    free(json);
    explain_result_free(&explained);
    anomaly_list_free(&list);
}

static void test_real_session(const char *src)
{
    char path[1024];
    stored_sample *rows = NULL;
    size_t count = 0;
    anomaly_list list;
    size_t net;
    size_t leaks;
    int wrote;

    wrote = snprintf(path, sizeof(path), "%s/tests/fixtures/real_session.csv", src);
    ASSERT_TRUE(wrote > 0 && (size_t)wrote < sizeof(path));
    ASSERT_EQ_INT(csv_store_read(path, &rows, &count), 0);
    ASSERT_TRUE(count >= 30);
    ASSERT_EQ_INT(detect(rows, count, &list), 0);
    net = count_network(&list);
    leaks = count_method(&list, "leak");
    if (net > 3 || leaks != 0) {
        dump_list("real", &list);
    }
    ASSERT_TRUE(net <= 3);
    ASSERT_EQ_INT((int)leaks, 0);
    ASSERT_TRUE(list.count <= ANOMALY_OVERALL_CAP);
    anomaly_list_free(&list);
    csv_store_rows_free(rows);
}

static void test_leak_session(const char *src)
{
    char path[1024];
    stored_sample *rows = NULL;
    size_t count = 0;
    anomaly_list list;
    size_t leaks = 0;
    size_t i;
    int wrote;

    wrote = snprintf(path, sizeof(path), "%s/tests/fixtures/leak_session.csv", src);
    ASSERT_TRUE(wrote > 0 && (size_t)wrote < sizeof(path));
    ASSERT_EQ_INT(csv_store_read(path, &rows, &count), 0);
    ASSERT_EQ_INT(detect(rows, count, &list), 0);
    for (i = 0; i < list.count; i++) {
        if (strcmp(list.items[i].method, "leak") == 0 && list.items[i].pid_ok &&
            list.items[i].pid == 2888) {
            leaks++;
            ASSERT_STREQ(list.items[i].metric, "mem_rss_bytes");
            ASSERT_TRUE(list.items[i].evidence.spearman_rho >= 0.75);
            ASSERT_TRUE(list.items[i].evidence.rise_ratio >= 1.25);
        }
    }
    if (leaks != 1) {
        dump_list("leak_session", &list);
    }
    ASSERT_EQ_INT((int)leaks, 1);
    ASSERT_TRUE(list.count <= ANOMALY_OVERALL_CAP);
    for (i = 0; i < list.count; i++) {
        ASSERT_TRUE(list.items[i].evidence.z <= ANOMALY_Z_CAP);
        ASSERT_TRUE(list.items[i].evidence.z >= -ANOMALY_Z_CAP);
    }
    anomaly_list_free(&list);
    csv_store_rows_free(rows);
}

int main(int argc, char **argv)
{
    const char *src;

    if (argc < 2 || argv[1] == NULL || argv[1][0] == '\0') {
        fprintf(stderr, "usage: test_anomaly <source-dir>\n");
        return 1;
    }
    src = argv[1];

    test_flat();
    test_scale_floor();
    test_leak_rules();
    test_plateau();
    test_burst();
    test_injection_and_report(src);
    test_real_session(src);
    test_leak_session(src);

    if (g_assert_fails != 0) {
        fprintf(stderr, "anomaly tests failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("anomaly tests passed\n");
    return 0;
}
