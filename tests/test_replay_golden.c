#include "assert_harness.h"
#include "metrics.h"

#include "cJSON.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    if (sz < 0 || fseek(fp, 0, SEEK_SET) != 0) {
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

static int join_path(char *dst, size_t n, const char *dir, const char *leaf)
{
    int wrote = snprintf(dst, n, "%s/%s", dir, leaf);

    return (wrote > 0 && (size_t)wrote < n) ? 0 : -1;
}

static int near_u64(double got, double want, double tol)
{
    double d = got - want;

    if (d < 0) {
        d = -d;
    }
    return d <= tol;
}

static int pid_equal(const cJSON *got, const cJSON *want)
{
    if (want == NULL || cJSON_IsNull(want)) {
        return got == NULL || cJSON_IsNull(got);
    }
    if (!cJSON_IsNumber(got) || !cJSON_IsNumber(want)) {
        return 0;
    }
    return (unsigned long)got->valuedouble == (unsigned long)want->valuedouble;
}

static const char *json_str(const cJSON *obj, const char *key)
{
    const cJSON *item = cJSON_GetObjectItemCaseSensitive((cJSON *)obj, key);

    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        return "";
    }
    return item->valuestring;
}

static void dump_anomalies(const cJSON *arr)
{
    const cJSON *item;

    fprintf(stderr, "actual anomalies:\n");
    if (!cJSON_IsArray(arr)) {
        fprintf(stderr, "  (none)\n");
        return;
    }
    for (item = arr->child; item != NULL; item = item->next) {
        const cJSON *ev = cJSON_GetObjectItemCaseSensitive((cJSON *)item, "evidence");
        const cJSON *start = cJSON_IsObject(ev) ? cJSON_GetObjectItemCaseSensitive((cJSON *)ev, "start_ms") : NULL;
        const cJSON *end = cJSON_IsObject(ev) ? cJSON_GetObjectItemCaseSensitive((cJSON *)ev, "end_ms") : NULL;
        const cJSON *pid = cJSON_GetObjectItemCaseSensitive((cJSON *)item, "pid");

        fprintf(stderr, "  id=%s method=%s metric=%s scope=%s pid=%s start=%.0f end=%.0f\n",
                json_str(item, "id"), json_str(item, "method"), json_str(item, "metric"), json_str(item, "scope"),
                (pid != NULL && cJSON_IsNumber(pid)) ? "set" : "null",
                cJSON_IsNumber(start) ? start->valuedouble : -1.0, cJSON_IsNumber(end) ? end->valuedouble : -1.0);
        if (pid != NULL && cJSON_IsNumber(pid)) {
            fprintf(stderr, "    pid=%.0f\n", pid->valuedouble);
        }
    }
}

static int count_substr(const char *hay, const char *needle)
{
    int n = 0;
    const char *p = hay;
    size_t len;

    if (hay == NULL || needle == NULL) {
        return 0;
    }
    len = strlen(needle);
    if (len == 0) {
        return 0;
    }
    while ((p = strstr(p, needle)) != NULL) {
        n++;
        p += len;
    }
    return n;
}

int main(int argc, char **argv)
{
    char csv[1024];
    char golden_path[1024];
    char anom_path[1024];
    char meta_path[1024];
    char html_path[1024];
    char *golden_text = NULL;
    char *anom_text = NULL;
    char *meta_text = NULL;
    char *html = NULL;
    cJSON *golden = NULL;
    cJSON *anom = NULL;
    cJSON *meta = NULL;
    const cJSON *want_arr;
    const cJSON *got_arr;
    const cJSON *want;
    int *used = NULL;
    int got_n;
    int want_n;
    int gi;
    const char *src;
    const char *out;

    if (argc < 3 || argv[1] == NULL || argv[2] == NULL) {
        fprintf(stderr, "usage: test_replay_golden <source-dir> <out-dir>\n");
        return 1;
    }
    src = argv[1];
    out = argv[2];
    ASSERT_EQ_INT(join_path(csv, sizeof(csv), src, "modules/metrics/data/demo.csv"), 0);
    ASSERT_EQ_INT(join_path(golden_path, sizeof(golden_path), src, "modules/metrics/data/golden-anomalies.json"), 0);
    ASSERT_EQ_INT(join_path(anom_path, sizeof(anom_path), out, "anomalies.json"), 0);
    ASSERT_EQ_INT(join_path(meta_path, sizeof(meta_path), out, "meta.json"), 0);
    ASSERT_EQ_INT(join_path(html_path, sizeof(html_path), out, "report.html"), 0);

    if (metrics_replay(csv, NULL, out) != 0) {
        fprintf(stderr, "replay failed: %s\n", metrics_last_error());
        return 1;
    }

    golden_text = read_file(golden_path);
    anom_text = read_file(anom_path);
    meta_text = read_file(meta_path);
    html = read_file(html_path);
    ASSERT_TRUE(golden_text != NULL);
    ASSERT_TRUE(anom_text != NULL);
    ASSERT_TRUE(meta_text != NULL);
    ASSERT_TRUE(html != NULL);
    if (golden_text == NULL || anom_text == NULL || meta_text == NULL || html == NULL) {
        free(golden_text);
        free(anom_text);
        free(meta_text);
        free(html);
        return 1;
    }
    golden = cJSON_Parse(golden_text);
    anom = cJSON_Parse(anom_text);
    meta = cJSON_Parse(meta_text);
    ASSERT_TRUE(cJSON_IsObject(golden));
    ASSERT_TRUE(cJSON_IsObject(anom));
    ASSERT_TRUE(cJSON_IsObject(meta));
    if (!cJSON_IsObject(golden) || !cJSON_IsObject(anom) || !cJSON_IsObject(meta)) {
        goto done;
    }
    ASSERT_STREQ(json_str(meta, "source"), "replay");
    ASSERT_STREQ(json_str(meta, "input_file"), "demo.csv");

    want_arr = cJSON_GetObjectItemCaseSensitive(golden, "anomalies");
    got_arr = cJSON_GetObjectItemCaseSensitive(anom, "anomalies");
    ASSERT_TRUE(cJSON_IsArray(want_arr));
    ASSERT_TRUE(cJSON_IsArray(got_arr));
    want_n = cJSON_IsArray(want_arr) ? cJSON_GetArraySize(want_arr) : 0;
    got_n = cJSON_IsArray(got_arr) ? cJSON_GetArraySize(got_arr) : 0;
    if (want_n != got_n) {
        fprintf(stderr, "anomaly count want %d got %d\n", want_n, got_n);
        dump_anomalies(got_arr);
        g_assert_fails++;
    }
    {
        const cJSON *sup_w = cJSON_GetObjectItemCaseSensitive(golden, "suppressed");
        const cJSON *sup_g = cJSON_GetObjectItemCaseSensitive(anom, "suppressed");

        if (cJSON_IsNumber(sup_w) && cJSON_IsNumber(sup_g) && sup_w->valuedouble != sup_g->valuedouble) {
            fprintf(stderr, "suppressed want %.0f got %.0f\n", sup_w->valuedouble, sup_g->valuedouble);
            g_assert_fails++;
        }
    }
    used = (int *)calloc((size_t)(got_n > 0 ? got_n : 1), sizeof(int));
    ASSERT_TRUE(used != NULL);
    if (used == NULL) {
        goto done;
    }
    for (want = want_arr != NULL ? want_arr->child : NULL, gi = 0; want != NULL; want = want->next, gi++) {
        const cJSON *got;
        int found = 0;
        int oi = 0;
        double tol = 0;
        const cJSON *tol_item = cJSON_GetObjectItemCaseSensitive((cJSON *)want, "tolerance_ms");
        const cJSON *want_ev = cJSON_GetObjectItemCaseSensitive((cJSON *)want, "evidence");
        const cJSON *want_start = cJSON_GetObjectItemCaseSensitive((cJSON *)want, "start_ms");
        const cJSON *want_end = cJSON_GetObjectItemCaseSensitive((cJSON *)want, "end_ms");

        (void)want_ev;
        (void)gi;
        if (cJSON_IsNumber(tol_item)) {
            tol = tol_item->valuedouble;
        }
        for (got = got_arr != NULL ? got_arr->child : NULL; got != NULL; got = got->next, oi++) {
            const cJSON *ev;
            const cJSON *start;
            const cJSON *end;
            const char *want_id;

            if (used[oi]) {
                continue;
            }
            if (strcmp(json_str(got, "method"), json_str(want, "method")) != 0 ||
                strcmp(json_str(got, "metric"), json_str(want, "metric")) != 0 ||
                strcmp(json_str(got, "scope"), json_str(want, "scope")) != 0) {
                continue;
            }
            if (!pid_equal(cJSON_GetObjectItemCaseSensitive((cJSON *)got, "pid"),
                           cJSON_GetObjectItemCaseSensitive((cJSON *)want, "pid"))) {
                continue;
            }
            want_id = json_str(want, "id");
            if (want_id[0] != '\0' && strcmp(json_str(got, "id"), want_id) != 0) {
                continue;
            }
            ev = cJSON_GetObjectItemCaseSensitive((cJSON *)got, "evidence");
            start = cJSON_IsObject(ev) ? cJSON_GetObjectItemCaseSensitive((cJSON *)ev, "start_ms") : NULL;
            end = cJSON_IsObject(ev) ? cJSON_GetObjectItemCaseSensitive((cJSON *)ev, "end_ms") : NULL;
            if (!cJSON_IsNumber(start) || !cJSON_IsNumber(end) || !cJSON_IsNumber(want_start) ||
                !cJSON_IsNumber(want_end) || !near_u64(start->valuedouble, want_start->valuedouble, tol) ||
                !near_u64(end->valuedouble, want_end->valuedouble, tol)) {
                fprintf(stderr, "time mismatch for %s %s start %.0f end %.0f\n", json_str(want, "method"),
                        json_str(want, "id"), cJSON_IsNumber(start) ? start->valuedouble : -1,
                        cJSON_IsNumber(end) ? end->valuedouble : -1);
                continue;
            }
            used[oi] = 1;
            found = 1;
            break;
        }
        if (!found) {
            fprintf(stderr, "missing golden anomaly %s %s %s\n", json_str(want, "id"), json_str(want, "method"),
                    json_str(want, "metric"));
            g_assert_fails++;
        }
    }
    if (used != NULL && got_arr != NULL) {
        const cJSON *got;
        int oi;

        for (got = got_arr->child, oi = 0; got != NULL; got = got->next, oi++) {
            if (!used[oi]) {
                fprintf(stderr, "unexpected anomaly %s %s %s\n", json_str(got, "id"), json_str(got, "method"),
                        json_str(got, "metric"));
                g_assert_fails++;
            }
        }
    }
    if (g_assert_fails != 0) {
        dump_anomalies(got_arr);
    }
    ASSERT_EQ_INT(count_substr(html, "class=\"anomaly\""), 3);
    ASSERT_TRUE(strstr(html, "spike") != NULL);
    ASSERT_TRUE(strstr(html, "error_burst") != NULL);
    ASSERT_TRUE(strstr(html, "leak") != NULL);
    ASSERT_TRUE(strstr(html, "Evidence") != NULL);
    ASSERT_TRUE(strstr(html, "Explanation") != NULL);
    ASSERT_TRUE(strstr(html, "mock provider") != NULL);

done:
    free(used);
    cJSON_Delete(golden);
    cJSON_Delete(anom);
    cJSON_Delete(meta);
    free(golden_text);
    free(anom_text);
    free(meta_text);
    free(html);
    if (g_assert_fails != 0) {
        fprintf(stderr, "replay golden test failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("replay golden passed\n");
    return 0;
}
