#include "analyze.h"

#include "anomaly.h"
#include "csv_store.h"
#include "explain.h"
#include "report.h"
#include "summary.h"

#include "config.h"
#include "cJSON.h"
#include "json_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_err(char *err, size_t n, const char *msg)
{
    if (err == NULL || n == 0) {
        return;
    }
    snprintf(err, n, "%s", msg != NULL ? msg : "");
}

static int join_path(char *dst, size_t n, const char *dir, const char *leaf)
{
    int wrote = snprintf(dst, n, "%s/%s", dir, leaf);

    if (wrote < 0 || (size_t)wrote >= n) {
        return -1;
    }
    return 0;
}

static void copy_json_string(char *dst, size_t n, const cJSON *obj, const char *key)
{
    const cJSON *item;

    if (n == 0) {
        return;
    }
    dst[0] = '\0';
    if (obj == NULL) {
        return;
    }
    item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (cJSON_IsString(item) && item->valuestring != NULL) {
        snprintf(dst, n, "%s", item->valuestring);
    }
}

static void load_meta(const char *path, report_info *info, char *started, size_t started_n, char *stopped,
                      size_t stopped_n, char *pname, size_t pname_n)
{
    char *text;
    cJSON *root;
    const cJSON *interval;
    const cJSON *pid;

    info->interval_ms = 1000;
    info->pid_ok = 0;
    info->pid = 0;
    info->process_name = pname;
    info->started_utc = started;
    info->stopped_utc = stopped;
    started[0] = '\0';
    stopped[0] = '\0';
    pname[0] = '\0';
    text = json_util_read_file(path, 1024 * 1024, NULL);
    if (text == NULL) {
        return;
    }
    root = cJSON_Parse(text);
    free(text);
    if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return;
    }
    interval = cJSON_GetObjectItemCaseSensitive(root, "interval_ms");
    if (cJSON_IsNumber(interval) && interval->valuedouble > 0) {
        info->interval_ms = (int)interval->valuedouble;
    }
    pid = cJSON_GetObjectItemCaseSensitive(root, "pid");
    if (cJSON_IsNumber(pid) && pid->valuedouble > 0) {
        info->pid_ok = 1;
        info->pid = (unsigned long)pid->valuedouble;
    }
    copy_json_string(started, started_n, root, "started_utc");
    copy_json_string(stopped, stopped_n, root, "stopped_utc");
    copy_json_string(pname, pname_n, root, "process_name");
    cJSON_Delete(root);
}

static int patch_meta(const char *path, const report_info *info, size_t anomaly_count)
{
    char *text;
    cJSON *root;
    char *out;
    FILE *fp;
    char note[256];
    char suppressed_msg[128];
    int warmup;
    int rc = -1;

    text = json_util_read_file(path, 1024 * 1024, NULL);
    if (text == NULL) {
        root = cJSON_CreateObject();
    } else {
        root = cJSON_Parse(text);
        free(text);
        if (root == NULL || !cJSON_IsObject(root)) {
            cJSON_Delete(root);
            root = cJSON_CreateObject();
        }
    }
    if (root == NULL) {
        return -1;
    }
    warmup = report_spike_warmup_seconds(info);
    snprintf(note, sizeof(note),
             "Spike detection needs %d samples, so the first %d seconds were not analysed.",
             info->spike_min_samples > 0 ? info->spike_min_samples : 15, warmup);
    cJSON_DeleteItemFromObject(root, "spike_warmup_note");
    cJSON_AddStringToObject(root, "spike_warmup_note", note);
    cJSON_DeleteItemFromObject(root, "spike_min_samples");
    cJSON_AddNumberToObject(root, "spike_min_samples",
                            info->spike_min_samples > 0 ? info->spike_min_samples : 15);
    cJSON_DeleteItemFromObject(root, "anomalies_reported");
    cJSON_AddNumberToObject(root, "anomalies_reported", (double)anomaly_count);
    cJSON_DeleteItemFromObject(root, "anomalies_suppressed");
    cJSON_AddNumberToObject(root, "anomalies_suppressed", (double)info->suppressed);
    cJSON_DeleteItemFromObject(root, "suppressed_message");
    if (info->suppressed > 0) {
        snprintf(suppressed_msg, sizeof(suppressed_msg), "%llu more anomalies suppressed",
                 (unsigned long long)info->suppressed);
        cJSON_AddStringToObject(root, "suppressed_message", suppressed_msg);
    } else {
        cJSON_AddNullToObject(root, "suppressed_message");
    }
    out = cJSON_Print(root);
    cJSON_Delete(root);
    if (out == NULL) {
        return -1;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        cJSON_free(out);
        return -1;
    }
    if (fputs(out, fp) != EOF && fputc('\n', fp) != EOF && ferror(fp) == 0) {
        rc = 0;
    }
    if (fclose(fp) != 0) {
        rc = -1;
    }
    cJSON_free(out);
    return rc;
}

int analyze_run(const char *session_dir, char *err, size_t err_sz)
{
    char csv_path[1200];
    char meta_path[1200];
    char anom_path[1200];
    char sum_path[1200];
    char html_path[1200];
    char md_path[1200];
    char started[40];
    char stopped[40];
    char pname[260];
    stored_sample *rows = NULL;
    size_t count = 0;
    detector_config cfg;
    anomaly_list list;
    session_summary stats;
    explain_result explained;
    report_info info;
    llm_config lcfg;
    char *json = NULL;
    int rc = -1;

    memset(&list, 0, sizeof(list));
    memset(&explained, 0, sizeof(explained));
    memset(&info, 0, sizeof(info));
    if (session_dir == NULL || session_dir[0] == '\0') {
        set_err(err, err_sz, "session directory is required");
        return -1;
    }
    if (join_path(csv_path, sizeof(csv_path), session_dir, "samples.csv") != 0 ||
        join_path(meta_path, sizeof(meta_path), session_dir, "meta.json") != 0 ||
        join_path(anom_path, sizeof(anom_path), session_dir, "anomalies.json") != 0 ||
        join_path(sum_path, sizeof(sum_path), session_dir, "summary.json") != 0 ||
        join_path(html_path, sizeof(html_path), session_dir, "report.html") != 0 ||
        join_path(md_path, sizeof(md_path), session_dir, "report.md") != 0) {
        set_err(err, err_sz, "session path is too long");
        return -1;
    }
    if (csv_store_read(csv_path, &rows, &count) != 0) {
        set_err(err, err_sz, "could not read samples.csv");
        return -1;
    }
    info.session_dir = session_dir;
    info.rows = (unsigned long long)count;
    load_meta(meta_path, &info, started, sizeof(started), stopped, sizeof(stopped), pname, sizeof(pname));
    if (detector_config_load(&cfg, NULL) != 0) {
        set_err(err, err_sz, "could not read detector config");
        goto done;
    }
    info.spike_min_samples = cfg.spike_min_samples;
    if (anomaly_detect(rows, count, &cfg, &list) != 0) {
        set_err(err, err_sz, "anomaly detection failed");
        goto done;
    }
    info.suppressed = list.suppressed;
    if (anomaly_write_json(anom_path, &list) != 0) {
        set_err(err, err_sz, "could not write anomalies.json");
        goto done;
    }
    if (patch_meta(meta_path, &info, list.count) != 0) {
        set_err(err, err_sz, "could not update meta.json");
        goto done;
    }
    if (summary_build(&info, rows, count, &list, &stats, &json) != 0 || json == NULL) {
        set_err(err, err_sz, "could not build summary.json");
        goto done;
    }
    if (summary_write(sum_path, json) != 0) {
        set_err(err, err_sz, "could not write summary.json");
        goto done;
    }
    if (config_load(&lcfg, NULL) != 0) {
        set_err(err, err_sz, "could not load LLM config");
        goto done;
    }
    if (explain_run(&lcfg, "shared/prompts/explain.txt", json, &list, &explained) != 0) {
        set_err(err, err_sz, "explainer failed");
        goto done;
    }
    if (report_html_write(html_path, &info, rows, count, &stats, &list, explained.items, explained.count,
                          explained.summary) != 0) {
        set_err(err, err_sz, "could not write report.html");
        goto done;
    }
    if (report_md_write(md_path, &info, rows, count, &stats, &list, explained.items, explained.count,
                        explained.summary) != 0) {
        set_err(err, err_sz, "could not write report.md");
        goto done;
    }
    rc = 0;
    set_err(err, err_sz, "");

done:
    free(json);
    explain_result_free(&explained);
    anomaly_list_free(&list);
    csv_store_rows_free(rows);
    return rc;
}
