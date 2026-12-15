#include "llm_internal.h"
#include "json_util.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int prompt_name(const char *system, char *out, size_t out_sz)
{
    size_t n;
    size_t i;
    const char *start;
    const char *end;

    if (system == NULL || out_sz < 2) {
        return -1;
    }
    start = system;
    while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
        start++;
    }
    end = start;
    while (*end != '\0' && *end != '\r' && *end != '\n') {
        end++;
    }
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
        end--;
    }
    n = (size_t)(end - start);
    if (n == 0 || n >= out_sz || n > 64) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        char c = start[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) {
            return -1;
        }
    }
    memcpy(out, start, n);
    out[n] = '\0';
    if (strstr(out, "..") != NULL) {
        return -1;
    }
    return 0;
}

static int next_index(llm_t *llm, const char *name)
{
    int i;

    for (i = 0; i < llm->mock_name_count; i++) {
        if (strcmp(llm->mock_names[i], name) == 0) {
            return llm->mock_index[i]++;
        }
    }
    if (llm->mock_name_count >= 16) {
        return -1;
    }
    i = llm->mock_name_count++;
    memcpy(llm->mock_names[i], name, strlen(name) + 1);
    llm->mock_index[i] = 1;
    return 0;
}

static int append_item(char ***items, int *count, int *cap, char *text)
{
    char **grown;
    int ncap;

    if (*count >= *cap) {
        ncap = (*cap == 0) ? 4 : (*cap * 2);
        grown = (char **)realloc(*items, (size_t)ncap * sizeof(char *));
        if (grown == NULL) {
            return -1;
        }
        *items = grown;
        *cap = ncap;
    }
    (*items)[*count] = text;
    (*count)++;
    return 0;
}

static void free_items(char **items, int count)
{
    int i;

    if (items == NULL) {
        return;
    }
    for (i = 0; i < count; i++) {
        free(items[i]);
    }
    free(items);
}

static int load_jsonl(const char *path, char ***items, int *count)
{
    char *text;
    char *line;
    char *next;
    int cap = 0;
    cJSON *parsed;
    char *stored;

    *items = NULL;
    *count = 0;
    text = json_util_read_file(path, 1024 * 1024, NULL);
    if (text == NULL) {
        return -1;
    }
    line = text;
    while (line != NULL && *line != '\0') {
        next = strchr(line, '\n');
        if (next != NULL) {
            *next = '\0';
            next++;
        }
        if (line[0] != '\0' && !(line[0] == '\r' && line[1] == '\0')) {
            size_t len = strlen(line);
            if (len > 0 && line[len - 1] == '\r') {
                line[len - 1] = '\0';
            }
            if (line[0] != '\0') {
                parsed = cJSON_Parse(line);
                if (parsed != NULL && cJSON_IsString(parsed) && parsed->valuestring != NULL) {
                    stored = json_util_strdup(parsed->valuestring);
                } else {
                    stored = json_util_strdup(line);
                }
                cJSON_Delete(parsed);
                if (stored == NULL || append_item(items, count, &cap, stored) != 0) {
                    free(stored);
                    free_items(*items, *count);
                    *items = NULL;
                    *count = 0;
                    free(text);
                    return -1;
                }
            }
        }
        line = next;
    }
    free(text);
    return 0;
}

static int load_json_file(const char *path, char ***items, int *count)
{
    char *text;
    cJSON *root;
    const cJSON *item;
    int cap = 0;
    char *stored;

    *items = NULL;
    *count = 0;
    text = json_util_read_file(path, 1024 * 1024, NULL);
    if (text == NULL) {
        return -1;
    }
    root = cJSON_Parse(text);
    free(text);
    if (root == NULL) {
        return -1;
    }
    if (cJSON_IsArray(root)) {
        for (item = root->child; item != NULL; item = item->next) {
            if (cJSON_IsString(item) && item->valuestring != NULL) {
                stored = json_util_strdup(item->valuestring);
            } else {
                stored = cJSON_PrintUnformatted(item);
            }
            if (stored == NULL || append_item(items, count, &cap, stored) != 0) {
                free(stored);
                free_items(*items, *count);
                *items = NULL;
                *count = 0;
                cJSON_Delete(root);
                return -1;
            }
        }
    } else if (cJSON_IsString(root) && root->valuestring != NULL) {
        stored = json_util_strdup(root->valuestring);
        if (stored == NULL || append_item(items, count, &cap, stored) != 0) {
            free(stored);
            cJSON_Delete(root);
            return -1;
        }
    } else {
        stored = cJSON_PrintUnformatted(root);
        if (stored == NULL || append_item(items, count, &cap, stored) != 0) {
            free(stored);
            cJSON_Delete(root);
            return -1;
        }
    }
    cJSON_Delete(root);
    return 0;
}

static void join_path(char *dst, size_t dst_sz, const char *dir, const char *name, const char *ext)
{
    size_t n = strlen(dir);
    int slash = (n > 0 && (dir[n - 1] == '/' || dir[n - 1] == '\\'));

    snprintf(dst, dst_sz, slash ? "%s%s%s" : "%s/%s%s", dir, name, ext);
}

static void append_template_insight(cJSON *insights, const cJSON *anom)
{
    cJSON *item;
    cJSON *ev;
    const cJSON *id;
    const cJSON *method;
    const cJSON *metric;
    const cJSON *score;
    char explanation[512];
    char recommendation[256];

    if (!cJSON_IsObject(anom) || insights == NULL) {
        return;
    }
    id = cJSON_GetObjectItemCaseSensitive(anom, "id");
    method = cJSON_GetObjectItemCaseSensitive(anom, "method");
    metric = cJSON_GetObjectItemCaseSensitive(anom, "metric");
    score = cJSON_GetObjectItemCaseSensitive(anom, "score");
    ev = cJSON_GetObjectItemCaseSensitive(anom, "evidence");
    if (!cJSON_IsString(id) || id->valuestring == NULL) {
        return;
    }
    item = cJSON_CreateObject();
    if (item == NULL) {
        return;
    }
    cJSON_AddStringToObject(item, "anomaly_id", id->valuestring);
    cJSON_AddStringToObject(item, "severity", "info");
    if (cJSON_IsString(method) && method->valuestring != NULL &&
        strcmp(method->valuestring, "leak") == 0 && cJSON_IsObject(ev)) {
        const cJSON *slope = cJSON_GetObjectItemCaseSensitive(ev, "slope");
        const cJSON *rise = cJSON_GetObjectItemCaseSensitive(ev, "rise_ratio");
        const cJSON *rho = cJSON_GetObjectItemCaseSensitive(ev, "spearman_rho");

        snprintf(explanation, sizeof(explanation),
                 "mock provider, not an LLM: %s on %s; slope=%.6f rise_ratio=%.4f spearman_rho=%.4f "
                 "score=%.4f",
                 method->valuestring,
                 cJSON_IsString(metric) && metric->valuestring ? metric->valuestring : "metric",
                 cJSON_IsNumber(slope) ? slope->valuedouble : 0.0,
                 cJSON_IsNumber(rise) ? rise->valuedouble : 0.0,
                 cJSON_IsNumber(rho) ? rho->valuedouble : 0.0,
                 cJSON_IsNumber(score) ? score->valuedouble : 0.0);
        snprintf(recommendation, sizeof(recommendation),
                 "mock provider, not an LLM: compare RSS with a baseline");
    } else if (cJSON_IsString(method) && method->valuestring != NULL &&
               strcmp(method->valuestring, "spike") == 0 && cJSON_IsObject(ev)) {
        const cJSON *z = cJSON_GetObjectItemCaseSensitive(ev, "z");
        const cJSON *median = cJSON_GetObjectItemCaseSensitive(ev, "median");
        const cJSON *peak = cJSON_GetObjectItemCaseSensitive(ev, "peak_value");

        snprintf(explanation, sizeof(explanation),
                 "mock provider, not an LLM: %s on %s; z=%.6f median=%.6f peak=%.6f score=%.4f",
                 method->valuestring,
                 cJSON_IsString(metric) && metric->valuestring ? metric->valuestring : "metric",
                 cJSON_IsNumber(z) ? z->valuedouble : 0.0,
                 cJSON_IsNumber(median) ? median->valuedouble : 0.0,
                 cJSON_IsNumber(peak) ? peak->valuedouble : 0.0,
                 cJSON_IsNumber(score) ? score->valuedouble : 0.0);
        snprintf(recommendation, sizeof(recommendation),
                 "mock provider, not an LLM: inspect the peak interval");
    } else {
        snprintf(explanation, sizeof(explanation),
                 "mock provider, not an LLM: %s on %s; score=%.4f",
                 cJSON_IsString(method) && method->valuestring ? method->valuestring : "anomaly",
                 cJSON_IsString(metric) && metric->valuestring ? metric->valuestring : "metric",
                 cJSON_IsNumber(score) ? score->valuedouble : 0.0);
        snprintf(recommendation, sizeof(recommendation),
                 "mock provider, not an LLM: review detector evidence");
    }
    cJSON_AddStringToObject(item, "explanation", explanation);
    cJSON_AddStringToObject(item, "recommendation", recommendation);
    cJSON_AddItemToArray(insights, item);
}

static char *build_explain_from_user(const char *user, const char *fixture_path)
{
    cJSON *root;
    cJSON *out;
    cJSON *insights;
    cJSON *anoms;
    cJSON *item;
    char *text;
    FILE *probe;

    root = cJSON_Parse(user != NULL ? user : "{}");
    if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        root = cJSON_CreateObject();
    }
    out = cJSON_CreateObject();
    insights = cJSON_AddArrayToObject(out, "insights");
    if (out == NULL || insights == NULL) {
        cJSON_Delete(root);
        cJSON_Delete(out);
        return NULL;
    }
    cJSON_AddStringToObject(out, "summary", "mock provider, not an LLM: session summary from detector stats");
    anoms = cJSON_GetObjectItemCaseSensitive(root, "anomalies");
    if (cJSON_IsArray(anoms)) {
        for (item = anoms->child; item != NULL; item = item->next) {
            append_template_insight(insights, item);
        }
    }
    /* Optional fixture may append unknown ids so grounding tests still apply. */
    probe = fopen(fixture_path, "rb");
    if (probe != NULL) {
        char *fx_text;
        cJSON *fx;

        fclose(probe);
        fx_text = json_util_read_file(fixture_path, 1024 * 1024, NULL);
        fx = fx_text != NULL ? cJSON_Parse(fx_text) : NULL;
        free(fx_text);
        if (fx != NULL && cJSON_IsObject(fx)) {
            cJSON *fx_insights = cJSON_GetObjectItemCaseSensitive(fx, "insights");
            cJSON *fx_item;

            if (cJSON_IsArray(fx_insights)) {
                for (fx_item = fx_insights->child; fx_item != NULL; fx_item = fx_item->next) {
                    const cJSON *fid = cJSON_GetObjectItemCaseSensitive(fx_item, "anomaly_id");
                    int known = 0;
                    cJSON *have;

                    if (!cJSON_IsString(fid) || fid->valuestring == NULL) {
                        continue;
                    }
                    for (have = insights->child; have != NULL; have = have->next) {
                        const cJSON *hid = cJSON_GetObjectItemCaseSensitive(have, "anomaly_id");

                        if (cJSON_IsString(hid) && hid->valuestring != NULL &&
                            strcmp(hid->valuestring, fid->valuestring) == 0) {
                            known = 1;
                            break;
                        }
                    }
                    if (!known) {
                        cJSON_AddItemToArray(insights, cJSON_Duplicate(fx_item, 1));
                    }
                }
            }
        }
        cJSON_Delete(fx);
    }
    text = cJSON_PrintUnformatted(out);
    cJSON_Delete(root);
    cJSON_Delete(out);
    return text;
}

int llm_mock_complete(llm_t *llm, const char *system, const char *user,
                      char **out_text, size_t *out_len)
{
    char name[65];
    char path[768];
    char **items = NULL;
    int count = 0;
    int index;
    int single = 0;
    char *chosen;
    size_t len;
    FILE *probe;

    if (out_text != NULL) {
        *out_text = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0;
    }
    llm->last_header_count = 0;
    if (prompt_name(system, name, sizeof(name)) != 0) {
        llm_set_error(llm, "mock provider keys fixtures by system-prompt name");
        return LLM_ERR_FIXTURE;
    }

    if (strcmp(name, "explain") == 0) {
        char *built;

        join_path(path, sizeof(path), llm->cfg.fixture_dir, name, ".json");
        built = build_explain_from_user(user, path);
        if (built == NULL) {
            llm_set_error(llm, "out of memory");
            return LLM_ERR_NOMEM;
        }
        snprintf(llm->header_names[0], sizeof(llm->header_names[0]), "%s", "X-Mock-Fixture");
        snprintf(llm->header_values[0], sizeof(llm->header_values[0]), "%s", name);
        llm->last_headers[0].name = llm->header_names[0];
        llm->last_headers[0].value = llm->header_values[0];
        llm->last_header_count = 1;
        *out_text = built;
        if (out_len != NULL) {
            *out_len = strlen(built);
        }
        return LLM_OK;
    }

    join_path(path, sizeof(path), llm->cfg.fixture_dir, name, ".jsonl");
    probe = fopen(path, "rb");
    if (probe != NULL) {
        fclose(probe);
        if (load_jsonl(path, &items, &count) != 0) {
            llm_set_error(llm, "failed to read mock fixture");
            return LLM_ERR_FIXTURE;
        }
    } else {
        join_path(path, sizeof(path), llm->cfg.fixture_dir, name, ".json");
        if (load_json_file(path, &items, &count) != 0) {
            llm_set_error(llm, "mock fixture not found for system-prompt name");
            return LLM_ERR_FIXTURE;
        }
        single = (count == 1);
    }

    index = next_index(llm, name);
    if (index < 0) {
        free_items(items, count);
        llm_set_error(llm, "too many mock fixture names");
        return LLM_ERR_FIXTURE;
    }
    if (count <= 0) {
        free_items(items, count);
        llm_set_error(llm, "mock fixture is empty");
        return LLM_ERR_FIXTURE;
    }
    if (single) {
        index = 0;
    } else if (index >= count) {
        /* A lone object fixture is reusable; a sequence is not. */
        if (count == 1) {
            index = 0;
        } else {
            free_items(items, count);
            llm_set_error(llm, "mock fixture sequence exhausted");
            return LLM_ERR_FIXTURE;
        }
    }

    snprintf(llm->header_names[0], sizeof(llm->header_names[0]), "%s", "X-Mock-Fixture");
    snprintf(llm->header_values[0], sizeof(llm->header_values[0]), "%s", name);
    llm->last_headers[0].name = llm->header_names[0];
    llm->last_headers[0].value = llm->header_values[0];
    llm->last_header_count = 1;

    chosen = items[index];
    len = strlen(chosen);
    *out_text = json_util_strdup(chosen);
    free_items(items, count);
    if (*out_text == NULL) {
        llm_set_error(llm, "out of memory");
        return LLM_ERR_NOMEM;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return LLM_OK;
}
