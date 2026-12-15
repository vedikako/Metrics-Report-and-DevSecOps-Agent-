#include "explain.h"

#include "json_util.h"
#include "llm.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *k_fallback =
    "explain\n"
    "Explain only the anomalies in the user message. Do not invent metrics, timestamps, "
    "counts, or causes that are not implied by the supplied statistics.\n"
    "Reply with JSON {\"summary\": string, \"insights\": [{\"anomaly_id\": string, "
    "\"explanation\": string, \"severity\": \"info\"|\"warning\"|\"high\", "
    "\"recommendation\": string}]}\n";

static const char *k_schema =
    "{\"required\":[\"summary\",\"insights\"],"
    "\"enums\":{\"severity\":[\"info\",\"warning\",\"high\"]}}";

static const char *k_unavailable = "narrative unavailable";

static int severity_ok(const char *s)
{
    return s != NULL &&
           (strcmp(s, "info") == 0 || strcmp(s, "warning") == 0 || strcmp(s, "high") == 0);
}

static void copy_text(char *dst, size_t n, const char *src)
{
    if (n == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, n, "%s", src);
}

static void set_unavailable(insight *item, const char *id)
{
    memset(item, 0, sizeof(*item));
    copy_text(item->anomaly_id, sizeof(item->anomaly_id), id);
    copy_text(item->severity, sizeof(item->severity), "info");
    copy_text(item->explanation, sizeof(item->explanation), k_unavailable);
    item->from_model = 0;
}

static char *load_prompt(const char *path)
{
    const char *use = (path != NULL && path[0] != '\0') ? path : "shared/prompts/explain.txt";
    char *text = json_util_read_file(use, 65536, NULL);

    if (text != NULL) {
        return text;
    }
    return json_util_strdup(k_fallback);
}

static int find_id(const anomaly_list *anomalies, const char *id)
{
    size_t i;

    if (id == NULL || anomalies == NULL) {
        return -1;
    }
    for (i = 0; i < anomalies->count; i++) {
        if (strcmp(anomalies->items[i].id, id) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static void apply_model(explain_result *out, const anomaly_list *anomalies, const cJSON *root)
{
    const cJSON *summary;
    const cJSON *insights;
    const cJSON *item;

    summary = cJSON_GetObjectItemCaseSensitive(root, "summary");
    if (cJSON_IsString(summary) && summary->valuestring != NULL) {
        copy_text(out->summary, sizeof(out->summary), summary->valuestring);
    } else {
        copy_text(out->summary, sizeof(out->summary), k_unavailable);
    }
    insights = cJSON_GetObjectItemCaseSensitive(root, "insights");
    if (!cJSON_IsArray(insights)) {
        return;
    }
    for (item = insights->child; item != NULL; item = item->next) {
        const cJSON *id;
        const cJSON *explanation;
        const cJSON *severity;
        const cJSON *recommendation;
        int index;

        if (!cJSON_IsObject(item)) {
            continue;
        }
        id = cJSON_GetObjectItemCaseSensitive(item, "anomaly_id");
        if (!cJSON_IsString(id) || id->valuestring == NULL) {
            continue;
        }
        index = find_id(anomalies, id->valuestring);
        if (index < 0 || out->items[index].from_model) {
            continue;
        }
        severity = cJSON_GetObjectItemCaseSensitive(item, "severity");
        explanation = cJSON_GetObjectItemCaseSensitive(item, "explanation");
        recommendation = cJSON_GetObjectItemCaseSensitive(item, "recommendation");
        if (!cJSON_IsString(severity) || !severity_ok(severity->valuestring)) {
            continue;
        }
        if (!cJSON_IsString(explanation) || explanation->valuestring == NULL) {
            continue;
        }
        copy_text(out->items[index].severity, sizeof(out->items[index].severity), severity->valuestring);
        copy_text(out->items[index].explanation, sizeof(out->items[index].explanation),
                  explanation->valuestring);
        if (cJSON_IsString(recommendation) && recommendation->valuestring != NULL) {
            copy_text(out->items[index].recommendation, sizeof(out->items[index].recommendation),
                      recommendation->valuestring);
        }
        out->items[index].from_model = 1;
    }
}

int explain_run(const llm_config *cfg, const char *prompt_path, const char *summary_json,
                const anomaly_list *anomalies, explain_result *out)
{
    size_t i;
    size_t n;
    char *prompt = NULL;
    llm_t *llm = NULL;
    cJSON *model = NULL;
    int rc;

    if (cfg == NULL || anomalies == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    n = anomalies->count;
    out->count = n;
    if (n == 0) {
        copy_text(out->summary, sizeof(out->summary), "No anomalies were detected.");
        out->llm_ok = 1;
        return 0;
    }
    out->items = (insight *)calloc(n, sizeof(*out->items));
    if (out->items == NULL) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        set_unavailable(&out->items[i], anomalies->items[i].id);
    }
    copy_text(out->summary, sizeof(out->summary), k_unavailable);
    prompt = load_prompt(prompt_path);
    if (prompt == NULL) {
        return 0;
    }
    llm = llm_create(cfg);
    if (llm == NULL) {
        free(prompt);
        return 0;
    }
    rc = llm_complete_json(llm, prompt, summary_json != NULL ? summary_json : "{}", k_schema, &model);
    free(prompt);
    llm_destroy(llm);
    if (rc != LLM_OK || model == NULL) {
        cJSON_Delete(model);
        out->llm_ok = 0;
        return 0;
    }
    out->llm_ok = 1;
    apply_model(out, anomalies, model);
    cJSON_Delete(model);
    return 0;
}

void explain_result_free(explain_result *out)
{
    if (out == NULL) {
        return;
    }
    free(out->items);
    out->items = NULL;
    out->count = 0;
}
