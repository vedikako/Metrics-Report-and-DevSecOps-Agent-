#include "config.h"
#include "json_util.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int copy_field(char *dst, size_t dst_sz, const char *src)
{
    size_t n;

    if (src == NULL) {
        return 0;
    }
    n = strlen(src);
    if (n >= dst_sz) {
        return -1;
    }
    memcpy(dst, src, n + 1);
    return 0;
}

static void set_defaults(llm_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    copy_field(cfg->provider, sizeof(cfg->provider), "openai_compat");
    copy_field(cfg->base_url, sizeof(cfg->base_url), "http://127.0.0.1:11434/v1");
    copy_field(cfg->model, sizeof(cfg->model), "qwen2.5:7b-instruct");
    copy_field(cfg->api_key, sizeof(cfg->api_key), "");
    copy_field(cfg->fixture_dir, sizeof(cfg->fixture_dir), "tests/fixtures/llm");
    copy_field(cfg->log_path, sizeof(cfg->log_path), "sessions/llm.jsonl");
}

static int overlay_string(cJSON *obj, const char *key, char *dst, size_t dst_sz)
{
    const cJSON *item;

    item = cJSON_GetObjectItemCaseSensitive(obj, key);
    if (item == NULL) {
        return 0;
    }
    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        return -1;
    }
    return copy_field(dst, dst_sz, item->valuestring);
}

static int apply_env(const char *name, char *dst, size_t dst_sz)
{
    const char *value = getenv(name);

    if (value == NULL || value[0] == '\0') {
        return 0;
    }
    return copy_field(dst, dst_sz, value);
}

int config_load(llm_config *cfg, const char *path)
{
    char *text;
    cJSON *root;
    const char *use_path;
    FILE *probe;

    if (cfg == NULL) {
        return -1;
    }
    set_defaults(cfg);
    use_path = (path != NULL && path[0] != '\0') ? path : "config/llm.json";

    probe = fopen(use_path, "rb");
    if (probe != NULL) {
        fclose(probe);
        text = json_util_read_file(use_path, 65536, NULL);
        if (text == NULL) {
            return -1;
        }
        root = cJSON_Parse(text);
        free(text);
        if (root == NULL || !cJSON_IsObject(root)) {
            cJSON_Delete(root);
            return -1;
        }
        if (overlay_string(root, "provider", cfg->provider, sizeof(cfg->provider)) != 0 ||
            overlay_string(root, "base_url", cfg->base_url, sizeof(cfg->base_url)) != 0 ||
            overlay_string(root, "model", cfg->model, sizeof(cfg->model)) != 0 ||
            overlay_string(root, "api_key", cfg->api_key, sizeof(cfg->api_key)) != 0 ||
            overlay_string(root, "fixture_dir", cfg->fixture_dir, sizeof(cfg->fixture_dir)) != 0 ||
            overlay_string(root, "log_path", cfg->log_path, sizeof(cfg->log_path)) != 0) {
            cJSON_Delete(root);
            return -1;
        }
        cJSON_Delete(root);
    }

    if (apply_env("LLM_PROVIDER", cfg->provider, sizeof(cfg->provider)) != 0 ||
        apply_env("LLM_BASE_URL", cfg->base_url, sizeof(cfg->base_url)) != 0 ||
        apply_env("LLM_MODEL", cfg->model, sizeof(cfg->model)) != 0 ||
        apply_env("LLM_API_KEY", cfg->api_key, sizeof(cfg->api_key)) != 0) {
        return -1;
    }
    return 0;
}
