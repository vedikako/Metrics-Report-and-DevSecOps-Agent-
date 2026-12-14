#ifndef CONFIG_H
#define CONFIG_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct llm_config {
    char provider[64];
    char base_url[512];
    char model[128];
    char api_key[512];
    char fixture_dir[512];
    char log_path[512];
} llm_config;

/* Load config/llm.json when path is NULL, then apply LLM_PROVIDER,
 * LLM_BASE_URL, LLM_MODEL, and LLM_API_KEY when those variables are set
 * and non-empty. A missing file leaves the built-in defaults in place.
 * Returns 0 on success and -1 on a malformed file or an oversized value. */
int config_load(llm_config *cfg, const char *path);

#ifdef __cplusplus
}
#endif

#endif
