#include "assert_harness.h"
#include "config.h"
#include "llm.h"
#include "cJSON.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    llm_config cfg;
    llm_t *llm;
    cJSON *out = NULL;
    const cJSON *summary;
    const cJSON *severity;
    const cJSON *insights;
    int rc;
    int calls;
    const char *fixture_dir;
    const char *schema =
        "{\"required\":[\"summary\",\"severity\",\"insights\"],"
        "\"enums\":{\"severity\":[\"info\",\"warning\",\"high\"]}}";

    if (argc < 2 || argv[1] == NULL || argv[1][0] == '\0') {
        fprintf(stderr, "usage: test_llm_retry <fixture-dir>\n");
        return 1;
    }
    fixture_dir = argv[1];

    ASSERT_EQ_INT(config_load(&cfg, "config/llm.json"), 0);
    snprintf(cfg.provider, sizeof(cfg.provider), "%s", "mock");
    snprintf(cfg.model, sizeof(cfg.model), "%s", "mock-model");
    snprintf(cfg.fixture_dir, sizeof(cfg.fixture_dir), "%s", fixture_dir);
    snprintf(cfg.log_path, sizeof(cfg.log_path), "%s", "llm_retry.jsonl");
    snprintf(cfg.api_key, sizeof(cfg.api_key), "%s", "");

    llm = llm_create(&cfg);
    ASSERT_TRUE(llm != NULL);
    if (llm == NULL) {
        return 1;
    }

    rc = llm_complete_json(llm, "explain_retry", "summarize the session", schema, &out);
    calls = llm_mock_calls(llm);

    ASSERT_EQ_INT(rc, LLM_OK);
    ASSERT_EQ_INT(calls, 2);
    ASSERT_TRUE(out != NULL);
    ASSERT_TRUE(strstr(llm_mock_last_user(llm), "Previous response was invalid:") != NULL);
    ASSERT_TRUE(strstr(llm_mock_last_user(llm), "invalid JSON") != NULL);

    if (out != NULL) {
        summary = cJSON_GetObjectItemCaseSensitive(out, "summary");
        severity = cJSON_GetObjectItemCaseSensitive(out, "severity");
        insights = cJSON_GetObjectItemCaseSensitive(out, "insights");
        ASSERT_TRUE(cJSON_IsString(summary));
        ASSERT_TRUE(cJSON_IsString(severity));
        ASSERT_TRUE(cJSON_IsArray(insights));
        if (cJSON_IsString(summary)) {
            ASSERT_STREQ(summary->valuestring, "session stable");
        }
        if (cJSON_IsString(severity)) {
            ASSERT_STREQ(severity->valuestring, "info");
        }
        cJSON_Delete(out);
    }

    llm_destroy(llm);

    if (g_assert_fails != 0) {
        fprintf(stderr, "llm_retry failed with %d assertion(s)\n", g_assert_fails);
        return 1;
    }
    printf("llm_retry: bad JSON fixture retried once; second fixture accepted; calls=%d\n",
           calls);
    return 0;
}
