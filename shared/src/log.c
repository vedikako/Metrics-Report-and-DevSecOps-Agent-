#include "log.h"
#include "json_util.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif

static char g_log_path[512] = "sessions/llm.jsonl";

void log_set_path(const char *path)
{
    size_t n;

    if (path == NULL || path[0] == '\0') {
        return;
    }
    n = strlen(path);
    if (n >= sizeof(g_log_path)) {
        return;
    }
    memcpy(g_log_path, path, n + 1);
}

static int ascii_tolower(int c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A' + 'a';
    }
    return c;
}

static int ascii_eq_ci(const char *a, const char *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    while (*a && *b) {
        if (ascii_tolower((unsigned char)*a) != ascii_tolower((unsigned char)*b)) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int ascii_contains_ci(const char *hay, const char *needle)
{
    size_t nlen;
    size_t i;
    size_t j;

    if (hay == NULL || needle == NULL) {
        return 0;
    }
    nlen = strlen(needle);
    if (nlen == 0) {
        return 1;
    }
    for (i = 0; hay[i] != '\0'; i++) {
        for (j = 0; j < nlen; j++) {
            if (hay[i + j] == '\0') {
                return 0;
            }
            if (ascii_tolower((unsigned char)hay[i + j]) !=
                ascii_tolower((unsigned char)needle[j])) {
                break;
            }
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

int log_header_is_secret(const char *name)
{
    if (name == NULL) {
        return 0;
    }
    if (ascii_eq_ci(name, "authorization") ||
        ascii_eq_ci(name, "proxy-authorization") ||
        ascii_eq_ci(name, "cookie") ||
        ascii_eq_ci(name, "set-cookie") ||
        ascii_eq_ci(name, "x-api-key") ||
        ascii_eq_ci(name, "api-key") ||
        ascii_eq_ci(name, "x-auth-token")) {
        return 1;
    }
    if (ascii_contains_ci(name, "authorization") ||
        ascii_contains_ci(name, "api-key") ||
        ascii_contains_ci(name, "api_key")) {
        return 1;
    }
    return 0;
}

static void ensure_parent(const char *path)
{
    char buf[512];
    size_t n;
    char *slash = NULL;
    char *p;

    n = strlen(path);
    if (n == 0 || n >= sizeof(buf)) {
        return;
    }
    memcpy(buf, path, n + 1);
    for (p = buf; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            slash = p;
        }
    }
    if (slash == NULL || slash == buf) {
        return;
    }
    *slash = '\0';
#ifdef _WIN32
    _mkdir(buf);
#else
    mkdir(buf, 0755);
#endif
}

static void utc_stamp(char *buf, size_t n)
{
    time_t t = time(NULL);
    struct tm tmv;
    struct tm *tmp = gmtime(&t);

    if (tmp != NULL) {
        tmv = *tmp;
    } else {
        memset(&tmv, 0, sizeof(tmv));
    }
    if (strftime(buf, n, "%Y-%m-%dT%H:%M:%SZ", &tmv) == 0 && n > 0) {
        buf[0] = '\0';
    }
}

void log_llm_call(const char *provider,
                  const char *model,
                  long latency_ms,
                  size_t request_bytes,
                  size_t response_bytes,
                  const char *reason,
                  const char *validation,
                  int attempt,
                  const log_header *headers,
                  size_t header_count)
{
    cJSON *root;
    cJSON *hdrs;
    char stamp[32];
    char *line;
    FILE *f;
    size_t i;
    const char *value;

    root = cJSON_CreateObject();
    if (root == NULL) {
        return;
    }
    utc_stamp(stamp, sizeof(stamp));
    cJSON_AddStringToObject(root, "ts", stamp);
    cJSON_AddStringToObject(root, "provider", provider ? provider : "");
    cJSON_AddStringToObject(root, "model", model ? model : "");
    cJSON_AddNumberToObject(root, "latency_ms", (double)latency_ms);
    cJSON_AddNumberToObject(root, "request_bytes", (double)request_bytes);
    cJSON_AddNumberToObject(root, "response_bytes", (double)response_bytes);
    cJSON_AddStringToObject(root, "reason", reason ? reason : "");
    cJSON_AddStringToObject(root, "validation", validation ? validation : "");
    cJSON_AddNumberToObject(root, "attempt", (double)attempt);

    hdrs = cJSON_AddObjectToObject(root, "headers");
    if (hdrs != NULL && headers != NULL) {
        for (i = 0; i < header_count; i++) {
            if (headers[i].name == NULL) {
                continue;
            }
            if (log_header_is_secret(headers[i].name)) {
                value = "[REDACTED]";
            } else {
                value = headers[i].value ? headers[i].value : "";
            }
            cJSON_AddStringToObject(hdrs, headers[i].name, value);
        }
    }

    line = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (line == NULL) {
        return;
    }

    ensure_parent(g_log_path);
    f = fopen(g_log_path, "ab");
    if (f != NULL) {
        fputs(line, f);
        fputc('\n', f);
        fclose(f);
    }
    cJSON_free(line);
}
