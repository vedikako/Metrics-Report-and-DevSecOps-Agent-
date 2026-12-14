#include "json_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *json_util_strdup(const char *s)
{
    size_t n;
    char *out;

    if (s == NULL) {
        s = "";
    }
    n = strlen(s);
    out = (char *)malloc(n + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, s, n + 1);
    return out;
}

char *json_util_read_file(const char *path, size_t max_bytes, size_t *out_len)
{
    FILE *f;
    long sz;
    char *buf;
    size_t nread;

    if (path == NULL) {
        return NULL;
    }
    f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    sz = ftell(f);
    if (sz < 0 || (size_t)sz > max_bytes) {
        fclose(f);
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    buf = (char *)malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    nread = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (nread != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[nread] = '\0';
    if (out_len != NULL) {
        *out_len = nread;
    }
    return buf;
}

static char *strip_model_text(const char *text)
{
    const char *start;
    const char *end;
    const char *body;
    const char *close;
    size_t n;
    char *out;

    if (text == NULL) {
        text = "";
    }
    start = text;
    if ((unsigned char)start[0] == 0xEF &&
        (unsigned char)start[1] == 0xBB &&
        (unsigned char)start[2] == 0xBF) {
        start += 3;
    }
    while (*start == ' ' || *start == '\t' || *start == '\r' || *start == '\n') {
        start++;
    }
    end = start + strlen(start);
    while (end > start &&
           (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
        end--;
    }

    body = start;
    if ((size_t)(end - start) >= 3 && start[0] == '`' && start[1] == '`' && start[2] == '`') {
        body = start + 3;
        while (body < end && *body != '\n' && *body != '\r') {
            body++;
        }
        while (body < end && (*body == '\n' || *body == '\r')) {
            body++;
        }
        close = end;
        if ((size_t)(end - body) >= 3 && end[-1] == '`' && end[-2] == '`' && end[-3] == '`') {
            close = end - 3;
        }
        start = body;
        end = close;
        while (end > start &&
               (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) {
            end--;
        }
    }

    n = (size_t)(end - start);
    out = (char *)malloc(n + 1);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, start, n);
    out[n] = '\0';
    return out;
}

cJSON *json_util_parse_model(const char *text, char *err, size_t err_sz)
{
    char *clean;
    cJSON *parsed;
    const char *perr;
    size_t snippet_len;
    char snippet[48];

    if (err != NULL && err_sz > 0) {
        err[0] = '\0';
    }
    clean = strip_model_text(text);
    if (clean == NULL) {
        if (err != NULL && err_sz > 0) {
            snprintf(err, err_sz, "out of memory while parsing JSON");
        }
        return NULL;
    }
    parsed = cJSON_ParseWithOpts(clean, NULL, 1);
    if (parsed == NULL) {
        perr = cJSON_GetErrorPtr();
        snippet[0] = '\0';
        if (perr != NULL) {
            snippet_len = strlen(perr);
            if (snippet_len > sizeof(snippet) - 1) {
                snippet_len = sizeof(snippet) - 1;
            }
            memcpy(snippet, perr, snippet_len);
            snippet[snippet_len] = '\0';
        }
        if (err != NULL && err_sz > 0) {
            snprintf(err, err_sz, "invalid JSON near: %s", snippet[0] ? snippet : clean);
        }
        free(clean);
        return NULL;
    }
    free(clean);
    return parsed;
}

static int check_enums(const cJSON *node, const cJSON *enums, char *err, size_t err_sz)
{
    const cJSON *child;
    const cJSON *allowed;
    const cJSON *opt;
    int ok;

    if (node == NULL || enums == NULL) {
        return 0;
    }
    if (cJSON_IsObject(node)) {
        for (child = node->child; child != NULL; child = child->next) {
            if (child->string != NULL) {
                allowed = cJSON_GetObjectItemCaseSensitive(enums, child->string);
                if (allowed != NULL && cJSON_IsArray(allowed)) {
                    if (!cJSON_IsString(child) || child->valuestring == NULL) {
                        snprintf(err, err_sz, "enum %s must be a string", child->string);
                        return -1;
                    }
                    ok = 0;
                    for (opt = allowed->child; opt != NULL; opt = opt->next) {
                        if (cJSON_IsString(opt) && opt->valuestring != NULL &&
                            strcmp(opt->valuestring, child->valuestring) == 0) {
                            ok = 1;
                            break;
                        }
                    }
                    if (!ok) {
                        snprintf(err, err_sz, "enum %s value \"%s\" is not allowed",
                                 child->string, child->valuestring);
                        return -1;
                    }
                }
            }
            if (check_enums(child, enums, err, err_sz) != 0) {
                return -1;
            }
        }
    } else if (cJSON_IsArray(node)) {
        for (child = node->child; child != NULL; child = child->next) {
            if (check_enums(child, enums, err, err_sz) != 0) {
                return -1;
            }
        }
    }
    return 0;
}

int json_util_validate(const cJSON *root, const char *schema_hint, char *err, size_t err_sz)
{
    cJSON *schema;
    const cJSON *required;
    const cJSON *enums;
    const cJSON *item;
    const char *key;

    if (err != NULL && err_sz > 0) {
        err[0] = '\0';
    }
    if (schema_hint == NULL || schema_hint[0] == '\0') {
        return 0;
    }
    schema = cJSON_Parse(schema_hint);
    if (schema == NULL || !cJSON_IsObject(schema)) {
        snprintf(err, err_sz, "invalid schema hint");
        cJSON_Delete(schema);
        return -1;
    }

    required = cJSON_GetObjectItemCaseSensitive(schema, "required");
    if (required != NULL) {
        if (!cJSON_IsArray(required)) {
            snprintf(err, err_sz, "schema required must be an array");
            cJSON_Delete(schema);
            return -1;
        }
        if (!cJSON_IsObject(root)) {
            snprintf(err, err_sz, "JSON root must be an object");
            cJSON_Delete(schema);
            return -1;
        }
        for (item = required->child; item != NULL; item = item->next) {
            if (!cJSON_IsString(item) || item->valuestring == NULL) {
                snprintf(err, err_sz, "schema required entry must be a string");
                cJSON_Delete(schema);
                return -1;
            }
            key = item->valuestring;
            if (!cJSON_HasObjectItem(root, key)) {
                snprintf(err, err_sz, "missing required key: %s", key);
                cJSON_Delete(schema);
                return -1;
            }
        }
    }

    enums = cJSON_GetObjectItemCaseSensitive(schema, "enums");
    if (enums != NULL) {
        if (!cJSON_IsObject(enums)) {
            snprintf(err, err_sz, "schema enums must be an object");
            cJSON_Delete(schema);
            return -1;
        }
        if (check_enums(root, enums, err, err_sz) != 0) {
            cJSON_Delete(schema);
            return -1;
        }
    }

    cJSON_Delete(schema);
    return 0;
}
