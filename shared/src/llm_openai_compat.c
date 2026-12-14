#include "llm_internal.h"
#include "json_util.h"
#include "log.h"
#include "cJSON.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct http_buf {
    char *data;
    size_t len;
    size_t cap;
    int overflow;
    int nomem;
};

static size_t write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    struct http_buf *b = (struct http_buf *)userdata;
    size_t add;
    size_t ncap;
    char *nd;

    if (size != 0 && nmemb > (size_t)-1 / size) {
        b->overflow = 1;
        return 0;
    }
    add = size * nmemb;
    if (b->len + add > LLM_RESPONSE_CAP) {
        b->overflow = 1;
        return 0;
    }
    if (b->len + add + 1 > b->cap) {
        ncap = b->cap ? b->cap * 2 : 4096;
        while (ncap < b->len + add + 1) {
            ncap *= 2;
        }
        if (ncap > (size_t)LLM_RESPONSE_CAP + 1) {
            ncap = (size_t)LLM_RESPONSE_CAP + 1;
        }
        nd = (char *)realloc(b->data, ncap);
        if (nd == NULL) {
            b->nomem = 1;
            return 0;
        }
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, ptr, add);
    b->len += add;
    b->data[b->len] = '\0';
    return add;
}

static void build_url(char *url, size_t url_sz, const char *base)
{
    size_t n;
    int slash;

    if (base == NULL) {
        base = "";
    }
    if (strstr(base, "/chat/completions") != NULL) {
        snprintf(url, url_sz, "%s", base);
        return;
    }
    n = strlen(base);
    slash = (n > 0 && base[n - 1] == '/');
    if (slash) {
        snprintf(url, url_sz, "%schat/completions", base);
    } else {
        snprintf(url, url_sz, "%s/chat/completions", base);
    }
}

static char *extract_content(const char *body, char *err, size_t err_sz)
{
    cJSON *root;
    const cJSON *choices;
    const cJSON *first;
    const cJSON *message;
    const cJSON *content;
    const cJSON *part;
    char *joined = NULL;
    size_t total = 0;
    char *piece;

    root = cJSON_Parse(body ? body : "");
    if (root == NULL) {
        snprintf(err, err_sz, "provider response is not JSON");
        return NULL;
    }
    choices = cJSON_GetObjectItemCaseSensitive(root, "choices");
    if (!cJSON_IsArray(choices) || cJSON_GetArraySize(choices) < 1) {
        snprintf(err, err_sz, "provider response missing choices");
        cJSON_Delete(root);
        return NULL;
    }
    first = cJSON_GetArrayItem(choices, 0);
    message = first ? cJSON_GetObjectItemCaseSensitive(first, "message") : NULL;
    content = message ? cJSON_GetObjectItemCaseSensitive(message, "content") : NULL;
    if (cJSON_IsString(content) && content->valuestring != NULL) {
        piece = json_util_strdup(content->valuestring);
        cJSON_Delete(root);
        if (piece == NULL) {
            snprintf(err, err_sz, "out of memory");
        }
        return piece;
    }
    if (cJSON_IsArray(content)) {
        for (part = content->child; part != NULL; part = part->next) {
            const cJSON *text = cJSON_GetObjectItemCaseSensitive(part, "text");
            size_t add;
            char *grown;
            if (!cJSON_IsString(text) || text->valuestring == NULL) {
                continue;
            }
            add = strlen(text->valuestring);
            grown = (char *)realloc(joined, total + add + 1);
            if (grown == NULL) {
                free(joined);
                cJSON_Delete(root);
                snprintf(err, err_sz, "out of memory");
                return NULL;
            }
            joined = grown;
            memcpy(joined + total, text->valuestring, add);
            total += add;
            joined[total] = '\0';
        }
        cJSON_Delete(root);
        if (joined == NULL) {
            snprintf(err, err_sz, "provider response missing message content");
        }
        return joined;
    }
    snprintf(err, err_sz, "provider response missing message content");
    cJSON_Delete(root);
    return NULL;
}

int llm_openai_complete(llm_t *llm, const char *system, const char *user,
                        char **out_text, size_t *out_len)
{
    CURL *curl;
    CURLcode rc;
    struct curl_slist *hdrs = NULL;
    struct http_buf buf;
    cJSON *req;
    cJSON *messages;
    cJSON *msg;
    char *payload;
    char url[768];
    char auth[640];
    char err[256];
    long status = 0;
    char *content;
    int result = LLM_ERR_PROVIDER;

    if (out_text != NULL) {
        *out_text = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0;
    }

    req = cJSON_CreateObject();
    if (req == NULL) {
        llm_set_error(llm, "out of memory");
        return LLM_ERR_NOMEM;
    }
    cJSON_AddStringToObject(req, "model", llm->cfg.model);
    cJSON_AddNumberToObject(req, "temperature", 0);
    messages = cJSON_AddArrayToObject(req, "messages");
    msg = cJSON_CreateObject();
    cJSON_AddStringToObject(msg, "role", "system");
    cJSON_AddStringToObject(msg, "content", system ? system : "");
    cJSON_AddItemToArray(messages, msg);
    msg = cJSON_CreateObject();
    cJSON_AddStringToObject(msg, "role", "user");
    cJSON_AddStringToObject(msg, "content", user ? user : "");
    cJSON_AddItemToArray(messages, msg);
    payload = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    if (payload == NULL) {
        llm_set_error(llm, "out of memory");
        return LLM_ERR_NOMEM;
    }

    curl = curl_easy_init();
    if (curl == NULL) {
        cJSON_free(payload);
        llm_set_error(llm, "curl_easy_init failed");
        return LLM_ERR_PROVIDER;
    }

    memset(&buf, 0, sizeof(buf));
    build_url(url, sizeof(url), llm->cfg.base_url);

    llm->last_header_count = 0;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    snprintf(llm->header_names[0], sizeof(llm->header_names[0]), "%s", "Content-Type");
    snprintf(llm->header_values[0], sizeof(llm->header_values[0]), "%s", "application/json");
    llm->last_headers[0].name = llm->header_names[0];
    llm->last_headers[0].value = llm->header_values[0];
    llm->last_header_count = 1;
    if (llm->cfg.api_key[0] != '\0') {
        snprintf(auth, sizeof(auth), "Authorization: Bearer %s", llm->cfg.api_key);
        hdrs = curl_slist_append(hdrs, auth);
        snprintf(llm->header_names[1], sizeof(llm->header_names[1]), "%s", "Authorization");
        snprintf(llm->header_values[1], sizeof(llm->header_values[1]), "Bearer %s", llm->cfg.api_key);
        llm->last_headers[1].name = llm->header_names[1];
        llm->last_headers[1].value = llm->header_values[1];
        llm->last_header_count = 2;
    }

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hdrs);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, payload);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)LLM_TIMEOUT_SEC);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long)LLM_TIMEOUT_SEC);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "incedo-llm/0.1");

    rc = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);

    if (buf.overflow) {
        llm_set_error(llm, "response exceeds 32 KB cap");
        result = LLM_ERR_TOO_LARGE;
        goto done;
    }
    if (buf.nomem) {
        llm_set_error(llm, "out of memory");
        result = LLM_ERR_NOMEM;
        goto done;
    }
    if (rc == CURLE_OPERATION_TIMEDOUT) {
        llm_set_error(llm, "LLM request timed out");
        result = LLM_ERR_TIMEOUT;
        goto done;
    }
    if (rc != CURLE_OK) {
        llm_set_error(llm, curl_easy_strerror(rc));
        result = LLM_ERR_PROVIDER;
        goto done;
    }
    if (status < 200 || status >= 300) {
        snprintf(err, sizeof(err), "LLM HTTP status %ld", status);
        llm_set_error(llm, err);
        result = LLM_ERR_PROVIDER;
        goto done;
    }

    content = extract_content(buf.data ? buf.data : "", err, sizeof(err));
    if (content == NULL) {
        llm_set_error(llm, err);
        result = LLM_ERR_PROVIDER;
        goto done;
    }
    if (strlen(content) > (size_t)LLM_RESPONSE_CAP) {
        free(content);
        llm_set_error(llm, "response exceeds 32 KB cap");
        result = LLM_ERR_TOO_LARGE;
        goto done;
    }
    *out_text = content;
    if (out_len != NULL) {
        *out_len = strlen(content);
    }
    result = LLM_OK;

done:
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    free(buf.data);
    cJSON_free(payload);
    return result;
}
