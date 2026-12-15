#include "csv_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

struct csv_store {
    FILE *fp;
};

static void format_f64(char *dst, size_t n, double v)
{
    char tmp[128];
    char *dot;
    char *end;

    if (n == 0) {
        return;
    }
    snprintf(tmp, sizeof(tmp), "%.6f", v);
    dot = strchr(tmp, '.');
    if (dot != NULL) {
        end = tmp + strlen(tmp);
        while (end > dot + 1 && end[-1] == '0') {
            end--;
            *end = '\0';
        }
        if (end > tmp && end[-1] == '.') {
            end[-1] = '\0';
        }
    }
    snprintf(dst, n, "%s", tmp);
}

static int needs_quotes(const char *s)
{
    size_t i;

    if (s == NULL) {
        return 0;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] == ',' || s[i] == '"' || s[i] == '\n' || s[i] == '\r') {
            return 1;
        }
    }
    return 0;
}

static int write_text(FILE *fp, const char *s)
{
    size_t i;

    if (s == NULL) {
        return 0;
    }
    if (!needs_quotes(s)) {
        return fputs(s, fp) == EOF ? -1 : 0;
    }
    if (fputc('"', fp) == EOF) {
        return -1;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] == '"') {
            if (fputc('"', fp) == EOF) {
                return -1;
            }
        }
        if (fputc(s[i], fp) == EOF) {
            return -1;
        }
    }
    if (fputc('"', fp) == EOF) {
        return -1;
    }
    return 0;
}

static int write_sep(FILE *fp, int *first)
{
    if (*first) {
        *first = 0;
        return 0;
    }
    return fputc(',', fp) == EOF ? -1 : 0;
}

static int write_f64(FILE *fp, const metric_f64 *m, int *first)
{
    char buf[128];

    if (write_sep(fp, first) != 0) {
        return -1;
    }
    if (m == NULL || !m->ok) {
        return 0;
    }
    format_f64(buf, sizeof(buf), m->value);
    return fputs(buf, fp) == EOF ? -1 : 0;
}

static int write_u64_ok(FILE *fp, int ok, uint64_t value, int *first)
{
    if (write_sep(fp, first) != 0) {
        return -1;
    }
    if (!ok) {
        return 0;
    }
    return fprintf(fp, "%" PRIu64, value) < 0 ? -1 : 0;
}

int csv_store_open(csv_store **out, const char *path)
{
    csv_store *store;
    FILE *fp;

    if (out == NULL || path == NULL || path[0] == '\0') {
        return -1;
    }
    *out = NULL;
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    if (fputs(CSV_STORE_HEADER, fp) == EOF || fputc('\n', fp) == EOF) {
        fclose(fp);
        return -1;
    }
    if (fflush(fp) != 0) {
        fclose(fp);
        return -1;
    }
    store = calloc(1, sizeof(*store));
    if (store == NULL) {
        fclose(fp);
        return -1;
    }
    store->fp = fp;
    *out = store;
    return 0;
}

int csv_store_append(csv_store *store, const stored_sample *row)
{
    int first = 1;

    if (store == NULL || store->fp == NULL || row == NULL) {
        return -1;
    }
    if (write_u64_ok(store->fp, 1, row->timestamp_ms, &first) != 0) {
        return -1;
    }
    if (write_sep(store->fp, &first) != 0 || write_text(store->fp, row->scope) != 0) {
        return -1;
    }
    if (write_u64_ok(store->fp, row->pid_ok, (uint64_t)row->pid, &first) != 0) {
        return -1;
    }
    if (write_sep(store->fp, &first) != 0 || write_text(store->fp, row->process_name) != 0) {
        return -1;
    }
    if (write_f64(store->fp, &row->cpu_percent, &first) != 0 ||
        write_u64_ok(store->fp, row->mem_rss_bytes.ok, row->mem_rss_bytes.value, &first) != 0 ||
        write_u64_ok(store->fp, row->mem_vms_bytes.ok, row->mem_vms_bytes.value, &first) != 0 ||
        write_f64(store->fp, &row->mem_percent, &first) != 0 ||
        write_f64(store->fp, &row->disk_read_bps, &first) != 0 ||
        write_f64(store->fp, &row->disk_write_bps, &first) != 0 ||
        write_f64(store->fp, &row->net_rx_bps, &first) != 0 ||
        write_f64(store->fp, &row->net_tx_bps, &first) != 0 ||
        write_f64(store->fp, &row->net_rx_pps, &first) != 0 ||
        write_f64(store->fp, &row->net_tx_pps, &first) != 0 ||
        write_f64(store->fp, &row->net_rx_errors, &first) != 0 ||
        write_f64(store->fp, &row->net_tx_errors, &first) != 0 ||
        write_f64(store->fp, &row->net_rx_drops, &first) != 0 ||
        write_f64(store->fp, &row->net_tx_drops, &first) != 0 ||
        write_u64_ok(store->fp, row->tcp_established.ok, row->tcp_established.value, &first) != 0) {
        return -1;
    }
    if (fputc('\n', store->fp) == EOF || fflush(store->fp) != 0) {
        return -1;
    }
    return 0;
}

void csv_store_close(csv_store *store)
{
    if (store == NULL) {
        return;
    }
    if (store->fp != NULL) {
        fclose(store->fp);
    }
    free(store);
}

enum {
    CSV_CELL = 512,
    CSV_FIELDS = 19
};

static int split_csv(const char *line, char out[CSV_FIELDS][CSV_CELL], int *nfields)
{
    int n = 0;
    const char *p = line;

    *nfields = 0;
    if (line == NULL) {
        return -1;
    }
    if (*p == '\0' || *p == '\n' || *p == '\r') {
        return 0;
    }
    while (*p != '\0' && *p != '\n' && *p != '\r') {
        size_t len = 0;
        char *dst;

        if (n >= CSV_FIELDS) {
            return -1;
        }
        dst = out[n];
        if (*p == '"') {
            p++;
            while (*p != '\0' && *p != '\n' && *p != '\r') {
                if (*p == '"') {
                    if (p[1] == '"') {
                        if (len + 1 >= CSV_CELL) {
                            return -1;
                        }
                        dst[len++] = '"';
                        p += 2;
                        continue;
                    }
                    p++;
                    break;
                }
                if (len + 1 >= CSV_CELL) {
                    return -1;
                }
                dst[len++] = *p++;
            }
        } else {
            while (*p != '\0' && *p != ',' && *p != '\n' && *p != '\r') {
                if (len + 1 >= CSV_CELL) {
                    return -1;
                }
                dst[len++] = *p++;
            }
        }
        dst[len] = '\0';
        n++;
        if (*p == ',') {
            p++;
            if (*p == '\0' || *p == '\n' || *p == '\r') {
                if (n >= CSV_FIELDS) {
                    return -1;
                }
                out[n][0] = '\0';
                n++;
                break;
            }
        } else {
            break;
        }
    }
    *nfields = n;
    return 0;
}

static int parse_u64_field(const char *s, int *ok, uint64_t *value)
{
    char *end;
    unsigned long long v;

    *ok = 0;
    *value = 0;
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    v = strtoull(s, &end, 10);
    if (end == s || *end != '\0') {
        return -1;
    }
    *ok = 1;
    *value = (uint64_t)v;
    return 0;
}

static int parse_f64_field(const char *s, metric_f64 *m)
{
    char *end;

    m->ok = 0;
    m->value = 0;
    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    m->value = strtod(s, &end);
    if (end == s || *end != '\0') {
        return -1;
    }
    m->ok = 1;
    return 0;
}

static int parse_row(char fields[CSV_FIELDS][CSV_CELL], stored_sample *row)
{
    uint64_t ts = 0;
    uint64_t pid = 0;
    int ts_ok = 0;
    int pid_ok = 0;

    memset(row, 0, sizeof(*row));
    if (parse_u64_field(fields[0], &ts_ok, &ts) != 0 || !ts_ok) {
        return -1;
    }
    row->timestamp_ms = ts;
    snprintf(row->scope, sizeof(row->scope), "%s", fields[1]);
    if (parse_u64_field(fields[2], &pid_ok, &pid) != 0) {
        return -1;
    }
    row->pid_ok = pid_ok;
    row->pid = (unsigned long)pid;
    snprintf(row->process_name, sizeof(row->process_name), "%s", fields[3]);
    if (parse_f64_field(fields[4], &row->cpu_percent) != 0 ||
        parse_u64_field(fields[5], &row->mem_rss_bytes.ok, &row->mem_rss_bytes.value) != 0 ||
        parse_u64_field(fields[6], &row->mem_vms_bytes.ok, &row->mem_vms_bytes.value) != 0 ||
        parse_f64_field(fields[7], &row->mem_percent) != 0 ||
        parse_f64_field(fields[8], &row->disk_read_bps) != 0 ||
        parse_f64_field(fields[9], &row->disk_write_bps) != 0 ||
        parse_f64_field(fields[10], &row->net_rx_bps) != 0 ||
        parse_f64_field(fields[11], &row->net_tx_bps) != 0 ||
        parse_f64_field(fields[12], &row->net_rx_pps) != 0 ||
        parse_f64_field(fields[13], &row->net_tx_pps) != 0 ||
        parse_f64_field(fields[14], &row->net_rx_errors) != 0 ||
        parse_f64_field(fields[15], &row->net_tx_errors) != 0 ||
        parse_f64_field(fields[16], &row->net_rx_drops) != 0 ||
        parse_f64_field(fields[17], &row->net_tx_drops) != 0 ||
        parse_u64_field(fields[18], &row->tcp_established.ok, &row->tcp_established.value) != 0) {
        return -1;
    }
    return 0;
}

int csv_store_read(const char *path, stored_sample **rows, size_t *count)
{
    FILE *fp;
    char line[8192];
    int first = 1;
    stored_sample *list = NULL;
    size_t n = 0;
    size_t cap = 0;

    if (path == NULL || rows == NULL || count == NULL) {
        return -1;
    }
    *rows = NULL;
    *count = 0;
    fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *nl;
        char fields[CSV_FIELDS][CSV_CELL];
        int nfields = 0;
        stored_sample row;

        if (strchr(line, '\n') == NULL && strchr(line, '\r') == NULL && !feof(fp)) {
            free(list);
            fclose(fp);
            return -1;
        }
        nl = strchr(line, '\r');
        if (nl != NULL) {
            *nl = '\0';
        }
        nl = strchr(line, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }
        if (line[0] == '\0') {
            continue;
        }
        if (first) {
            first = 0;
            if (strcmp(line, CSV_STORE_HEADER) != 0) {
                free(list);
                fclose(fp);
                return -1;
            }
            continue;
        }
        if (split_csv(line, fields, &nfields) != 0 || nfields != CSV_FIELDS) {
            free(list);
            fclose(fp);
            return -1;
        }
        if (parse_row(fields, &row) != 0) {
            free(list);
            fclose(fp);
            return -1;
        }
        if (n == cap) {
            size_t ncap = cap == 0 ? 16 : cap * 2;
            stored_sample *grown = realloc(list, ncap * sizeof(*list));
            if (grown == NULL) {
                free(list);
                fclose(fp);
                return -1;
            }
            list = grown;
            cap = ncap;
        }
        list[n++] = row;
    }
    fclose(fp);
    *rows = list;
    *count = n;
    return 0;
}

void csv_store_rows_free(stored_sample *rows)
{
    free(rows);
}
