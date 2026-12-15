#include "collector_replay.h"

#include "csv_store.h"
#include "rate.h"

#include "json_util.h"
#include "cJSON.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    REPLAY_LINE = 16384,
    REPLAY_CELL = 512,
    REPLAY_MAX_COLS = 64,
    REPLAY_MAX_MAP = 32,
    REPLAY_MAX_TRACKS = 64
};

enum {
    RF_NONE = 0,
    RF_TIMESTAMP,
    RF_SCOPE,
    RF_PID,
    RF_NAME,
    RF_CPU,
    RF_RSS,
    RF_VMS,
    RF_MEMPCT,
    RF_DISKR,
    RF_DISKW,
    RF_RX,
    RF_TX,
    RF_RXPPS,
    RF_TXPPS,
    RF_RXERR,
    RF_TXERR,
    RF_RXDROP,
    RF_TXDROP,
    RF_TCP,
    RF_COUNT
};

enum { UNIT_BYTES = 0, UNIT_BITS = 1, UNIT_COUNT = 2 };
enum { KIND_IDENTITY = 0, KIND_GAUGE = 1, KIND_RATE = 2, KIND_CUMULATIVE = 3 };

struct field_info {
    const char *name;
    int id;
    int byte_quantity;
    int counter;
};

static const struct field_info k_fields[] = {
    {"timestamp_ms", RF_TIMESTAMP, 0, 0}, {"scope", RF_SCOPE, 0, 0},
    {"pid", RF_PID, 0, 0},               {"process_name", RF_NAME, 0, 0},
    {"cpu_percent", RF_CPU, 0, 0},       {"mem_rss_bytes", RF_RSS, 1, 0},
    {"mem_vms_bytes", RF_VMS, 1, 0},     {"mem_percent", RF_MEMPCT, 0, 0},
    {"disk_read_bps", RF_DISKR, 1, 1},   {"disk_write_bps", RF_DISKW, 1, 1},
    {"net_rx_bps", RF_RX, 1, 1},         {"net_tx_bps", RF_TX, 1, 1},
    {"net_rx_pps", RF_RXPPS, 0, 1},      {"net_tx_pps", RF_TXPPS, 0, 1},
    {"net_rx_errors", RF_RXERR, 0, 1},   {"net_tx_errors", RF_TXERR, 0, 1},
    {"net_rx_drops", RF_RXDROP, 0, 1},   {"net_tx_drops", RF_TXDROP, 0, 1},
    {"tcp_established", RF_TCP, 0, 0}};

struct map_col {
    char header[128];
    int field;
    int unit;
    int kind;
    int col;
};

struct replay_track {
    int used;
    char scope[16];
    int pid_ok;
    unsigned long pid;
    rate_bank bank;
    uint64_t prev_ts;
    int have_ts;
};

static void set_err(char *err, size_t n, const char *msg)
{
    if (err == NULL || n == 0) {
        return;
    }
    snprintf(err, n, "%s", msg != NULL ? msg : "");
}

static void trim(char *s)
{
    char *start = s;
    size_t n;

    if (s == NULL) {
        return;
    }
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    if (start != s) {
        memmove(s, start, strlen(start) + 1);
    }
    n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) {
        s[--n] = '\0';
    }
}

static const struct field_info *field_by_name(const char *name)
{
    size_t i;

    for (i = 0; i < sizeof(k_fields) / sizeof(k_fields[0]); i++) {
        if (strcmp(k_fields[i].name, name) == 0) {
            return &k_fields[i];
        }
    }
    return NULL;
}

static const struct field_info *field_by_id(int id)
{
    size_t i;

    for (i = 0; i < sizeof(k_fields) / sizeof(k_fields[0]); i++) {
        if (k_fields[i].id == id) {
            return &k_fields[i];
        }
    }
    return NULL;
}

static int split_csv(const char *line, char *cells, int cell_n, int max_cols, int *nfields)
{
    int n = 0;
    const char *p = line;

    *nfields = 0;
    if (line == NULL) {
        return -1;
    }
    if (*p == '\0') {
        return 0;
    }
    while (*p != '\0') {
        size_t len = 0;
        char *dst;

        if (n >= max_cols) {
            return -1;
        }
        dst = cells + (size_t)n * (size_t)cell_n;
        if (*p == '"') {
            p++;
            while (*p != '\0') {
                if (*p == '"') {
                    if (p[1] == '"') {
                        if (len + 1 >= (size_t)cell_n) {
                            return -1;
                        }
                        dst[len++] = '"';
                        p += 2;
                        continue;
                    }
                    p++;
                    break;
                }
                if (len + 1 >= (size_t)cell_n) {
                    return -1;
                }
                dst[len++] = *p++;
            }
        } else {
            while (*p != '\0' && *p != ',') {
                if (len + 1 >= (size_t)cell_n) {
                    return -1;
                }
                dst[len++] = *p++;
            }
        }
        dst[len] = '\0';
        trim(dst);
        n++;
        if (*p == ',') {
            p++;
            if (*p == '\0') {
                if (n >= max_cols) {
                    return -1;
                }
                cells[(size_t)n * (size_t)cell_n] = '\0';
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

static char *cell_at(char *cells, int index)
{
    return cells + (size_t)index * (size_t)REPLAY_CELL;
}

static int parse_unit(const char *s, int *unit)
{
    if (s == NULL || s[0] == '\0' || strcmp(s, "bytes") == 0) {
        *unit = UNIT_BYTES;
        return 0;
    }
    if (strcmp(s, "bits") == 0) {
        *unit = UNIT_BITS;
        return 0;
    }
    if (strcmp(s, "count") == 0) {
        *unit = UNIT_COUNT;
        return 0;
    }
    return -1;
}

static int parse_kind(const char *s, int *kind)
{
    if (s == NULL || s[0] == '\0') {
        *kind = KIND_IDENTITY;
        return 0;
    }
    if (strcmp(s, "gauge") == 0) {
        *kind = KIND_GAUGE;
        return 0;
    }
    if (strcmp(s, "rate") == 0) {
        *kind = KIND_RATE;
        return 0;
    }
    if (strcmp(s, "cumulative") == 0) {
        *kind = KIND_CUMULATIVE;
        return 0;
    }
    return -1;
}

static int load_map(const char *path, struct map_col *cols, int *ncols, int *div8, char *err,
                    size_t err_sz)
{
    char *text;
    cJSON *root;
    const cJSON *arr;
    const cJSON *item;
    int n = 0;
    int saw_ts = 0;

    memset(div8, 0, (size_t)RF_COUNT * sizeof(*div8));
    *ncols = 0;
    text = json_util_read_file(path, 65536, NULL);
    if (text == NULL) {
        set_err(err, err_sz, "could not read the column map");
        return -1;
    }
    root = cJSON_Parse(text);
    free(text);
    if (root == NULL || !cJSON_IsObject(root)) {
        cJSON_Delete(root);
        set_err(err, err_sz, "column map is not a JSON object");
        return -1;
    }
    arr = cJSON_GetObjectItemCaseSensitive(root, "columns");
    if (!cJSON_IsArray(arr)) {
        cJSON_Delete(root);
        set_err(err, err_sz, "column map needs a columns array");
        return -1;
    }
    for (item = arr->child; item != NULL; item = item->next) {
        const cJSON *header;
        const cJSON *field;
        const cJSON *unit;
        const cJSON *kind;
        const struct field_info *info;
        const char *unit_s;
        const char *kind_s;
        int parsed_unit = UNIT_BYTES;
        int parsed_kind = KIND_IDENTITY;

        if (n >= REPLAY_MAX_MAP) {
            cJSON_Delete(root);
            set_err(err, err_sz, "column map has too many columns");
            return -1;
        }
        if (!cJSON_IsObject(item)) {
            cJSON_Delete(root);
            set_err(err, err_sz, "column map entry is not an object");
            return -1;
        }
        header = cJSON_GetObjectItemCaseSensitive((cJSON *)item, "header");
        field = cJSON_GetObjectItemCaseSensitive((cJSON *)item, "field");
        unit = cJSON_GetObjectItemCaseSensitive((cJSON *)item, "unit");
        kind = cJSON_GetObjectItemCaseSensitive((cJSON *)item, "kind");
        if (!cJSON_IsString(header) || header->valuestring == NULL || header->valuestring[0] == '\0' ||
            !cJSON_IsString(field) || field->valuestring == NULL) {
            cJSON_Delete(root);
            set_err(err, err_sz, "column map entry needs header and field strings");
            return -1;
        }
        info = field_by_name(field->valuestring);
        if (info == NULL) {
            cJSON_Delete(root);
            snprintf(err, err_sz, "column map field '%s' is unknown", field->valuestring);
            return -1;
        }
        unit_s = (cJSON_IsString(unit) && unit->valuestring != NULL) ? unit->valuestring : NULL;
        kind_s = (cJSON_IsString(kind) && kind->valuestring != NULL) ? kind->valuestring : NULL;
        if (parse_unit(unit_s, &parsed_unit) != 0 || parse_kind(kind_s, &parsed_kind) != 0) {
            cJSON_Delete(root);
            set_err(err, err_sz, "column map unit or kind is unknown");
            return -1;
        }
        if (info->id == RF_TIMESTAMP || info->id == RF_SCOPE || info->id == RF_PID || info->id == RF_NAME) {
            parsed_kind = KIND_IDENTITY;
        } else if (parsed_kind == KIND_IDENTITY) {
            cJSON_Delete(root);
            snprintf(err, err_sz, "column map field '%s' needs kind gauge, rate, or cumulative",
                     info->name);
            return -1;
        }
        if (parsed_kind == KIND_CUMULATIVE && !info->counter) {
            cJSON_Delete(root);
            snprintf(err, err_sz, "column map field '%s' cannot be cumulative", info->name);
            return -1;
        }
        if (parsed_kind == KIND_CUMULATIVE && parsed_unit == UNIT_BITS && info->byte_quantity) {
            div8[info->id] = 1;
        }
        if (strlen(header->valuestring) >= sizeof(cols[n].header)) {
            cJSON_Delete(root);
            set_err(err, err_sz, "column map header is too long");
            return -1;
        }
        memset(&cols[n], 0, sizeof(cols[n]));
        memcpy(cols[n].header, header->valuestring, strlen(header->valuestring) + 1);
        cols[n].field = info->id;
        cols[n].unit = parsed_unit;
        cols[n].kind = parsed_kind;
        cols[n].col = -1;
        if (info->id == RF_TIMESTAMP) {
            saw_ts = 1;
        }
        n++;
    }
    cJSON_Delete(root);
    if (!saw_ts) {
        set_err(err, err_sz, "column map needs timestamp_ms");
        return -1;
    }
    *ncols = n;
    return 0;
}

static int bind_headers(struct map_col *cols, int ncols, char *cells, int nfields, char *err, size_t err_sz)
{
    int i;
    int c;
    int seen_field[RF_COUNT];

    memset(seen_field, 0, sizeof(seen_field));
    for (c = 0; c < nfields; c++) {
        int d;

        for (d = c + 1; d < nfields; d++) {
            if (strcmp(cell_at(cells, c), cell_at(cells, d)) == 0 && cell_at(cells, c)[0] != '\0') {
                set_err(err, err_sz, "CSV header has a duplicate name");
                return -1;
            }
        }
    }
    for (i = 0; i < ncols; i++) {
        int found = -1;

        if (seen_field[cols[i].field]) {
            set_err(err, err_sz, "column map assigns one internal field twice");
            return -1;
        }
        seen_field[cols[i].field] = 1;
        for (c = 0; c < nfields; c++) {
            if (strcmp(cell_at(cells, c), cols[i].header) == 0) {
                found = c;
                break;
            }
        }
        if (found < 0) {
            snprintf(err, err_sz, "column map header '%s' is not in the CSV", cols[i].header);
            return -1;
        }
        cols[i].col = found;
    }
    return 0;
}

static metric_u64 *raw_counter(raw_sample *raw, int field)
{
    switch (field) {
    case RF_DISKR:
        return &raw->disk_read_bytes;
    case RF_DISKW:
        return &raw->disk_write_bytes;
    case RF_RX:
        return &raw->net_rx_bytes;
    case RF_TX:
        return &raw->net_tx_bytes;
    case RF_RXPPS:
        return &raw->net_rx_packets;
    case RF_TXPPS:
        return &raw->net_tx_packets;
    case RF_RXERR:
        return &raw->net_rx_errors;
    case RF_TXERR:
        return &raw->net_tx_errors;
    case RF_RXDROP:
        return &raw->net_rx_drops;
    case RF_TXDROP:
        return &raw->net_tx_drops;
    default:
        return NULL;
    }
}

static metric_f64 *stored_f64(stored_sample *row, int field)
{
    switch (field) {
    case RF_CPU:
        return &row->cpu_percent;
    case RF_MEMPCT:
        return &row->mem_percent;
    case RF_DISKR:
        return &row->disk_read_bps;
    case RF_DISKW:
        return &row->disk_write_bps;
    case RF_RX:
        return &row->net_rx_bps;
    case RF_TX:
        return &row->net_tx_bps;
    case RF_RXPPS:
        return &row->net_rx_pps;
    case RF_TXPPS:
        return &row->net_tx_pps;
    case RF_RXERR:
        return &row->net_rx_errors;
    case RF_TXERR:
        return &row->net_tx_errors;
    case RF_RXDROP:
        return &row->net_rx_drops;
    case RF_TXDROP:
        return &row->net_tx_drops;
    default:
        return NULL;
    }
}

static metric_u64 *stored_u64(stored_sample *row, int field)
{
    switch (field) {
    case RF_RSS:
        return &row->mem_rss_bytes;
    case RF_VMS:
        return &row->mem_vms_bytes;
    case RF_TCP:
        return &row->tcp_established;
    default:
        return NULL;
    }
}

static int parse_f64_full(const char *s, double *out)
{
    char *end = NULL;
    double v;

    errno = 0;
    v = strtod(s, &end);
    if (end == s || *end != '\0' || errno == ERANGE) {
        return -1;
    }
    *out = v;
    return 0;
}

static int parse_u64_full(const char *s, uint64_t *out)
{
    char *end = NULL;
    unsigned long long v;

    if (s[0] == '-') {
        return -1;
    }
    errno = 0;
    v = strtoull(s, &end, 10);
    if (end == s || *end != '\0' || errno == ERANGE) {
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

static struct replay_track *track_get(struct replay_track *tracks, const raw_sample *raw, char *err,
                                      size_t err_sz)
{
    int i;

    for (i = 0; i < REPLAY_MAX_TRACKS; i++) {
        if (!tracks[i].used) {
            continue;
        }
        if (strcmp(tracks[i].scope, raw->scope) != 0 || tracks[i].pid_ok != raw->pid_ok) {
            continue;
        }
        if (raw->pid_ok && tracks[i].pid != raw->pid) {
            continue;
        }
        return &tracks[i];
    }
    for (i = 0; i < REPLAY_MAX_TRACKS; i++) {
        if (tracks[i].used) {
            continue;
        }
        memset(&tracks[i], 0, sizeof(tracks[i]));
        tracks[i].used = 1;
        snprintf(tracks[i].scope, sizeof(tracks[i].scope), "%s", raw->scope);
        tracks[i].pid_ok = raw->pid_ok;
        tracks[i].pid = raw->pid;
        rates_reset(&tracks[i].bank);
        return &tracks[i];
    }
    set_err(err, err_sz, "too many series in the replay file");
    return NULL;
}

static void scale_cumulative_bits(stored_sample *row, const int *div8)
{
    if (div8[RF_DISKR] && row->disk_read_bps.ok) {
        row->disk_read_bps.value /= 8.0;
    }
    if (div8[RF_DISKW] && row->disk_write_bps.ok) {
        row->disk_write_bps.value /= 8.0;
    }
    if (div8[RF_RX] && row->net_rx_bps.ok) {
        row->net_rx_bps.value /= 8.0;
    }
    if (div8[RF_TX] && row->net_tx_bps.ok) {
        row->net_tx_bps.value /= 8.0;
    }
}

static int apply_mapped(const struct map_col *cols, int ncols, char *cells, int nfields,
                        struct replay_track *tracks, const int *div8, int row_no, stored_sample *out,
                        char *err, size_t err_sz)
{
    raw_sample raw;
    struct replay_track *track;
    uint64_t dt;
    int i;

    memset(&raw, 0, sizeof(raw));
    for (i = 0; i < ncols; i++) {
        const char *text;

        if (cols[i].col < 0 || cols[i].col >= nfields) {
            set_err(err, err_sz, "mapped column is outside the row");
            return -1;
        }
        text = cell_at(cells, cols[i].col);
        if (cols[i].field == RF_TIMESTAMP && text[0] == '\0') {
            snprintf(err, err_sz, "row %d is missing timestamp_ms", row_no);
            return -1;
        }
        if (text[0] == '\0') {
            continue;
        }
        if (cols[i].kind == KIND_IDENTITY) {
            if (cols[i].field == RF_TIMESTAMP) {
                if (parse_u64_full(text, &raw.timestamp_ms) != 0) {
                    snprintf(err, err_sz, "row %d has a bad timestamp_ms", row_no);
                    return -1;
                }
            } else if (cols[i].field == RF_SCOPE) {
                if (strlen(text) >= sizeof(raw.scope)) {
                    set_err(err, err_sz, "scope is too long");
                    return -1;
                }
                memcpy(raw.scope, text, strlen(text) + 1);
            } else if (cols[i].field == RF_PID) {
                uint64_t pid = 0;

                if (parse_u64_full(text, &pid) != 0 || pid > (uint64_t)ULONG_MAX) {
                    snprintf(err, err_sz, "row %d has a bad pid", row_no);
                    return -1;
                }
                raw.pid_ok = 1;
                raw.pid = (unsigned long)pid;
            } else if (cols[i].field == RF_NAME) {
                if (strlen(text) >= sizeof(raw.process_name)) {
                    set_err(err, err_sz, "process_name is too long");
                    return -1;
                }
                memcpy(raw.process_name, text, strlen(text) + 1);
            }
            continue;
        }
        if (cols[i].kind == KIND_CUMULATIVE) {
            metric_u64 *slot = raw_counter(&raw, cols[i].field);
            uint64_t counter = 0;

            if (slot == NULL || parse_u64_full(text, &counter) != 0) {
                snprintf(err, err_sz, "row %d has a bad cumulative value", row_no);
                return -1;
            }
            slot->ok = 1;
            slot->value = counter;
        }
    }
    track = track_get(tracks, &raw, err, err_sz);
    if (track == NULL) {
        return -1;
    }
    dt = (track->have_ts && raw.timestamp_ms >= track->prev_ts) ? (raw.timestamp_ms - track->prev_ts) : 0;
    track->prev_ts = raw.timestamp_ms;
    track->have_ts = 1;
    rates_apply(&track->bank, &raw, dt, out);
    for (i = 0; i < ncols; i++) {
        const char *text;
        const struct field_info *info;
        double number = 0;
        double scaled;

        if (cols[i].kind != KIND_GAUGE && cols[i].kind != KIND_RATE) {
            continue;
        }
        text = cell_at(cells, cols[i].col);
        if (text[0] == '\0') {
            continue;
        }
        if (parse_f64_full(text, &number) != 0 || number < 0) {
            snprintf(err, err_sz, "row %d has a bad numeric value", row_no);
            return -1;
        }
        info = field_by_id(cols[i].field);
        scaled = number;
        if (info != NULL && info->byte_quantity && cols[i].unit == UNIT_BITS) {
            scaled = number / 8.0;
        }
        if (stored_u64(out, cols[i].field) != NULL) {
            metric_u64 *slot = stored_u64(out, cols[i].field);

            slot->ok = 1;
            slot->value = (uint64_t)(scaled + 0.5);
        } else if (stored_f64(out, cols[i].field) != NULL) {
            metric_f64 *slot = stored_f64(out, cols[i].field);

            slot->ok = 1;
            slot->value = scaled;
        } else {
            set_err(err, err_sz, "mapped field cannot be stored");
            return -1;
        }
    }
    scale_cumulative_bits(out, div8);
    return 0;
}

static int push_row(stored_sample **rows, size_t *n, size_t *cap, const stored_sample *row)
{
    if (*n == *cap) {
        size_t ncap = (*cap == 0) ? 16 : (*cap * 2);
        stored_sample *grown = (stored_sample *)realloc(*rows, ncap * sizeof(*grown));

        if (grown == NULL) {
            return -1;
        }
        *rows = grown;
        *cap = ncap;
    }
    (*rows)[(*n)++] = *row;
    return 0;
}

static void strip_bom(char *line)
{
    if ((unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB && (unsigned char)line[2] == 0xBF) {
        memmove(line, line + 3, strlen(line + 3) + 1);
    }
}

static int read_mapped(const char *csv_path, const char *map_path, stored_sample **rows, size_t *count,
                       char *err, size_t err_sz)
{
    struct map_col cols[REPLAY_MAX_MAP];
    struct replay_track tracks[REPLAY_MAX_TRACKS];
    int div8[RF_COUNT];
    int ncols = 0;
    FILE *fp = NULL;
    char *line = NULL;
    char *cells = NULL;
    int header_done = 0;
    int header_n = 0;
    int row_no = 0;
    size_t cap = 0;
    int rc = -1;

    *rows = NULL;
    *count = 0;
    memset(cols, 0, sizeof(cols));
    memset(tracks, 0, sizeof(tracks));
    if (load_map(map_path, cols, &ncols, div8, err, err_sz) != 0) {
        return -1;
    }
    fp = fopen(csv_path, "rb");
    if (fp == NULL) {
        set_err(err, err_sz, "could not open the replay CSV");
        return -1;
    }
    line = (char *)malloc(REPLAY_LINE);
    cells = (char *)malloc((size_t)REPLAY_MAX_COLS * (size_t)REPLAY_CELL);
    if (line == NULL || cells == NULL) {
        set_err(err, err_sz, "out of memory");
        goto done;
    }
    while (fgets(line, REPLAY_LINE, fp) != NULL) {
        int nfields = 0;
        stored_sample row;

        if (strchr(line, '\n') == NULL && !feof(fp)) {
            set_err(err, err_sz, "CSV line is too long");
            goto done;
        }
        if (!header_done) {
            strip_bom(line);
        }
        trim(line);
        if (line[0] == '\0') {
            continue;
        }
        if (split_csv(line, cells, REPLAY_CELL, REPLAY_MAX_COLS, &nfields) != 0) {
            set_err(err, err_sz, "could not split a CSV row");
            goto done;
        }
        if (!header_done) {
            if (bind_headers(cols, ncols, cells, nfields, err, err_sz) != 0) {
                goto done;
            }
            header_n = nfields;
            header_done = 1;
            continue;
        }
        if (nfields != header_n) {
            snprintf(err, err_sz, "row %d has %d fields and the header has %d", row_no + 1, nfields,
                     header_n);
            goto done;
        }
        row_no++;
        if (apply_mapped(cols, ncols, cells, nfields, tracks, div8, row_no, &row, err, err_sz) != 0) {
            goto done;
        }
        if (push_row(rows, count, &cap, &row) != 0) {
            set_err(err, err_sz, "out of memory");
            goto done;
        }
    }
    if (!header_done) {
        set_err(err, err_sz, "replay CSV is missing a header");
        goto done;
    }
    if (ferror(fp)) {
        set_err(err, err_sz, "could not read the replay CSV");
        goto done;
    }
    rc = 0;

done:
    if (fp != NULL) {
        fclose(fp);
    }
    free(line);
    free(cells);
    if (rc != 0) {
        free(*rows);
        *rows = NULL;
        *count = 0;
    }
    return rc;
}

int replay_read(const char *csv_path, const char *map_path, stored_sample **rows, size_t *count, char *err,
                size_t err_sz)
{
    if (rows == NULL || count == NULL) {
        set_err(err, err_sz, "replay output is missing");
        return -1;
    }
    *rows = NULL;
    *count = 0;
    if (csv_path == NULL || csv_path[0] == '\0') {
        set_err(err, err_sz, "replay CSV path is required");
        return -1;
    }
    if (map_path == NULL || map_path[0] == '\0') {
        if (csv_store_read(csv_path, rows, count) != 0) {
            set_err(err, err_sz, "could not read internal CSV; pass --map for an external header");
            return -1;
        }
        set_err(err, err_sz, "");
        return 0;
    }
    return read_mapped(csv_path, map_path, rows, count, err, err_sz);
}

void replay_rows_free(stored_sample *rows)
{
    free(rows);
}
