#include "report.h"

#include <inttypes.h>
#include <string.h>

static void html_text(FILE *fp, const char *s)
{
    size_t i;

    if (s == NULL) {
        return;
    }
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c == '&') {
            fputs("&amp;", fp);
        } else if (c == '<') {
            fputs("&lt;", fp);
        } else if (c == '>') {
            fputs("&gt;", fp);
        } else if (c == '"') {
            fputs("&quot;", fp);
        } else {
            fputc((int)c, fp);
        }
    }
}

static void cell_f64(FILE *fp, const metric_f64 *m)
{
    if (m == NULL || !m->ok) {
        fputs("<td class=\"na\">not available</td>", fp);
        return;
    }
    fprintf(fp, "<td>%.4f</td>", m->value);
}

static void cell_u64(FILE *fp, int ok, uint64_t value)
{
    if (!ok) {
        fputs("<td class=\"na\">not available</td>", fp);
        return;
    }
    fprintf(fp, "<td>%" PRIu64 "</td>", value);
}

static void cell_count(FILE *fp, const metric_f64 *m)
{
    if (m == NULL || !m->ok) {
        fputs("<td class=\"na\">not available</td>", fp);
        return;
    }
    fprintf(fp, "<td>%.0f</td>", m->value);
}

typedef struct num_span {
    int n;
    double min_v;
    double max_v;
} num_span;

static void span_add(num_span *span, int ok, double value)
{
    if (!ok) {
        return;
    }
    if (span->n == 0) {
        span->min_v = value;
        span->max_v = value;
    } else {
        if (value < span->min_v) {
            span->min_v = value;
        }
        if (value > span->max_v) {
            span->max_v = value;
        }
    }
    span->n++;
}

static void write_span(FILE *fp, const char *label, const num_span *span, int as_int)
{
    fputs("<p>", fp);
    html_text(fp, label);
    if (span->n == 0) {
        fputs(": not available</p>\n", fp);
        return;
    }
    if (as_int) {
        fprintf(fp, ": min %.0f, max %.0f, %d sample%s</p>\n", span->min_v, span->max_v, span->n,
                span->n == 1 ? "" : "s");
        return;
    }
    fprintf(fp, ": min %.4f, max %.4f, %d sample%s</p>\n", span->min_v, span->max_v, span->n,
            span->n == 1 ? "" : "s");
}

int report_html_write(const char *path, const report_info *info,
                      const stored_sample *rows, size_t count)
{
    FILE *fp;
    size_t i;
    num_span rss;
    num_span rx;
    num_span tx;

    if (path == NULL || info == NULL) {
        return -1;
    }
    memset(&rss, 0, sizeof(rss));
    memset(&rx, 0, sizeof(rx));
    memset(&tx, 0, sizeof(tx));
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    fputs("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
          "<title>Metrics session</title>\n<style>\n"
          "body { font-family: sans-serif; margin: 1.5rem; color: #1a1a1a; }\n"
          "table { border-collapse: collapse; font-size: 12px; }\n"
          "th, td { border: 1px solid #ccc; padding: 4px 6px; white-space: nowrap; }\n"
          "th { background: #f4f4f4; }\n"
          ".na { color: #666; font-style: italic; }\n"
          ".wrap { overflow-x: auto; }\n"
          "</style>\n</head>\n<body>\n",
          fp);
    fputs("<h1>Metrics session</h1>\n", fp);
    fputs("<p>Directory: ", fp);
    html_text(fp, info->session_dir != NULL ? info->session_dir : "");
    fputs("</p>\n", fp);
    fprintf(fp, "<p>Interval: %d ms. Rows: %" PRIu64 ". Started: ", info->interval_ms,
            (uint64_t)info->rows);
    html_text(fp, info->started_utc != NULL ? info->started_utc : "");
    fputs(". Stopped: ", fp);
    html_text(fp, info->stopped_utc != NULL ? info->stopped_utc : "");
    fputs(".</p>\n", fp);
    if (info->pid_ok) {
        fprintf(fp, "<p>Attached process: ");
        html_text(fp, info->process_name != NULL ? info->process_name : "");
        fprintf(fp, " (pid %lu)</p>\n", info->pid);
    } else {
        fputs("<p>Scope: system only.</p>\n", fp);
    }
    fputs("<p class=\"na\">Blank cells are not available. A blank network cell is not a report of "
          "zero traffic.</p>\n",
          fp);
    fputs("<p>Units: net_*_bps and disk_*_bps are bytes per second; *_pps are packets per second; "
          "*_errors and *_drops are counts per interval; mem_*_bytes are bytes; mem_percent is "
          "percent.</p>\n",
          fp);

    for (i = 0; i < count; i++) {
        if (strcmp(rows[i].scope, "system") != 0) {
            continue;
        }
        span_add(&rss, rows[i].mem_rss_bytes.ok, (double)rows[i].mem_rss_bytes.value);
        span_add(&rx, rows[i].net_rx_bps.ok, rows[i].net_rx_bps.value);
        span_add(&tx, rows[i].net_tx_bps.ok, rows[i].net_tx_bps.value);
    }
    write_span(fp, "System memory in use (bytes)", &rss, 1);
    write_span(fp, "Network receive bytes/s", &rx, 0);
    write_span(fp, "Network transmit bytes/s", &tx, 0);

    fputs("<h2>Memory</h2>\n", fp);
    if (chart_svg_write_memory(fp, rows, count) != 0) {
        fclose(fp);
        return -1;
    }
    fputs("<p class=\"na\">Gaps in the line are samples where system RSS was not available.</p>\n",
          fp);

    fputs("<h2>Samples</h2>\n<div class=\"wrap\"><table>\n<tr>", fp);
    fputs("<th>timestamp_ms</th><th>scope</th><th>pid</th><th>process_name</th>"
          "<th>cpu_percent</th><th>mem_rss_bytes</th><th>mem_vms_bytes</th><th>mem_percent</th>"
          "<th>disk_read_bps</th><th>disk_write_bps</th><th>net_rx_bps</th><th>net_tx_bps</th>"
          "<th>net_rx_pps</th><th>net_tx_pps</th><th>net_rx_errors</th><th>net_tx_errors</th>"
          "<th>net_rx_drops</th><th>net_tx_drops</th><th>tcp_established</th>",
          fp);
    fputs("</tr>\n", fp);
    for (i = 0; i < count; i++) {
        const stored_sample *row = &rows[i];

        fputs("<tr>", fp);
        fprintf(fp, "<td>%" PRIu64 "</td><td>", row->timestamp_ms);
        html_text(fp, row->scope);
        fputs("</td>", fp);
        if (strcmp(row->scope, "system") == 0) {
            fputs("<td>n/a</td><td>n/a</td>", fp);
        } else {
            cell_u64(fp, row->pid_ok, (uint64_t)row->pid);
            fputs("<td>", fp);
            html_text(fp, row->process_name);
            fputs("</td>", fp);
        }
        cell_f64(fp, &row->cpu_percent);
        cell_u64(fp, row->mem_rss_bytes.ok, row->mem_rss_bytes.value);
        cell_u64(fp, row->mem_vms_bytes.ok, row->mem_vms_bytes.value);
        cell_f64(fp, &row->mem_percent);
        cell_f64(fp, &row->disk_read_bps);
        cell_f64(fp, &row->disk_write_bps);
        cell_f64(fp, &row->net_rx_bps);
        cell_f64(fp, &row->net_tx_bps);
        cell_f64(fp, &row->net_rx_pps);
        cell_f64(fp, &row->net_tx_pps);
        cell_count(fp, &row->net_rx_errors);
        cell_count(fp, &row->net_tx_errors);
        cell_count(fp, &row->net_rx_drops);
        cell_count(fp, &row->net_tx_drops);
        cell_u64(fp, row->tcp_established.ok, row->tcp_established.value);
        fputs("</tr>\n", fp);
    }
    fputs("</table></div>\n</body>\n</html>\n", fp);
    if (ferror(fp)) {
        fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}
