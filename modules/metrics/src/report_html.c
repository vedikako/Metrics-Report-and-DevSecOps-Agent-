#include "report.h"

#include "explain.h"
#include "summary.h"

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

static void stat_num(FILE *fp, const char *name, double value)
{
    if (strcmp(name, "mem_rss_bytes") == 0) {
        fprintf(fp, "%.0f", value);
    } else if (strcmp(name, "cpu_percent") == 0 || strcmp(name, "mem_percent") == 0) {
        fprintf(fp, "%.2f", value);
    } else {
        fprintf(fp, "%.4f", value);
    }
}

int report_write_summary(FILE *fp, const report_info *info, const struct session_summary *summary,
                         const char *narrative)
{
    const session_summary *stats = (const session_summary *)summary;
    int i;

    if (fp == NULL) {
        return -1;
    }
    fputs("<h2>Summary</h2>\n", fp);
    if (stats != NULL) {
        fprintf(fp, "<p>Duration: %" PRIu64 " ms. Samples: %llu. Interval: %d ms.</p>\n",
                stats->duration_ms, (unsigned long long)stats->sample_count, stats->interval_ms);
        if (stats->top_ok) {
            fputs("<p>Top process: ", fp);
            html_text(fp, stats->top_name);
            fprintf(fp, " (pid %lu), mean CPU %.2f%%.</p>\n", stats->top_pid, stats->top_cpu_mean);
        } else {
            fputs("<p>Top process: none.</p>\n", fp);
        }
    } else if (info != NULL) {
        fprintf(fp, "<p>Rows: %llu. Interval: %d ms.</p>\n", info->rows, info->interval_ms);
    }
    fputs("<p>Narrative: ", fp);
    html_text(fp, narrative != NULL && narrative[0] != '\0' ? narrative : "narrative unavailable");
    fputs("</p>\n", fp);
    if (info != NULL) {
        fprintf(fp,
                "<p>Spike detection needs %d samples, so the first %d seconds were not analysed.</p>\n",
                info->spike_min_samples > 0 ? info->spike_min_samples : 15,
                report_spike_warmup_seconds(info));
        if (info->suppressed > 0) {
            fprintf(fp, "<p>%llu more anomalies suppressed</p>\n",
                    (unsigned long long)info->suppressed);
        }
    }
    if (stats == NULL) {
        return 0;
    }
    fputs("<table>\n<tr><th>Metric</th><th>n</th><th>min</th><th>max</th><th>mean</th><th>p95</th></tr>\n",
          fp);
    for (i = 0; i < stats->metric_count; i++) {
        const metric_stat *st = &stats->metrics[i];

        fputs("<tr><td>", fp);
        html_text(fp, st->name);
        fputs("</td>", fp);
        if (st->n == 0) {
            fputs("<td>0</td><td class=\"na\" colspan=\"4\">not available</td>", fp);
        } else {
            fprintf(fp, "<td>%d</td><td>", st->n);
            stat_num(fp, st->name, st->min_v);
            fputs("</td><td>", fp);
            stat_num(fp, st->name, st->max_v);
            fputs("</td><td>", fp);
            stat_num(fp, st->name, st->mean);
            fputs("</td><td>", fp);
            stat_num(fp, st->name, st->p95);
            fputs("</td>", fp);
        }
        fputs("</tr>\n", fp);
    }
    fputs("</table>\n", fp);
    return ferror(fp) ? -1 : 0;
}

static void evidence_line(FILE *fp, const char *label, const char *value)
{
    fputs("<p><b>", fp);
    html_text(fp, label);
    fputs(":</b> ", fp);
    html_text(fp, value);
    fputs("</p>\n", fp);
}

static void evidence_num(FILE *fp, const char *label, const char *fmt, double value)
{
    char buf[64];

    snprintf(buf, sizeof(buf), fmt, value);
    evidence_line(fp, label, buf);
}

static void evidence_u64(FILE *fp, const char *label, uint64_t value)
{
    char buf[64];

    snprintf(buf, sizeof(buf), "%" PRIu64, value);
    evidence_line(fp, label, buf);
}

static void write_evidence(FILE *fp, const anomaly_rec *rec)
{
    fputs("<div class=\"evidence\">\n<h4>Evidence</h4>\n", fp);
    evidence_line(fp, "Method", rec->method);
    evidence_num(fp, "Score", "%.4f", rec->score);
    evidence_line(fp, "Metric", rec->metric);
    evidence_line(fp, "Scope", rec->scope);
    if (rec->pid_ok) {
        char buf[64];

        snprintf(buf, sizeof(buf), "%lu", rec->pid);
        evidence_line(fp, "Pid", buf);
    }
    evidence_u64(fp, "Timestamp", rec->timestamp_ms);
    evidence_u64(fp, "Start time", rec->evidence.start_ms);
    evidence_u64(fp, "End time", rec->evidence.end_ms);
    evidence_u64(fp, "Duration", rec->evidence.duration_ms);
    if (strcmp(rec->method, "spike") == 0) {
        evidence_num(fp, "z", "%.6f", rec->evidence.z);
        evidence_num(fp, "Median", "%.6f", rec->evidence.median);
        evidence_num(fp, "Scale", "%.6f", rec->evidence.scale);
        evidence_num(fp, "Peak", "%.6f", rec->evidence.peak_value);
        evidence_num(fp, "Peak z", "%.6f", rec->evidence.peak_z);
    } else if (strcmp(rec->method, "leak") == 0) {
        evidence_num(fp, "Slope", "%.6f", rec->evidence.slope);
        evidence_num(fp, "Rise ratio", "%.4f", rec->evidence.rise_ratio);
        evidence_num(fp, "Spearman rho", "%.4f", rec->evidence.spearman_rho);
        evidence_num(fp, "Start", "%.0f", rec->evidence.start_value);
        evidence_num(fp, "End", "%.0f", rec->evidence.end_value);
    } else {
        evidence_num(fp, "Window sum", "%.4f", rec->evidence.window_sum);
        evidence_num(fp, "Threshold", "%.4f", rec->evidence.threshold);
    }
    fputs("</div>\n", fp);
}

static void write_explanation(FILE *fp, const anomaly_rec *rec, const insight *item)
{
    const char *severity = "info";
    const char *text = "narrative unavailable";
    const char *recommendation = "none";

    if (item != NULL && item->explanation[0] != '\0') {
        text = item->explanation;
    }
    if (item != NULL && item->severity[0] != '\0') {
        severity = item->severity;
    }
    if (item != NULL && item->recommendation[0] != '\0') {
        recommendation = item->recommendation;
    }
    fputs("<div class=\"explanation\">\n<h4>Explanation</h4>\n", fp);
    evidence_line(fp, "Severity", severity);
    fputs("<p>", fp);
    html_text(fp, text);
    fputs("</p>\n", fp);
    evidence_line(fp, "Recommendation", recommendation);
    (void)rec;
    fputs("</div>\n", fp);
}

int report_write_anomalies(FILE *fp, const anomaly_list *anomalies, const struct insight *insights,
                           size_t insight_count)
{
    const insight *items = (const insight *)insights;
    size_t i;

    if (fp == NULL) {
        return -1;
    }
    fputs("<h2>Anomalies</h2>\n", fp);
    if (anomalies == NULL || anomalies->count == 0) {
        fputs("<p>No anomalies detected.</p>\n", fp);
        return 0;
    }
    for (i = 0; i < anomalies->count; i++) {
        const anomaly_rec *rec = &anomalies->items[i];
        const insight *item = (items != NULL && i < insight_count) ? &items[i] : NULL;

        fprintf(fp, "<section class=\"anomaly\" id=\"%s\">\n<h3>", rec->id);
        html_text(fp, rec->id);
        fputs(" ", fp);
        html_text(fp, rec->method);
        fputs(" ", fp);
        html_text(fp, rec->metric);
        fputs("</h3>\n<div class=\"pair\">\n", fp);
        write_evidence(fp, rec);
        write_explanation(fp, rec, item);
        fputs("</div>\n</section>\n", fp);
    }
    return ferror(fp) ? -1 : 0;
}

static void write_samples(FILE *fp, const stored_sample *rows, size_t count)
{
    size_t i;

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
    fputs("</table></div>\n", fp);
}

int report_html_write(const char *path, const report_info *info, const stored_sample *rows, size_t count,
                      const struct session_summary *summary, const anomaly_list *anomalies,
                      const struct insight *insights, size_t insight_count, const char *narrative)
{
    FILE *fp;

    if (path == NULL || info == NULL) {
        return -1;
    }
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
          ".pair { display: flex; gap: 16px; align-items: stretch; flex-wrap: wrap; }\n"
          ".evidence, .explanation { flex: 1 1 280px; border: 1px solid #ccc; padding: 12px; }\n"
          ".evidence { background: #f7f7f4; }\n"
          ".explanation { background: #f4f8fb; }\n"
          ".anomaly { margin: 1.2rem 0; }\n"
          "@media print {\n"
          "  .wrap { overflow: visible; width: 100%; }\n"
          "  .wrap table { width: 100%; table-layout: fixed; font-size: 7px; }\n"
          "  .wrap th, .wrap td { white-space: normal; overflow-wrap: anywhere; word-break: break-word; "
          "padding: 1px 2px; }\n"
          "}\n"
          "</style>\n</head>\n<body>\n",
          fp);
    fputs("<h1>Metrics session</h1>\n<p>Directory: ", fp);
    html_text(fp, info->session_dir != NULL ? info->session_dir : "");
    fputs("</p>\n", fp);
    fprintf(fp, "<p>Interval: %d ms. Rows: %" PRIu64 ". Started: ", info->interval_ms,
            (uint64_t)info->rows);
    html_text(fp, info->started_utc != NULL ? info->started_utc : "");
    fputs(". Stopped: ", fp);
    html_text(fp, info->stopped_utc != NULL ? info->stopped_utc : "");
    fputs(".</p>\n", fp);
    if (info->pid_ok) {
        fputs("<p>Attached process: ", fp);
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
    if (report_write_summary(fp, info, summary, narrative) != 0 ||
        charts_write_session(fp, rows, count, anomalies, info->interval_ms, info->pid_ok, info->pid) !=
            0 ||
        report_write_anomalies(fp, anomalies, insights, insight_count) != 0) {
        fclose(fp);
        return -1;
    }
    write_samples(fp, rows, count);
    fputs("</body>\n</html>\n", fp);
    if (ferror(fp)) {
        fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}
