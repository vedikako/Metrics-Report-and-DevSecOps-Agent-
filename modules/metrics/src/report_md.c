#include "report.h"

#include "explain.h"
#include "summary.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void md_escape(FILE *fp, const char *s)
{
    size_t i;

    if (s == NULL) {
        return;
    }
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];

        if (c == '|' || c == '\\') {
            fputc('\\', fp);
        }
        fputc((int)c, fp);
    }
}

static void md_plain(FILE *fp, const char *s)
{
    if (s == NULL) {
        return;
    }
    fputs(s, fp);
}

static void stat_cell(FILE *fp, const char *name, double value)
{
    if (strcmp(name, "mem_rss_bytes") == 0) {
        fprintf(fp, "%.0f", value);
    } else if (strcmp(name, "cpu_percent") == 0 || strcmp(name, "mem_percent") == 0) {
        fprintf(fp, "%.2f", value);
    } else {
        fprintf(fp, "%.4f", value);
    }
}

static void write_md_summary(FILE *fp, const report_info *info, const session_summary *stats,
                             const char *narrative)
{
    int i;

    fputs("## Summary\n\n", fp);
    if (stats != NULL) {
        fprintf(fp, "Duration: %" PRIu64 " ms. Samples: %llu. Interval: %d ms.\n\n", stats->duration_ms,
                (unsigned long long)stats->sample_count, stats->interval_ms);
        if (stats->top_ok) {
            fputs("Top process: ", fp);
            md_plain(fp, stats->top_name);
            fprintf(fp, " (pid %lu), mean CPU %.2f%%.\n\n", stats->top_pid, stats->top_cpu_mean);
        } else {
            fputs("Top process: none.\n\n", fp);
        }
    }
    fputs("Narrative: ", fp);
    md_plain(fp, narrative != NULL && narrative[0] != '\0' ? narrative : "narrative unavailable");
    fputs("\n\n", fp);
    if (info != NULL) {
        fprintf(fp, "Spike detection needs %d samples, so the first %d seconds were not analysed.\n\n",
                info->spike_min_samples > 0 ? info->spike_min_samples : 15,
                report_spike_warmup_seconds(info));
        if (info->suppressed > 0) {
            fprintf(fp, "%llu more anomalies suppressed\n\n", (unsigned long long)info->suppressed);
        }
    }
    if (stats == NULL) {
        return;
    }
    fputs("| Metric | n | min | max | mean | p95 |\n", fp);
    fputs("| --- | ---: | ---: | ---: | ---: | ---: |\n", fp);
    for (i = 0; i < stats->metric_count; i++) {
        const metric_stat *st = &stats->metrics[i];

        fputs("| ", fp);
        md_escape(fp, st->name);
        fputs(" | ", fp);
        if (st->n == 0) {
            fputs("0 | n/a | n/a | n/a | n/a |\n", fp);
        } else {
            fprintf(fp, "%d | ", st->n);
            stat_cell(fp, st->name, st->min_v);
            fputs(" | ", fp);
            stat_cell(fp, st->name, st->max_v);
            fputs(" | ", fp);
            stat_cell(fp, st->name, st->mean);
            fputs(" | ", fp);
            stat_cell(fp, st->name, st->p95);
            fputs(" |\n", fp);
        }
    }
    fputs("\n", fp);
}

static void ev_line(FILE *fp, const char *label, const char *value)
{
    fputs("- **", fp);
    md_plain(fp, label);
    fputs(":** ", fp);
    md_plain(fp, value);
    fputs("\n", fp);
}

static void ev_num(FILE *fp, const char *label, const char *fmt, double value)
{
    char buf[64];

    snprintf(buf, sizeof(buf), fmt, value);
    ev_line(fp, label, buf);
}

static void ev_u64(FILE *fp, const char *label, uint64_t value)
{
    char buf[64];

    snprintf(buf, sizeof(buf), "%" PRIu64, value);
    ev_line(fp, label, buf);
}

static void write_md_anomaly(FILE *fp, const anomaly_rec *rec, const insight *item)
{
    const char *severity = "info";
    const char *text = "narrative unavailable";
    const char *recommendation = "none";

    fprintf(fp, "### %s %s %s\n\n", rec->id, rec->method, rec->metric);
    fputs("#### Evidence\n\n", fp);
    ev_line(fp, "Method", rec->method);
    ev_num(fp, "Score", "%.4f", rec->score);
    ev_line(fp, "Metric", rec->metric);
    ev_line(fp, "Scope", rec->scope);
    if (rec->pid_ok) {
        char buf[64];

        snprintf(buf, sizeof(buf), "%lu", rec->pid);
        ev_line(fp, "Pid", buf);
    }
    ev_u64(fp, "Timestamp", rec->timestamp_ms);
    ev_u64(fp, "Start time", rec->evidence.start_ms);
    ev_u64(fp, "End time", rec->evidence.end_ms);
    ev_u64(fp, "Duration", rec->evidence.duration_ms);
    if (strcmp(rec->method, "spike") == 0) {
        ev_num(fp, "z", "%.6f", rec->evidence.z);
        ev_num(fp, "Median", "%.6f", rec->evidence.median);
        ev_num(fp, "Scale", "%.6f", rec->evidence.scale);
        ev_num(fp, "Peak", "%.6f", rec->evidence.peak_value);
        ev_num(fp, "Peak z", "%.6f", rec->evidence.peak_z);
    } else if (strcmp(rec->method, "leak") == 0) {
        ev_num(fp, "Slope", "%.6f", rec->evidence.slope);
        ev_num(fp, "Rise ratio", "%.4f", rec->evidence.rise_ratio);
        ev_num(fp, "Spearman rho", "%.4f", rec->evidence.spearman_rho);
        ev_num(fp, "Start", "%.0f", rec->evidence.start_value);
        ev_num(fp, "End", "%.0f", rec->evidence.end_value);
    } else {
        ev_num(fp, "Window sum", "%.4f", rec->evidence.window_sum);
        ev_num(fp, "Threshold", "%.4f", rec->evidence.threshold);
    }
    fputs("\n#### Explanation\n\n", fp);
    if (item != NULL && item->explanation[0] != '\0') {
        text = item->explanation;
    }
    if (item != NULL && item->severity[0] != '\0') {
        severity = item->severity;
    }
    if (item != NULL && item->recommendation[0] != '\0') {
        recommendation = item->recommendation;
    }
    ev_line(fp, "Severity", severity);
    fputs("- **Text:** ", fp);
    md_plain(fp, text);
    fputs("\n", fp);
    ev_line(fp, "Recommendation", recommendation);
    fputs("\n", fp);
}

int report_md_write(const char *path, const report_info *info, const stored_sample *rows, size_t count,
                    const struct session_summary *summary, const anomaly_list *anomalies,
                    const struct insight *insights, size_t insight_count, const char *narrative)
{
    FILE *fp;
    const session_summary *stats = (const session_summary *)summary;
    const insight *items = (const insight *)insights;
    size_t i;

    (void)rows;
    (void)count;
    if (path == NULL || info == NULL) {
        return -1;
    }
    fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    fputs("# Metrics session\n\n", fp);
    fputs("Directory: ", fp);
    md_plain(fp, info->session_dir != NULL ? info->session_dir : "");
    fputs("\n\n", fp);
    fprintf(fp, "Interval: %d ms. Rows: %llu.\n\n", info->interval_ms, info->rows);
    if (info->pid_ok) {
        fputs("Attached process: ", fp);
        md_plain(fp, info->process_name != NULL ? info->process_name : "");
        fprintf(fp, " (pid %lu)\n\n", info->pid);
    }
    fputs("Blank cells are not available. A blank network cell is not a report of zero traffic.\n\n", fp);
    fputs("Charts are in report.html.\n\n", fp);
    write_md_summary(fp, info, stats, narrative);
    fputs("## Anomalies\n\n", fp);
    if (anomalies == NULL || anomalies->count == 0) {
        fputs("No anomalies detected.\n\n", fp);
    } else {
        for (i = 0; i < anomalies->count; i++) {
            const insight *item = (items != NULL && i < insight_count) ? &items[i] : NULL;

            write_md_anomaly(fp, &anomalies->items[i], item);
        }
    }
    if (ferror(fp)) {
        fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}
