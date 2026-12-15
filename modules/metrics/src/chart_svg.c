#include "report.h"

#include <stdlib.h>
#include <string.h>

static void format_bytes(char *dst, size_t n, double value)
{
    double v = value;

    if (v < 0) {
        v = 0;
    }
    if (v < 1024.0) {
        snprintf(dst, n, "%.0f B", v);
    } else if (v < 1024.0 * 1024.0) {
        snprintf(dst, n, "%.1f KiB", v / 1024.0);
    } else if (v < 1024.0 * 1024.0 * 1024.0) {
        snprintf(dst, n, "%.1f MiB", v / (1024.0 * 1024.0));
    } else {
        snprintf(dst, n, "%.2f GiB", v / (1024.0 * 1024.0 * 1024.0));
    }
}

static void format_number(char *dst, size_t n, double value)
{
    double a = value < 0 ? -value : value;

    if (a >= 100.0) {
        snprintf(dst, n, "%.0f", value);
    } else if (a >= 10.0) {
        snprintf(dst, n, "%.1f", value);
    } else {
        snprintf(dst, n, "%.2f", value);
    }
}

static void xml_text(FILE *fp, const char *s)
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
        } else {
            fputc((int)c, fp);
        }
    }
}

static int system_field(const stored_sample *row, int field, double *out)
{
    if (strcmp(row->scope, "system") != 0) {
        return -1;
    }
    if (field == CHART_MEM_RSS) {
        if (!row->mem_rss_bytes.ok) {
            return 0;
        }
        *out = (double)row->mem_rss_bytes.value;
        return 1;
    }
    if (field == CHART_CPU) {
        if (!row->cpu_percent.ok) {
            return 0;
        }
        *out = row->cpu_percent.value;
        return 1;
    }
    if (field == CHART_NET_RX) {
        if (!row->net_rx_bps.ok) {
            return 0;
        }
        *out = row->net_rx_bps.value;
        return 1;
    }
    if (field == CHART_NET_TX) {
        if (!row->net_tx_bps.ok) {
            return 0;
        }
        *out = row->net_tx_bps.value;
        return 1;
    }
    if (field == CHART_DISK_READ) {
        if (!row->disk_read_bps.ok) {
            return 0;
        }
        *out = row->disk_read_bps.value;
        return 1;
    }
    if (field == CHART_DISK_WRITE) {
        if (!row->disk_write_bps.ok) {
            return 0;
        }
        *out = row->disk_write_bps.value;
        return 1;
    }
    return -1;
}

size_t chart_collect_system(chart_point *dst, const stored_sample *rows, size_t count, int field)
{
    size_t i;
    size_t n = 0;

    if (dst == NULL || rows == NULL) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        double v = 0;
        int rc = system_field(&rows[i], field, &v);

        if (rc < 0) {
            continue;
        }
        dst[n].t_ms = rows[i].timestamp_ms;
        dst[n].ok = rc;
        dst[n].value = rc ? v : 0;
        n++;
    }
    return n;
}

static int metric_on_chart(const char *metric, int chart_kind)
{
    if (metric == NULL) {
        return 0;
    }
    if (chart_kind == CHART_MEM_RSS || chart_kind == CHART_PROC_MEM) {
        return strcmp(metric, "mem_rss_bytes") == 0 || strcmp(metric, "mem_percent") == 0;
    }
    if (chart_kind == CHART_CPU) {
        return strcmp(metric, "cpu_percent") == 0;
    }
    if (chart_kind == CHART_BANDWIDTH) {
        return strcmp(metric, "net_rx_bps") == 0 || strcmp(metric, "net_tx_bps") == 0;
    }
    if (chart_kind == CHART_DISK) {
        return strcmp(metric, "disk_read_bps") == 0 || strcmp(metric, "disk_write_bps") == 0;
    }
    return 0;
}

static int scope_matches(const anomaly_rec *rec, int scope_mode, unsigned long pid)
{
    int is_process;

    if (rec == NULL) {
        return 0;
    }
    if (scope_mode == 0) {
        return 1;
    }
    is_process = strcmp(rec->scope, "process") == 0;
    if (scope_mode == 2) {
        return is_process && rec->pid_ok && rec->pid == pid;
    }
    return !is_process;
}

size_t chart_anomaly_spans(chart_span *dst, size_t cap, const anomaly_list *list, int chart_kind,
                           int scope_mode, unsigned long pid)
{
    size_t i;
    size_t n = 0;

    if (dst == NULL || list == NULL || list->items == NULL) {
        return 0;
    }
    for (i = 0; i < list->count && n < cap; i++) {
        if (!metric_on_chart(list->items[i].metric, chart_kind)) {
            continue;
        }
        if (!scope_matches(&list->items[i], scope_mode, pid)) {
            continue;
        }
        snprintf(dst[n].id, sizeof(dst[n].id), "%s", list->items[i].id);
        dst[n].start_ms = list->items[i].evidence.start_ms;
        dst[n].end_ms = list->items[i].evidence.end_ms;
        dst[n].leak = strcmp(list->items[i].method, "leak") == 0;
        n++;
    }
    return n;
}

static double x_of(uint64_t ts, uint64_t ts_min, uint64_t ts_max, int left, int right)
{
    if (ts_max == ts_min) {
        return (left + right) / 2.0;
    }
    if (ts < ts_min) {
        ts = ts_min;
    }
    if (ts > ts_max) {
        ts = ts_max;
    }
    return (double)left + (double)(right - left) * (double)(ts - ts_min) / (double)(ts_max - ts_min);
}

static void consider_series(const chart_point *pts, size_t n, int *have, uint64_t *ts_min, uint64_t *ts_max,
                            double *y_min, double *y_max)
{
    size_t i;

    if (pts == NULL) {
        return;
    }
    for (i = 0; i < n; i++) {
        if (!pts[i].ok) {
            continue;
        }
        if (!*have) {
            *ts_min = pts[i].t_ms;
            *ts_max = pts[i].t_ms;
            *y_min = pts[i].value;
            *y_max = pts[i].value;
            *have = 1;
        } else {
            if (pts[i].t_ms < *ts_min) {
                *ts_min = pts[i].t_ms;
            }
            if (pts[i].t_ms > *ts_max) {
                *ts_max = pts[i].t_ms;
            }
            if (pts[i].value < *y_min) {
                *y_min = pts[i].value;
            }
            if (pts[i].value > *y_max) {
                *y_max = pts[i].value;
            }
        }
    }
}

static void write_polyline(FILE *fp, const chart_point *pts, size_t n, const char *color, uint64_t ts_min,
                           uint64_t ts_max, double y_min, double y_max, int left, int right, int top,
                           int bottom)
{
    size_t i;
    int open = 0;

    if (pts == NULL || color == NULL) {
        return;
    }
    for (i = 0; i < n; i++) {
        double tx;
        double ty;
        int x;
        int y;

        if (!pts[i].ok) {
            if (open) {
                fputs("\"/>\n", fp);
                open = 0;
            }
            continue;
        }
        tx = x_of(pts[i].t_ms, ts_min, ts_max, left, right);
        ty = (double)bottom - (double)(bottom - top) * (pts[i].value - y_min) / (y_max - y_min);
        x = (int)(tx + 0.5);
        y = (int)(ty + 0.5);
        if (!open) {
            fprintf(fp, "<polyline fill=\"none\" stroke=\"%s\" stroke-width=\"2\" points=\"%d,%d", color, x,
                    y);
            open = 1;
        } else {
            fprintf(fp, " %d,%d", x, y);
        }
    }
    if (open) {
        fputs("\"/>\n", fp);
    }
    for (i = 0; i < n; i++) {
        double tx;
        double ty;
        int x;
        int y;

        if (!pts[i].ok) {
            continue;
        }
        tx = x_of(pts[i].t_ms, ts_min, ts_max, left, right);
        ty = (double)bottom - (double)(bottom - top) * (pts[i].value - y_min) / (y_max - y_min);
        x = (int)(tx + 0.5);
        y = (int)(ty + 0.5);
        fprintf(fp, "<circle cx=\"%d\" cy=\"%d\" r=\"2.5\" fill=\"%s\"/>\n", x, y, color);
    }
}

int chart_svg_write(FILE *fp, const char *title, const chart_point *a, size_t na, const char *a_label,
                    const char *a_color, const chart_point *b, size_t nb, const char *b_label,
                    const char *b_color, const chart_span *marks, size_t nmarks, int bytes_axis,
                    int interval_ms, int *y_axis_not_zero)
{
    uint64_t ts_min = 0;
    uint64_t ts_max = 0;
    double y_min = 0;
    double y_max = 0;
    double raw_ymin = 0;
    int have = 0;
    const int left = 96;
    const int right = 780;
    const int top = 28;
    const int bottom = 228;
    const int height = 300;
    int sample_px = 4;

    if (y_axis_not_zero != NULL) {
        *y_axis_not_zero = 0;
    }
    if (fp == NULL) {
        return -1;
    }
    consider_series(a, na, &have, &ts_min, &ts_max, &y_min, &y_max);
    consider_series(b, nb, &have, &ts_min, &ts_max, &y_min, &y_max);
    raw_ymin = y_min;

    fputs("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"800\" height=\"300\" "
          "viewBox=\"0 0 800 300\" role=\"img\">\n<title>",
          fp);
    xml_text(fp, title != NULL ? title : "");
    fputs("</title>\n", fp);
    fprintf(fp, "<rect x=\"0\" y=\"0\" width=\"800\" height=\"%d\" fill=\"#ffffff\"/>\n", height);
    fputs("<text x=\"400\" y=\"18\" text-anchor=\"middle\" font-family=\"sans-serif\" "
          "font-size=\"14\" fill=\"#1a1a1a\">",
          fp);
    xml_text(fp, title != NULL ? title : "");
    fputs("</text>\n", fp);

    if (!have) {
        fputs("<text x=\"400\" y=\"150\" text-anchor=\"middle\" font-family=\"sans-serif\" "
              "font-size=\"14\" fill=\"#666\">not available</text>\n</svg>\n",
              fp);
        return 0;
    }
    if (y_axis_not_zero != NULL && raw_ymin > 0) {
        *y_axis_not_zero = 1;
    }
    if (y_max == y_min) {
        double pad = y_max > 0 ? y_max * 0.05 : 1.0;

        if (pad < 1.0) {
            pad = 1.0;
        }
        y_min -= pad;
        y_max += pad;
    }
    if (interval_ms > 0 && ts_max > ts_min) {
        double px = (double)(right - left) * (double)interval_ms / (double)(ts_max - ts_min);

        if (px >= 2.0) {
            sample_px = (int)(px + 0.5);
        }
    }

    fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n", left, top, left,
            bottom);
    fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n", left, bottom, right,
            bottom);

    {
        int k;
        double span_s = (double)(ts_max - ts_min) / 1000.0;

        for (k = 0; k < 5; k++) {
            double frac = (double)k / 4.0;
            double value = y_max - (y_max - y_min) * frac;
            int y = top + (int)((bottom - top) * frac + 0.5);
            int text_y = y + 4;
            char label[64];

            if (text_y < top + 4) {
                text_y = top + 4;
            }
            if (bytes_axis) {
                format_bytes(label, sizeof(label), value < 0 ? 0 : value);
            } else {
                format_number(label, sizeof(label), value);
            }
            fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n", left - 4, y,
                    left, y);
            fprintf(fp,
                    "<text x=\"4\" y=\"%d\" font-family=\"sans-serif\" font-size=\"11\" "
                    "fill=\"#444\">%s</text>\n",
                    text_y, label);
        }
        if (ts_max == ts_min) {
            int x = (left + right) / 2;

            fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n", x, bottom, x,
                    bottom + 4);
            fprintf(fp,
                    "<text x=\"%d\" y=\"%d\" text-anchor=\"middle\" font-family=\"sans-serif\" "
                    "font-size=\"11\" fill=\"#444\">0 s</text>\n",
                    x, bottom + 18);
        } else {
            for (k = 0; k < 5; k++) {
                double frac = (double)k / 4.0;
                double seconds = span_s * frac;
                double nearest = (double)((long)(seconds + 0.5));
                double diff = seconds - nearest;
                int x = left + (int)((right - left) * frac + 0.5);
                char label[64];
                const char *anchor = "middle";

                if (diff < 0) {
                    diff = -diff;
                }
                if (diff < 0.05) {
                    snprintf(label, sizeof(label), "%.0f s", seconds);
                } else {
                    snprintf(label, sizeof(label), "%.1f s", seconds);
                }
                if (k == 0) {
                    anchor = "start";
                } else if (k == 4) {
                    anchor = "end";
                }
                fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n", x,
                        bottom, x, bottom + 4);
                fprintf(fp,
                        "<text x=\"%d\" y=\"%d\" text-anchor=\"%s\" font-family=\"sans-serif\" "
                        "font-size=\"11\" fill=\"#444\">%s</text>\n",
                        x, bottom + 18, anchor, label);
            }
        }
    }

    if (marks != NULL && nmarks > 0) {
        struct mark_place {
            int xa;
            int width;
            int label_x0;
            int label_x1;
            int lane;
            int leak;
            char id[16];
        } *placed;
        size_t i;
        size_t j;

        placed = (struct mark_place *)calloc(nmarks, sizeof(*placed));
        if (placed == NULL) {
            return -1;
        }
        for (i = 0; i < nmarks; i++) {
            double x0 = x_of(marks[i].start_ms, ts_min, ts_max, left, right);
            double x1 = x_of(marks[i].end_ms, ts_min, ts_max, left, right);
            int xb;
            int label_w;
            int center;
            int lane;

            if (x1 < x0) {
                double swap = x0;

                x0 = x1;
                x1 = swap;
            }
            placed[i].xa = (int)(x0 + 0.5);
            xb = (int)(x1 + 0.5);
            placed[i].width = xb - placed[i].xa;
            if (placed[i].width < sample_px) {
                placed[i].width = sample_px;
                placed[i].xa = (int)((x0 + x1) * 0.5 + 0.5) - placed[i].width / 2;
                if (placed[i].xa < left) {
                    placed[i].xa = left;
                }
                if (placed[i].xa + placed[i].width > right) {
                    placed[i].xa = right - placed[i].width;
                }
            }
            placed[i].leak = marks[i].leak;
            snprintf(placed[i].id, sizeof(placed[i].id), "%s", marks[i].id);
            label_w = (int)strlen(placed[i].id) * 6 + 4;
            if (label_w < 16) {
                label_w = 16;
            }
            center = placed[i].xa + placed[i].width / 2;
            placed[i].label_x0 = center - label_w / 2;
            placed[i].label_x1 = placed[i].label_x0 + label_w;
            lane = 0;
            for (;;) {
                int clash = 0;

                for (j = 0; j < i; j++) {
                    if (placed[j].lane != lane) {
                        continue;
                    }
                    if (placed[i].label_x0 < placed[j].label_x1 + 4 &&
                        placed[j].label_x0 < placed[i].label_x1 + 4) {
                        clash = 1;
                        break;
                    }
                }
                if (!clash || lane >= 5) {
                    break;
                }
                lane++;
            }
            placed[i].lane = lane;
        }
        for (i = 0; i < nmarks; i++) {
            int band_y;
            int band_h;

            if (placed[i].leak) {
                band_y = top;
                band_h = 6;
                fprintf(fp, "<rect x=\"%d\" y=\"%d\" width=\"%d\" height=\"%d\" fill=\"#c45c26\"/>\n",
                        placed[i].xa, band_y, placed[i].width, band_h);
            } else {
                band_y = top;
                band_h = bottom - top;
                fprintf(fp,
                        "<rect x=\"%d\" y=\"%d\" width=\"%d\" height=\"%d\" fill=\"#c45c26\" "
                        "fill-opacity=\"0.18\"/>\n",
                        placed[i].xa, band_y, placed[i].width, band_h);
            }
        }
        for (i = 0; i < nmarks; i++) {
            int label_y = top + 16 + placed[i].lane * 12;
            int center = placed[i].xa + placed[i].width / 2;

            if (label_y > bottom - 8) {
                label_y = bottom - 8;
            }
            fprintf(fp,
                    "<text x=\"%d\" y=\"%d\" text-anchor=\"middle\" font-family=\"sans-serif\" "
                    "font-size=\"10\" fill=\"#8a3b12\">",
                    center, label_y);
            xml_text(fp, placed[i].id);
            fputs("</text>\n", fp);
        }
        free(placed);
    }

    write_polyline(fp, a, na, a_color != NULL ? a_color : "#1f4e79", ts_min, ts_max, y_min, y_max, left,
                   right, top, bottom);
    if (b != NULL && b_label != NULL) {
        write_polyline(fp, b, nb, b_color != NULL ? b_color : "#b85c38", ts_min, ts_max, y_min, y_max, left,
                       right, top, bottom);
        fprintf(fp,
                "<rect x=\"560\" y=\"28\" width=\"12\" height=\"8\" fill=\"%s\"/>"
                "<text x=\"576\" y=\"36\" font-family=\"sans-serif\" font-size=\"11\" fill=\"#333\">",
                a_color != NULL ? a_color : "#1f4e79");
        xml_text(fp, a_label != NULL ? a_label : "");
        fputs("</text>\n", fp);
        fprintf(fp,
                "<rect x=\"660\" y=\"28\" width=\"12\" height=\"8\" fill=\"%s\"/>"
                "<text x=\"676\" y=\"36\" font-family=\"sans-serif\" font-size=\"11\" fill=\"#333\">",
                b_color != NULL ? b_color : "#b85c38");
        xml_text(fp, b_label);
        fputs("</text>\n", fp);
    }
    fputs("</svg>\n", fp);
    if (ferror(fp)) {
        return -1;
    }
    return 0;
}

static int write_one_chart(FILE *fp, const char *title, const chart_point *a, size_t na, const char *a_label,
                           const char *a_color, const chart_point *b, size_t nb, const char *b_label,
                           const char *b_color, const anomaly_list *list, int chart_kind, int scope_mode,
                           unsigned long pid, int bytes_axis, int interval_ms, const char *footnote,
                           int note_nonzero_axis)
{
    chart_span *marks = NULL;
    size_t nmarks = 0;
    size_t cap;
    int rc;
    int y_not_zero = 0;

    fputs("<h2>", fp);
    xml_text(fp, title);
    fputs("</h2>\n", fp);
    cap = (list != NULL) ? list->count : 0;
    if (cap > 0) {
        marks = (chart_span *)calloc(cap, sizeof(*marks));
        if (marks == NULL) {
            return -1;
        }
        nmarks = chart_anomaly_spans(marks, cap, list, chart_kind, scope_mode, pid);
    }
    rc = chart_svg_write(fp, title, a, na, a_label, a_color, b, nb, b_label, b_color, marks, nmarks,
                         bytes_axis, interval_ms, &y_not_zero);
    free(marks);
    if (rc != 0) {
        return -1;
    }
    if (note_nonzero_axis && y_not_zero) {
        fputs("<p class=\"na\">Y-axis does not start at zero.</p>\n", fp);
    }
    if (footnote != NULL) {
        fputs("<p class=\"na\">", fp);
        xml_text(fp, footnote);
        fputs("</p>\n", fp);
    }
    return 0;
}

static size_t collect_process_rss(chart_point *dst, const stored_sample *rows, size_t count,
                                   unsigned long pid)
{
    size_t i;
    size_t n = 0;

    if (dst == NULL || rows == NULL) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        const stored_sample *row = &rows[i];

        if (strcmp(row->scope, "process") != 0 || !row->pid_ok || row->pid != pid) {
            continue;
        }
        dst[n].t_ms = row->timestamp_ms;
        if (row->mem_rss_bytes.ok) {
            dst[n].ok = 1;
            dst[n].value = (double)row->mem_rss_bytes.value;
        } else {
            dst[n].ok = 0;
            dst[n].value = 0;
        }
        n++;
    }
    return n;
}

int charts_write_session(FILE *fp, const stored_sample *rows, size_t count, const anomaly_list *list,
                         int interval_ms, int pid_ok, unsigned long pid)
{
    chart_point *mem = NULL;
    chart_point *proc = NULL;
    chart_point *cpu = NULL;
    chart_point *rx = NULL;
    chart_point *tx = NULL;
    chart_point *dr = NULL;
    chart_point *dw = NULL;
    size_t nmem = 0;
    size_t nproc = 0;
    size_t ncpu = 0;
    size_t nrx = 0;
    size_t ntx = 0;
    size_t ndr = 0;
    size_t ndw = 0;
    int rc = 0;

    if (fp == NULL) {
        return -1;
    }
    if (count > 0 && rows != NULL) {
        mem = (chart_point *)calloc(count, sizeof(*mem));
        proc = (chart_point *)calloc(count, sizeof(*proc));
        cpu = (chart_point *)calloc(count, sizeof(*cpu));
        rx = (chart_point *)calloc(count, sizeof(*rx));
        tx = (chart_point *)calloc(count, sizeof(*tx));
        dr = (chart_point *)calloc(count, sizeof(*dr));
        dw = (chart_point *)calloc(count, sizeof(*dw));
        if (mem == NULL || proc == NULL || cpu == NULL || rx == NULL || tx == NULL || dr == NULL ||
            dw == NULL) {
            free(mem);
            free(proc);
            free(cpu);
            free(rx);
            free(tx);
            free(dr);
            free(dw);
            return -1;
        }
        nmem = chart_collect_system(mem, rows, count, CHART_MEM_RSS);
        if (pid_ok) {
            nproc = collect_process_rss(proc, rows, count, pid);
        }
        ncpu = chart_collect_system(cpu, rows, count, CHART_CPU);
        nrx = chart_collect_system(rx, rows, count, CHART_NET_RX);
        ntx = chart_collect_system(tx, rows, count, CHART_NET_TX);
        ndr = chart_collect_system(dr, rows, count, CHART_DISK_READ);
        ndw = chart_collect_system(dw, rows, count, CHART_DISK_WRITE);
    }
    if (write_one_chart(fp, "System memory in use", mem, nmem, "memory", "#1f4e79", NULL, 0, NULL, NULL,
                        list, CHART_MEM_RSS, 1, 0, 1, interval_ms,
                        "Gaps in the line are samples where system memory was not available.", 1) != 0 ||
        (pid_ok &&
         write_one_chart(fp, "Process memory", proc, nproc, "memory", "#1f4e79", NULL, 0, NULL, NULL, list,
                         CHART_PROC_MEM, 2, pid, 1, interval_ms,
                         "Gaps in the line are samples where process memory was not available.", 1) != 0) ||
        write_one_chart(fp, "CPU", cpu, ncpu, "cpu", "#0b6e4f", NULL, 0, NULL, NULL, list, CHART_CPU, 0, 0,
                        0, interval_ms, "Gaps in the line are samples where system CPU was not available.",
                        0) != 0 ||
        write_one_chart(fp, "Bandwidth", rx, nrx, "receive", "#1f4e79", tx, ntx, "transmit", "#b85c38",
                        list, CHART_BANDWIDTH, 0, 0, 1, interval_ms,
                        "Gaps in the line are samples where system bandwidth was not available. A gap is "
                        "not zero traffic. Shaded bands mark anomaly intervals.",
                        0) != 0 ||
        write_one_chart(fp, "Disk", dr, ndr, "read", "#1f4e79", dw, ndw, "write", "#b85c38", list,
                        CHART_DISK, 0, 0, 1, interval_ms,
                        "Gaps in the line are samples where system disk was not available. Shaded bands "
                        "mark anomaly intervals.",
                        0) != 0) {
        rc = -1;
    }
    free(mem);
    free(proc);
    free(cpu);
    free(rx);
    free(tx);
    free(dr);
    free(dw);
    return rc;
}

int report_spike_warmup_seconds(const report_info *info)
{
    int min_n;
    int interval;

    if (info == NULL) {
        return 15;
    }
    min_n = info->spike_min_samples > 0 ? info->spike_min_samples : 15;
    interval = info->interval_ms > 0 ? info->interval_ms : 1000;
    return (min_n * interval + 999) / 1000;
}
