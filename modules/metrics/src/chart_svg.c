#include "report.h"

#include <string.h>

static int is_system_rss(const stored_sample *row)
{
    return strcmp(row->scope, "system") == 0 && row->mem_rss_bytes.ok;
}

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

int chart_svg_write_memory(FILE *fp, const stored_sample *rows, size_t count)
{
    size_t i;
    uint64_t ts_min = 0;
    uint64_t ts_max = 0;
    double y_min = 0;
    double y_max = 0;
    int have = 0;
    const int left = 96;
    const int right = 780;
    const int top = 28;
    const int bottom = 228;
    const int height = 300;

    if (fp == NULL) {
        return -1;
    }
    for (i = 0; i < count; i++) {
        double v;

        if (!is_system_rss(&rows[i])) {
            continue;
        }
        v = (double)rows[i].mem_rss_bytes.value;
        if (!have) {
            ts_min = rows[i].timestamp_ms;
            ts_max = rows[i].timestamp_ms;
            y_min = v;
            y_max = v;
            have = 1;
        } else {
            if (rows[i].timestamp_ms < ts_min) {
                ts_min = rows[i].timestamp_ms;
            }
            if (rows[i].timestamp_ms > ts_max) {
                ts_max = rows[i].timestamp_ms;
            }
            if (v < y_min) {
                y_min = v;
            }
            if (v > y_max) {
                y_max = v;
            }
        }
    }

    fputs("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"800\" height=\"300\" "
          "viewBox=\"0 0 800 300\" role=\"img\">\n",
          fp);
    fputs("<title>System memory RSS</title>\n", fp);
    fprintf(fp, "<rect x=\"0\" y=\"0\" width=\"800\" height=\"%d\" fill=\"#ffffff\"/>\n", height);
    fputs("<text x=\"400\" y=\"18\" text-anchor=\"middle\" font-family=\"sans-serif\" "
          "font-size=\"14\" fill=\"#1a1a1a\">System memory (RSS bytes)</text>\n",
          fp);

    if (!have) {
        fputs("<text x=\"400\" y=\"150\" text-anchor=\"middle\" font-family=\"sans-serif\" "
              "font-size=\"14\" fill=\"#666\">not available</text>\n</svg>\n",
              fp);
        return 0;
    }

    if (y_max == y_min) {
        double pad = y_max > 0 ? y_max * 0.05 : 1.0;

        if (pad < 1.0) {
            pad = 1.0;
        }
        y_min -= pad;
        y_max += pad;
    }

    fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n",
            left, top, left, bottom);
    fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n",
            left, bottom, right, bottom);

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
            format_bytes(label, sizeof(label), value < 0 ? 0 : value);
            fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n",
                    left - 4, y, left, y);
            fprintf(fp,
                    "<text x=\"4\" y=\"%d\" font-family=\"sans-serif\" font-size=\"11\" "
                    "fill=\"#444\">%s</text>\n",
                    text_y, label);
        }
        if (ts_max == ts_min) {
            int x = (left + right) / 2;

            fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n", x,
                    bottom, x, bottom + 4);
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
                fprintf(fp, "<line x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\" stroke=\"#cccccc\"/>\n",
                        x, bottom, x, bottom + 4);
                fprintf(fp,
                        "<text x=\"%d\" y=\"%d\" text-anchor=\"%s\" font-family=\"sans-serif\" "
                        "font-size=\"11\" fill=\"#444\">%s</text>\n",
                        x, bottom + 18, anchor, label);
            }
        }
    }

    {
        int open = 0;

        for (i = 0; i < count; i++) {
            double tx;
            double ty;
            int x;
            int y;

            if (!is_system_rss(&rows[i])) {
                if (open) {
                    fputs("\"/>\n", fp);
                    open = 0;
                }
                continue;
            }
            if (ts_max == ts_min) {
                tx = (left + right) / 2.0;
            } else {
                tx = left + (right - left) * (double)(rows[i].timestamp_ms - ts_min) /
                                (double)(ts_max - ts_min);
            }
            ty = bottom - (bottom - top) * ((double)rows[i].mem_rss_bytes.value - y_min) /
                             (y_max - y_min);
            x = (int)(tx + 0.5);
            y = (int)(ty + 0.5);
            if (!open) {
                fprintf(fp, "<polyline fill=\"none\" stroke=\"#1f4e79\" stroke-width=\"2\" points=\"%d,%d",
                        x, y);
                open = 1;
            } else {
                fprintf(fp, " %d,%d", x, y);
            }
        }
        if (open) {
            fputs("\"/>\n", fp);
        }
    }

    for (i = 0; i < count; i++) {
        double tx;
        double ty;
        int x;
        int y;

        if (!is_system_rss(&rows[i])) {
            continue;
        }
        if (ts_max == ts_min) {
            tx = (left + right) / 2.0;
        } else {
            tx = left + (right - left) * (double)(rows[i].timestamp_ms - ts_min) /
                            (double)(ts_max - ts_min);
        }
        ty = bottom - (bottom - top) * ((double)rows[i].mem_rss_bytes.value - y_min) / (y_max - y_min);
        x = (int)(tx + 0.5);
        y = (int)(ty + 0.5);
        fprintf(fp, "<circle cx=\"%d\" cy=\"%d\" r=\"2.5\" fill=\"#1f4e79\"/>\n", x, y);
    }
    fputs("</svg>\n", fp);
    return 0;
}
