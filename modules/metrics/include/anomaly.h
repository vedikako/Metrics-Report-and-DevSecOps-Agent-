#ifndef METRICS_ANOMALY_H
#define METRICS_ANOMALY_H

#include "sample.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANOMALY_Z_CAP 1e6
#define ANOMALY_OVERALL_CAP 10

/* Detector knobs. Zero is not a valid config; call detector_config_defaults. */
typedef struct detector_config {
    double z_threshold;
    int spike_window;
    int spike_min_samples;
    double noise_floor_net_bps;
    double noise_floor_disk_bps;
    double noise_floor_cpu_percent;
    double noise_floor_mem_percent;
    double min_scale_net_bps;
    double min_scale_disk_bps;
    double min_scale_cpu_percent;
    double min_scale_mem_percent;
    int merge_gap;
    int max_anomalies;
    int leak_min_samples;
    double error_burst_threshold;
    int error_burst_window_ms;
} detector_config;

typedef struct anomaly_evidence {
    double z;
    double median;
    double scale;
    double peak_value;
    double peak_z;
    double slope;
    double rise_ratio;
    double spearman_rho;
    double start_value;
    double end_value;
    double window_sum;
    double threshold;
    uint64_t start_ms;
    uint64_t end_ms;
    uint64_t duration_ms;
} anomaly_evidence;

typedef struct anomaly_rec {
    char id[16];
    char method[16];
    char metric[32];
    char scope[16];
    int pid_ok;
    unsigned long pid;
    uint64_t timestamp_ms;
    double score;
    anomaly_evidence evidence;
} anomaly_rec;

typedef struct anomaly_list {
    anomaly_rec *items;
    size_t count;
    size_t suppressed;
} anomaly_list;

void detector_config_defaults(detector_config *cfg);

/* Missing files keep the defaults. A present but malformed file returns -1.
 * path NULL reads config/metrics.json, then config/policy.json for
 * error_burst_threshold only. */
int detector_config_load(detector_config *cfg, const char *path);

/* Blank cells are omitted. cfg NULL uses the defaults. Ids are A001, A002, ...
 * in start-time order. At most max_anomalies (default 10) are kept. */
int anomaly_detect(const stored_sample *rows, size_t count, const detector_config *cfg,
                   anomaly_list *out);
void anomaly_list_free(anomaly_list *list);

int anomaly_write_json(const char *path, const anomaly_list *list);

#ifdef __cplusplus
}
#endif

#endif
