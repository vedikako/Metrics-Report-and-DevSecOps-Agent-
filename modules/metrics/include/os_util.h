#ifndef METRICS_OS_UTIL_H
#define METRICS_OS_UTIL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

uint64_t os_now_ms(void);
uint64_t os_mono_ms(void);
void os_sleep_ms(unsigned ms);
void os_utc_compact(char *buf, size_t n);
int os_mkdir_p(const char *path);
unsigned long os_current_pid(void);

/* 1 elevated, 0 standard user, -1 unknown. */
int os_is_elevated(void);

#ifdef __cplusplus
}
#endif

#endif
