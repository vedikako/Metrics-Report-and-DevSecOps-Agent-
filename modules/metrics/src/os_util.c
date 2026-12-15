#include "os_util.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

uint64_t os_now_ms(void)
{
#ifdef _WIN32
    FILETIME ft;
    ULARGE_INTEGER u;

    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (u.QuadPart - 116444736000000000ULL) / 10000ULL;
#else
    struct timespec ts;

    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
#endif
}

uint64_t os_mono_ms(void)
{
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
#endif
}

void os_sleep_ms(unsigned ms)
{
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec ts;

    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&ts, &ts) != 0) {
        if (errno != EINTR) {
            break;
        }
    }
#endif
}

void os_utc_compact(char *buf, size_t n)
{
    time_t now;
    struct tm tm;

    if (buf == NULL || n == 0) {
        return;
    }
    buf[0] = '\0';
    now = time(NULL);
#ifdef _WIN32
    if (gmtime_s(&tm, &now) != 0) {
        return;
    }
#else
    if (gmtime_r(&now, &tm) == NULL) {
        return;
    }
#endif
    strftime(buf, n, "%Y%m%dT%H%M%SZ", &tm);
}

static int mkdir_one(const char *path)
{
#ifdef _WIN32
    if (_mkdir(path) == 0 || errno == EEXIST) {
        return 0;
    }
#else
    if (mkdir(path, 0755) == 0 || errno == EEXIST) {
        return 0;
    }
#endif
    return -1;
}

static int is_drive_prefix(const char *path)
{
    return path[0] != '\0' && path[1] == ':' && path[2] == '\0';
}

int os_mkdir_p(const char *path)
{
    char buf[1024];
    size_t i;
    size_t n;

    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    n = strlen(path);
    if (n >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, path, n + 1);
    for (i = 0; i < n; i++) {
        if (buf[i] == '\\') {
            buf[i] = '/';
        }
    }
    while (n > 0 && buf[n - 1] == '/') {
        buf[--n] = '\0';
    }
    if (n == 0) {
        return -1;
    }
    for (i = 1; i < n; i++) {
        if (buf[i] != '/') {
            continue;
        }
        buf[i] = '\0';
        if (buf[0] != '\0' && !is_drive_prefix(buf)) {
            if (mkdir_one(buf) != 0) {
                return -1;
            }
        }
        buf[i] = '/';
    }
    return mkdir_one(buf);
}

unsigned long os_current_pid(void)
{
#ifdef _WIN32
    return (unsigned long)GetCurrentProcessId();
#else
    return (unsigned long)getpid();
#endif
}

int os_is_elevated(void)
{
#ifdef _WIN32
    HANDLE token = NULL;
    TOKEN_ELEVATION elev;
    DWORD got = 0;
    int yes = 0;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return -1;
    }
    if (!GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &got)) {
        CloseHandle(token);
        return -1;
    }
    yes = elev.TokenIsElevated ? 1 : 0;
    CloseHandle(token);
    return yes;
#else
    if (geteuid() == 0) {
        return 1;
    }
    return 0;
#endif
}
