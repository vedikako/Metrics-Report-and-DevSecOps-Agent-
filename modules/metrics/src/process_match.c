#include "process_match.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

static void normalize_name(const char *in, char *out, size_t out_n)
{
    const char *base = in;
    const char *p;
    size_t n;
    size_t i;

    if (out_n == 0) {
        return;
    }
    if (in == NULL) {
        out[0] = '\0';
        return;
    }
    for (p = in; *p != '\0'; p++) {
        if (*p == '\\' || *p == '/') {
            base = p + 1;
        }
    }
    n = strlen(base);
    if (n >= out_n) {
        n = out_n - 1;
    }
    for (i = 0; i < n; i++) {
        out[i] = (char)tolower((unsigned char)base[i]);
    }
    out[n] = '\0';
    if (n > 4 && strcmp(out + n - 4, ".exe") == 0) {
        out[n - 4] = '\0';
    }
}

static int names_equal(const char *query, const char *candidate)
{
    char a[260];
    char b[260];

    normalize_name(query, a, sizeof(a));
    normalize_name(candidate, b, sizeof(b));
    if (a[0] == '\0' || b[0] == '\0') {
        return 0;
    }
    if (strcmp(a, b) == 0) {
        return 1;
    }
#ifndef _WIN32
    {
        /* /proc/<pid>/comm keeps 15 characters. */
        size_t na = strlen(a);
        size_t nb = strlen(b);

        if (nb == 15 && na > 15 && strncmp(a, b, 15) == 0) {
            return 1;
        }
        if (na == 15 && nb > 15 && strncmp(b, a, 15) == 0) {
            return 1;
        }
    }
#endif
    return 0;
}

#ifdef _WIN32

static int snapshot_open(HANDLE *snap)
{
    *snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (*snap == INVALID_HANDLE_VALUE) {
        return -1;
    }
    return 0;
}

static void exe_name(const WCHAR *wide, char *buf, size_t buflen)
{
    if (buf == NULL || buflen == 0) {
        return;
    }
    buf[0] = '\0';
    if (wide == NULL) {
        return;
    }
    if (WideCharToMultiByte(CP_UTF8, 0, wide, -1, buf, (int)buflen, NULL, NULL) == 0) {
        buf[0] = '\0';
    }
}

int process_exists(unsigned long pid)
{
    HANDLE snap;
    PROCESSENTRY32W pe;
    int found = 0;

    if (pid == 0 || snapshot_open(&snap) != 0) {
        return 0;
    }
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if ((unsigned long)pe.th32ProcessID == pid) {
                found = 1;
                break;
            }
            pe.dwSize = sizeof(pe);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

int process_lookup_name(unsigned long pid, char *buf, size_t buflen)
{
    HANDLE snap;
    PROCESSENTRY32W pe;
    int found = 0;

    if (buf == NULL || buflen == 0) {
        return -1;
    }
    buf[0] = '\0';
    if (pid == 0 || snapshot_open(&snap) != 0) {
        return -1;
    }
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if ((unsigned long)pe.th32ProcessID == pid) {
                exe_name(pe.szExeFile, buf, buflen);
                found = 1;
                break;
            }
            pe.dwSize = sizeof(pe);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found ? 0 : -1;
}

int process_find_name(const char *name, unsigned long *pids, size_t cap,
                      size_t *out_n, int *truncated)
{
    HANDLE snap;
    PROCESSENTRY32W pe;
    size_t n = 0;

    if (out_n == NULL || truncated == NULL || name == NULL) {
        return -1;
    }
    *out_n = 0;
    *truncated = 0;
    if (snapshot_open(&snap) != 0) {
        return -1;
    }
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap, &pe)) {
        CloseHandle(snap);
        return -1;
    }
    do {
        char exe[260];

        exe_name(pe.szExeFile, exe, sizeof(exe));
        if (names_equal(name, exe)) {
            if (pids != NULL && n < cap) {
                pids[n++] = (unsigned long)pe.th32ProcessID;
            } else {
                *truncated = 1;
                break;
            }
        }
        pe.dwSize = sizeof(pe);
    } while (Process32NextW(snap, &pe));
    CloseHandle(snap);
    *out_n = n;
    return 0;
}

#else

static int comm_of(unsigned long pid, char *buf, size_t buflen)
{
    char path[64];
    FILE *fp;
    size_t n;

    if (buf == NULL || buflen == 0) {
        return -1;
    }
    buf[0] = '\0';
    snprintf(path, sizeof(path), "/proc/%lu/comm", pid);
    fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }
    if (fgets(buf, (int)buflen, fp) == NULL) {
        fclose(fp);
        buf[0] = '\0';
        return -1;
    }
    fclose(fp);
    n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    return 0;
}

static int pid_from_name(const char *name, unsigned long *pid)
{
    const char *p;
    char *end;
    unsigned long v;

    if (name == NULL || name[0] == '\0') {
        return -1;
    }
    for (p = name; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return -1;
        }
    }
    v = strtoul(name, &end, 10);
    if (end == name || *end != '\0') {
        return -1;
    }
    *pid = v;
    return 0;
}

int process_exists(unsigned long pid)
{
    char path[64];
    struct stat st;

    if (pid == 0) {
        return 0;
    }
    snprintf(path, sizeof(path), "/proc/%lu", pid);
    if (stat(path, &st) != 0) {
        return 0;
    }
    return S_ISDIR(st.st_mode) ? 1 : 0;
}

int process_lookup_name(unsigned long pid, char *buf, size_t buflen)
{
    if (!process_exists(pid)) {
        if (buf != NULL && buflen > 0) {
            buf[0] = '\0';
        }
        return -1;
    }
    return comm_of(pid, buf, buflen);
}

int process_find_name(const char *name, unsigned long *pids, size_t cap,
                      size_t *out_n, int *truncated)
{
    DIR *dir;
    struct dirent *ent;
    size_t n = 0;

    if (out_n == NULL || truncated == NULL || name == NULL) {
        return -1;
    }
    *out_n = 0;
    *truncated = 0;
    dir = opendir("/proc");
    if (dir == NULL) {
        return -1;
    }
    while ((ent = readdir(dir)) != NULL) {
        unsigned long pid = 0;
        char comm[64];

        if (pid_from_name(ent->d_name, &pid) != 0 || pid == 0) {
            continue;
        }
        if (comm_of(pid, comm, sizeof(comm)) != 0) {
            continue;
        }
        if (!names_equal(name, comm)) {
            continue;
        }
        if (pids != NULL && n < cap) {
            pids[n++] = pid;
        } else {
            *truncated = 1;
            break;
        }
    }
    closedir(dir);
    *out_n = n;
    return 0;
}

#endif
