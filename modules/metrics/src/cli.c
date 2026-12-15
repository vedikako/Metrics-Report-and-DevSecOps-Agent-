#include "metrics.h"
#include "probe.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#else
#include <poll.h>
#include <unistd.h>
#endif

static atomic_int g_interrupted;

static void on_sigint(int sig)
{
    (void)sig;
    atomic_store(&g_interrupted, 1);
}

#ifdef _WIN32
static BOOL WINAPI ctrl_handler(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT) {
        atomic_store(&g_interrupted, 1);
        return TRUE;
    }
    return FALSE;
}

static int read_console_line(HANDLE handle, char *buf, size_t cap)
{
    size_t n = 0;

    if (cap == 0) {
        return -1;
    }
    while (!atomic_load(&g_interrupted)) {
        INPUT_RECORD rec;
        DWORD got = 0;
        WORD rep;
        WORD i;

        if (!PeekConsoleInputA(handle, &rec, 1, &got)) {
            return -1;
        }
        if (got == 0) {
            Sleep(30);
            continue;
        }
        if (!ReadConsoleInputA(handle, &rec, 1, &got)) {
            return -1;
        }
        if (rec.EventType != KEY_EVENT || !rec.Event.KeyEvent.bKeyDown) {
            continue;
        }
        if (atomic_load(&g_interrupted)) {
            return -1;
        }
        rep = rec.Event.KeyEvent.wRepeatCount;
        if (rep == 0) {
            rep = 1;
        }
        for (i = 0; i < rep; i++) {
            char ch = rec.Event.KeyEvent.uChar.AsciiChar;
            WORD vk = rec.Event.KeyEvent.wVirtualKeyCode;

            if (vk == VK_RETURN) {
                buf[n] = '\0';
                putchar('\n');
                fflush(stdout);
                return 0;
            }
            if (vk == VK_BACK || ch == '\b') {
                if (n > 0) {
                    n--;
                    fputs("\b \b", stdout);
                    fflush(stdout);
                }
                continue;
            }
            if (ch == 3) {
                atomic_store(&g_interrupted, 1);
                return -1;
            }
            if (ch >= 32 && n + 1 < cap) {
                buf[n++] = ch;
                putchar(ch);
                fflush(stdout);
            }
        }
    }
    return -1;
}

static int read_pipe_line(HANDLE handle, char *buf, size_t cap)
{
    size_t n = 0;

    while (!atomic_load(&g_interrupted)) {
        DWORD avail = 0;
        char ch = 0;
        DWORD got = 0;

        if (!PeekNamedPipe(handle, NULL, 0, NULL, &avail, NULL)) {
            return -1;
        }
        if (avail == 0) {
            Sleep(30);
            continue;
        }
        if (!ReadFile(handle, &ch, 1, &got, NULL) || got == 0) {
            return -1;
        }
        if (ch == '\r') {
            continue;
        }
        if (ch == '\n') {
            buf[n] = '\0';
            return 0;
        }
        if (n + 1 < cap) {
            buf[n++] = ch;
        }
    }
    return -1;
}

static int read_file_line(char *buf, size_t cap)
{
    if (atomic_load(&g_interrupted)) {
        return -1;
    }
    if (fgets(buf, (int)cap, stdin) == NULL) {
        return -1;
    }
    return 0;
}
#else
static int read_posix_line(char *buf, size_t cap)
{
    size_t n = 0;
    int echo = isatty(STDIN_FILENO);

    while (!atomic_load(&g_interrupted)) {
        struct pollfd pfd;
        int rc;
        char ch = 0;

        pfd.fd = STDIN_FILENO;
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, 50);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (rc == 0) {
            continue;
        }
        rc = (int)read(STDIN_FILENO, &ch, 1);
        if (rc == 0) {
            return -1;
        }
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (ch == '\r') {
            continue;
        }
        if (ch == '\n') {
            buf[n] = '\0';
            if (echo) {
                putchar('\n');
                fflush(stdout);
            }
            return 0;
        }
        if (ch == 127 || ch == '\b') {
            if (n > 0) {
                n--;
                if (echo) {
                    fputs("\b \b", stdout);
                    fflush(stdout);
                }
            }
            continue;
        }
        if (ch == 3) {
            atomic_store(&g_interrupted, 1);
            return -1;
        }
        if (ch >= 32 && n + 1 < cap) {
            buf[n++] = ch;
            if (echo) {
                putchar(ch);
                fflush(stdout);
            }
        }
    }
    return -1;
}
#endif

static int read_line(char *buf, size_t cap)
{
#ifdef _WIN32
    HANDLE handle = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;

    if (handle == NULL || handle == INVALID_HANDLE_VALUE) {
        return -1;
    }
    if (GetConsoleMode(handle, &mode)) {
        return read_console_line(handle, buf, cap);
    }
    if (GetFileType(handle) == FILE_TYPE_PIPE) {
        return read_pipe_line(handle, buf, cap);
    }
    return read_file_line(buf, cap);
#else
    return read_posix_line(buf, cap);
#endif
}

static void trim(char *s)
{
    char *start = s;
    size_t n;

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

static int eq_cmd(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);

        if (ca != cb) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int all_digits(const char *s)
{
    const char *p;

    if (s == NULL || s[0] == '\0') {
        return 0;
    }
    for (p = s; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return 0;
        }
    }
    return 1;
}

static void print_usage(void)
{
    puts("commands: start [process-name-or-pid] | status | stop | quit");
    puts("Ctrl+C stops capture. A token of digits is a pid.");
}

static void finish_capture(void)
{
    metrics_status st;

    memset(&st, 0, sizeof(st));
    metrics_get_status(&st);
    if (st.running) {
        if (metrics_stop() != 0) {
            fprintf(stderr, "%s\n", metrics_last_error());
        }
        metrics_get_status(&st);
        printf("wrote %s\n", st.session_dir);
        printf("  samples.csv\n  meta.json\n  anomalies.json\n  summary.json\n  report.html\n  report.md\n");
        printf("rows %llu\n", st.rows);
    }
    metrics_shutdown();
}

static void do_start(const char *arg)
{
    metrics_options opt;
    metrics_status st;

    memset(&opt, 0, sizeof(opt));
    opt.interval_ms = 1000;
    if (arg != NULL && arg[0] != '\0') {
        if (all_digits(arg)) {
            char *end = NULL;
            unsigned long pid;

            errno = 0;
            pid = strtoul(arg, &end, 10);
            if (end == arg || *end != '\0' || errno == ERANGE || pid == 0) {
                fprintf(stderr, "invalid pid\n");
                return;
            }
            opt.pid = pid;
        } else {
            opt.process_name = arg;
        }
    }
    if (metrics_init(&opt) != 0) {
        fprintf(stderr, "%s\n", metrics_last_error());
        return;
    }
    if (metrics_start() != 0) {
        fprintf(stderr, "%s\n", metrics_last_error());
        metrics_shutdown();
        return;
    }
    metrics_get_status(&st);
    printf("capturing %s every %d ms\n", st.session_dir, st.interval_ms);
    if (st.pid_ok) {
        printf("process %s pid %lu\n", st.process_name, st.pid);
    }
    puts("type stop to end");
    fflush(stdout);
}

static void do_status(void)
{
    metrics_status st;

    metrics_get_status(&st);
    if (!st.inited) {
        puts("idle");
        return;
    }
    printf("running: %s\n", st.running ? "yes" : "no");
    printf("session: %s\n", st.session_dir);
    printf("rows: %llu\n", st.rows);
    printf("interval_ms: %d\n", st.interval_ms);
    if (st.pid_ok) {
        printf("pid: %lu\n", st.pid);
        printf("process: %s\n", st.process_name);
    }
}

static int handle_line(char *line)
{
    char *cmd;
    char *arg;
    metrics_status st;

    trim(line);
    if (line[0] == '\0') {
        return 0;
    }
    cmd = line;
    arg = line;
    while (*arg != '\0' && *arg != ' ' && *arg != '\t') {
        arg++;
    }
    if (*arg != '\0') {
        *arg = '\0';
        arg++;
        while (*arg == ' ' || *arg == '\t') {
            arg++;
        }
    } else {
        arg = NULL;
    }
    if (eq_cmd(cmd, "start")) {
        metrics_get_status(&st);
        if (st.running) {
            fprintf(stderr, "capture is already running\n");
            return 0;
        }
        if (st.inited) {
            metrics_shutdown();
        }
        do_start(arg);
        return 0;
    }
    if (eq_cmd(cmd, "status")) {
        do_status();
        return 0;
    }
    if (eq_cmd(cmd, "stop")) {
        metrics_get_status(&st);
        if (!st.running) {
            fprintf(stderr, "not running\n");
            return 0;
        }
        finish_capture();
        return 0;
    }
    if (eq_cmd(cmd, "quit") || eq_cmd(cmd, "exit")) {
        finish_capture();
        return 1;
    }
    print_usage();
    return 0;
}

static int repl(void)
{
    char line[512];

    signal(SIGINT, on_sigint);
#ifdef _WIN32
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
#endif
    puts("metricsctl: start [process-name-or-pid], status, stop. Ctrl+C stops capture.");
    fflush(stdout);
    for (;;) {
        metrics_status st;

        if (atomic_load(&g_interrupted)) {
            finish_capture();
            return 0;
        }
        fputs("metrics> ", stdout);
        fflush(stdout);
        if (read_line(line, sizeof(line)) != 0) {
            finish_capture();
            return 0;
        }
        if (handle_line(line) != 0) {
            return 0;
        }
        metrics_get_status(&st);
        if (atomic_load(&g_interrupted)) {
            finish_capture();
            return 0;
        }
    }
}

static void print_argv_usage(void)
{
    fprintf(stderr, "usage: metricsctl [probe]\n");
    fprintf(stderr, "       metricsctl analyze --session <dir>\n");
    fprintf(stderr, "       metricsctl replay --csv <file> [--map <map.json>] --out <dir>\n");
}

static int cmd_analyze(int argc, char **argv)
{
    const char *dir = NULL;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--session") == 0 && i + 1 < argc) {
            dir = argv[++i];
        } else {
            print_argv_usage();
            return 1;
        }
    }
    if (dir == NULL || dir[0] == '\0') {
        print_argv_usage();
        return 1;
    }
    if (metrics_analyze_session(dir) != 0) {
        fprintf(stderr, "%s\n", metrics_last_error());
        return 1;
    }
    printf("wrote %s\n", dir);
    printf("  anomalies.json\n  summary.json\n  report.html\n  report.md\n");
    return 0;
}

static int cmd_replay(int argc, char **argv)
{
    const char *csv = NULL;
    const char *map = NULL;
    const char *out = NULL;
    int i;

    for (i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--csv") == 0 && i + 1 < argc) {
            csv = argv[++i];
        } else if (strcmp(argv[i], "--map") == 0 && i + 1 < argc) {
            map = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out = argv[++i];
        } else {
            print_argv_usage();
            return 1;
        }
    }
    if (csv == NULL || csv[0] == '\0' || out == NULL || out[0] == '\0') {
        print_argv_usage();
        return 1;
    }
    if (metrics_replay(csv, map, out) != 0) {
        fprintf(stderr, "%s\n", metrics_last_error());
        return 1;
    }
    printf("wrote %s\n", out);
    printf("  samples.csv\n  meta.json\n  anomalies.json\n  summary.json\n  report.html\n  report.md\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "analyze") == 0) {
        return cmd_analyze(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "replay") == 0) {
        return cmd_replay(argc, argv);
    }
    if (argc == 2 && strcmp(argv[1], "probe") == 0) {
        return probe_run();
    }
    if (argc != 1) {
        print_argv_usage();
        return 1;
    }
    return repl();
}
