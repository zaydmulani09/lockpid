#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int port;
static int period_ms = 20;

static void out(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf - 1, fmt, ap);
    va_end(ap);
    buf[n++] = '\n';
    if (write(1, buf, n) < 0) _exit(3);
}

static void nap(void) {
    struct timespec ts = {0, period_ms * 1000000L};
    nanosleep(&ts, NULL);
}

static void report(const char *op, const char *arg, int err) {
    if (err == 0)
        out("%s%s%s ok", op, arg ? ":" : "", arg ? arg : "");
    else
        out("%s%s%s err %d", op, arg ? ":" : "", arg ? arg : "", err);
}

static int tcp_connect(int s) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return connect(s, (struct sockaddr *)&a, sizeof a);
}

static void *do_write(void *p) {
    const char *path = p;
    for (;;) {
        int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
        int err = 0;
        if (fd < 0) err = errno;
        else {
            if (write(fd, "x\n", 2) != 2) err = errno;
            close(fd);
        }
        report("write", path, err);
        nap();
    }
    return NULL;
}

static void *do_read(void *p) {
    const char *path = p;
    for (;;) {
        char b[64];
        int fd = open(path, O_RDONLY);
        int err = 0;
        if (fd < 0) err = errno;
        else {
            if (read(fd, b, sizeof b) < 0) err = errno;
            close(fd);
        }
        report("read", path, err);
        nap();
    }
    return NULL;
}

static void *do_exec(void *p) {
    const char *path = p;
    for (;;) {
        pid_t c = fork();
        if (c == 0) {
            execl(path, path, (char *)NULL);
            _exit(errno & 0xff);
        }
        int st = 0;
        waitpid(c, &st, 0);
        report("exec", path, WIFEXITED(st) ? WEXITSTATUS(st) : 255);
        nap();
    }
    return NULL;
}

static void *one_write(void *p) {
    const char *path = p;
    int err = 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) err = errno;
    else {
        if (write(fd, "y\n", 2) != 2) err = errno;
        close(fd);
    }
    report("spawnwrite", path, err);
    return NULL;
}

static void *do_spawnwrite(void *p) {
    for (;;) {
        pthread_t t;
        if (pthread_create(&t, NULL, one_write, p) == 0) pthread_join(t, NULL);
        nap();
    }
    return NULL;
}

static void *do_net(void *p) {
    (void)p;
    for (;;) {
        int err = 0;
        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) err = errno;
        else {
            if (tcp_connect(s) < 0) err = errno;
            else if (send(s, "hi", 2, MSG_NOSIGNAL) < 0) err = errno;
            close(s);
        }
        report("net", NULL, err);
        nap();
    }
    return NULL;
}

static void *do_unix(void *p) {
    (void)p;
    for (;;) {
        int err = 0;
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        if (s < 0) err = errno;
        else close(s);
        report("unix", NULL, err);
        nap();
    }
    return NULL;
}

#define PRESOCKS 1000
static int presocks[PRESOCKS];

static void *do_presock(void *p) {
    (void)p;
    for (int i = 0; i < PRESOCKS; i++) {
        int err = 0;
        if (tcp_connect(presocks[i]) < 0) err = errno;
        close(presocks[i]);
        report("presock", NULL, err);
        nap();
    }
    for (;;) pause();
    return NULL;
}

static int held;

static void *do_held(void *p) {
    (void)p;
    for (;;) {
        int err = 0;
        if (send(held, "h", 1, MSG_NOSIGNAL) < 0) err = errno;
        report("held", NULL, err);
        nap();
    }
    return NULL;
}

static void *do_tick(void *p) {
    (void)p;
    for (long i = 0;; i++) {
        out("tick %ld", i);
        nap();
    }
    return NULL;
}

static void *do_idle(void *p) {
    int *fds = p;
    char c;
    if (fds) {
        if (read(fds[0], &c, 1) < 0) out("idle err %d", errno);
    }
    for (;;) {
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static void spawn(void *(*fn)(void *), void *arg) {
    pthread_t t;
    if (pthread_create(&t, NULL, fn, arg) != 0) {
        perror("pthread_create");
        exit(2);
    }
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc >= 3 && strcmp(argv[1], "--trace") == 0) {
        pid_t pid = atoi(argv[2]);
        if (ptrace(PTRACE_SEIZE, pid, 0, 0) < 0) {
            perror("ptrace");
            return 1;
        }
        out("tracing %d", pid);
        for (;;) pause();
    }
    for (int i = 1; i < argc; i++) {
        char *a = argv[i];
        char *v = strchr(a, ':');
        if (v) *v++ = 0;
        if (strcmp(a, "port") == 0) port = atoi(v);
        else if (strcmp(a, "period") == 0) period_ms = atoi(v);
        else if (strcmp(a, "nodump") == 0) prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        else if (strcmp(a, "write") == 0) spawn(do_write, v);
        else if (strcmp(a, "read") == 0) spawn(do_read, v);
        else if (strcmp(a, "exec") == 0) spawn(do_exec, v);
        else if (strcmp(a, "spawnwrite") == 0) spawn(do_spawnwrite, v);
        else if (strcmp(a, "net") == 0) spawn(do_net, NULL);
        else if (strcmp(a, "unix") == 0) spawn(do_unix, NULL);
        else if (strcmp(a, "tick") == 0) spawn(do_tick, NULL);
        else if (strcmp(a, "presock") == 0) {
            for (int j = 0; j < PRESOCKS; j++) presocks[j] = socket(AF_INET, SOCK_STREAM, 0);
            spawn(do_presock, NULL);
        } else if (strcmp(a, "held") == 0) {
            held = socket(AF_INET, SOCK_STREAM, 0);
            if (held < 0 || tcp_connect(held) < 0) {
                perror("held connect");
                return 2;
            }
            spawn(do_held, NULL);
        } else if (strcmp(a, "idle") == 0) {
            int n = atoi(v);
            for (int j = 0; j < n; j++) {
                if (j % 2 == 0) {
                    int *fds = malloc(2 * sizeof(int));
                    if (pipe(fds) < 0) return 2;
                    spawn(do_idle, fds);
                } else spawn(do_idle, NULL);
            }
        } else {
            fprintf(stderr, "unknown op %s\n", a);
            return 2;
        }
    }
    out("ready");
    for (;;) pause();
}
