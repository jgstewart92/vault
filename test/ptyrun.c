/* ptyrun SCRIPT PROGRAM ARGS...: runs the program on a pseudo-terminal (as a person at a keyboard) and plays SCRIPT:
   "expect TEXT" waits up to 10 s (PTYRUN_WAIT s if set) for TEXT in its output, "send TEXT" types TEXT and Enter, "eof" Ctrl-D. All output goes to stdout;
   the exit code is the program's, or 124 when an expect times out. */
#include <errno.h>
#include <poll.h>
#include <pty.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static char seen[1 << 20];
static size_t seen_size, seen_from;

/* TEXT in the output after what was matched before: the output may hold NUL bytes */
static char *find(const char *text) { return memmem(seen + seen_from, seen_size - seen_from, text, strlen(text)); }

static bool pump(int fd, int ms)
{
    struct pollfd p = {.fd = fd, .events = POLLIN};
    if (poll(&p, 1, ms) <= 0) return true;
    char b[4096];
    ssize_t n = read(fd, b, sizeof b);
    if (n <= 0) return false;
    fwrite(b, 1, (size_t)n, stdout);
    if (seen_size + (size_t)n < sizeof seen) { memcpy(seen + seen_size, b, (size_t)n); seen_size += (size_t)n; seen[seen_size] = 0; }
    return true;
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    FILE *script = fopen(argv[1], "r");
    if (!script) return 2;
    int fd;
    pid_t child = forkpty(&fd, NULL, NULL, NULL);
    if (child == 0) { execv(argv[2], argv + 2); _exit(127); }
    char line[4096];
    int code = 0;
    while (fgets(line, sizeof line, script)) {
        line[strcspn(line, "\n")] = 0;
        size_t lead = strspn(line, " ");
        memmove(line, line + lead, strlen(line + lead) + 1);
        if (!strncmp(line, "expect ", 7)) {
            time_t end = time(NULL) + (getenv("PTYRUN_WAIT") ? atoi(getenv("PTYRUN_WAIT")) : 10);
            bool alive = true;
            while (alive && !find(line + 7) && time(NULL) < end) alive = pump(fd, 100);
            char *at = find(line + 7);
            if (!at) { fprintf(stdout, "\n[ptyrun: no \"%s\"]\n", line + 7); code = 124; break; }
            seen_from = (size_t)(at - seen) + strlen(line + 7);
        } else if (!strncmp(line, "send ", 5) || !strcmp(line, "send")) {
            usleep(50000);
            if (write(fd, line + (line[4] ? 5 : 4), strlen(line + (line[4] ? 5 : 4))) < 0 || write(fd, "\r", 1) < 0) { code = 125; break; }
        } else if (!strcmp(line, "eof")) {   /* Ctrl-D: the input ends */
            usleep(50000);
            if (write(fd, "\004", 1) < 0) { code = 125; break; }
        }
    }
    for (int i = 0; i < 100 && pump(fd, 50);) { int st; if (waitpid(child, &st, WNOHANG) == child) { while (pump(fd, 20)) {} if (!code) code = WIFEXITED(st) ? WEXITSTATUS(st) : 128; child = 0; break; } i++; }
    if (child > 0) { kill(child, 9); int st; waitpid(child, &st, 0); }
    return code;
}
