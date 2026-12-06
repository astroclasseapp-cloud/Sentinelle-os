/* sentinelle-crash : gestionnaire de plantages (core_pattern) de Sentinelle OS, en C.
 *
 * Le noyau l'appelle quand un programme plante :
 *     echo '|/usr/lib/sentinelle/crash %p %s %e %t' > /proc/sys/kernel/core_pattern
 * Il lit (et jette) le core dump sur l'entrée standard pour que le noyau n'écrive rien sur le disque,
 * enregistre un rapport texte dans /var/crash/ et envoie une notification « <programme> a cessé de
 * fonctionner » au shell (FIFO /run/sentinelle-notify).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CRASH_DIR "/var/crash"
#define NOTIFY_FIFO "/run/sentinelle-notify"
#define MAX_REPORTS 50

static const char *signal_label(int sig)
{
    switch (sig) {
    case SIGSEGV: return "violation d'accès mémoire (SIGSEGV)";
    case SIGABRT: return "arrêt anormal (SIGABRT)";
    case SIGFPE:  return "erreur de calcul (SIGFPE)";
    case SIGILL:  return "instruction illégale (SIGILL)";
    case SIGBUS:  return "erreur de bus (SIGBUS)";
    case SIGTRAP: return "point d'arrêt (SIGTRAP)";
    case SIGSYS:  return "appel système interdit (SIGSYS)";
    default:      return "signal inattendu";
    }
}

/* Le nom du programme vient du noyau (%e) : on ne garde que des caractères sûrs. */
static void sanitize(char *s)
{
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
            *s = '_';
    }
}

static void json_escape(const char *in, char *out, size_t size)
{
    size_t n = 0;
    for (; *in && n + 7 < size; ++in) {
        unsigned char c = (unsigned char)*in;
        if (c == '"' || c == '\\') { out[n++] = '\\'; out[n++] = (char)c; }
        else if (c < 0x20) { out[n++] = ' '; }
        else out[n++] = (char)c;
    }
    out[n] = '\0';
}

static void notify(const char *summary, const char *body)
{
    char s[160], b[320], line[640];
    json_escape(summary, s, sizeof s);
    json_escape(body, b, sizeof b);
    int fd = open(NOTIFY_FIFO, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return;
    int len = snprintf(line, sizeof line, "{\"app\":\"Sentinelle\",\"summary\":\"%s\",\"body\":\"%s\",\"timeout\":10000}\n", s, b);
    if (len > 0 && (size_t)len < sizeof line) {
        ssize_t w = write(fd, line, (size_t)len);
        (void)w;
    }
    close(fd);
}

/* Garde au plus MAX_REPORTS rapports : supprime les plus anciens. */
static void prune_reports(void)
{
    for (;;) {
        DIR *dir = opendir(CRASH_DIR);
        if (!dir)
            return;
        int count = 0;
        char oldest[PATH_MAX] = "";
        time_t oldest_time = 0;
        struct dirent *entry;
        while ((entry = readdir(dir)) != NULL) {
            if (entry->d_name[0] == '.')
                continue;
            char full[PATH_MAX];
            struct stat st;
            snprintf(full, sizeof full, CRASH_DIR "/%s", entry->d_name);
            if (stat(full, &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            count++;
            if (oldest[0] == '\0' || st.st_mtime < oldest_time) {
                strcpy(oldest, full);
                oldest_time = st.st_mtime;
            }
        }
        closedir(dir);
        if (count <= MAX_REPORTS || oldest[0] == '\0' || unlink(oldest) != 0)
            return;
    }
}

static void drain_stdin(void)
{
    char buf[65536];
    while (read(STDIN_FILENO, buf, sizeof buf) > 0) {
        /* on jette le core dump */
    }
}

int main(int argc, char **argv)
{
    int pid = argc > 1 ? atoi(argv[1]) : 0;
    int sig = argc > 2 ? atoi(argv[2]) : 0;
    char comm[64] = "inconnu";
    long when = argc > 4 ? atol(argv[4]) : (long)time(NULL);

    if (argc > 3) {
        strncpy(comm, argv[3], sizeof comm - 1);
        comm[sizeof comm - 1] = '\0';
        sanitize(comm);
    }
    drain_stdin();

    mkdir(CRASH_DIR, 0755);
    char path[256];
    snprintf(path, sizeof path, CRASH_DIR "/%s.%d.%ld.txt", comm, pid, when);
    FILE *f = fopen(path, "w");
    if (f) {
        char stamp[32];
        time_t t = (time_t)when;
        strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", localtime(&t));
        fprintf(f, "Rapport de plantage Sentinelle OS\nProgramme : %s\nPID : %d\nDate : %s\nCause : %s\n", comm, pid, stamp, signal_label(sig));
        fclose(f);
    }

    char body[320];
    snprintf(body, sizeof body, "%s s'est arrêté : %s. Rapport : %s", comm, signal_label(sig), path);
    notify("Une application a cessé de fonctionner", body);
    prune_reports();
    return 0;
}
