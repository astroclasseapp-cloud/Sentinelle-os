/*
 * sentinelle-init — PID 1 de Sentinelle OS (Linux).
 *
 * Rôle : préparer la machine (systèmes de fichiers virtuels, périphériques, réseau), lancer le
 * bureau, le relancer s'il plante, récolter les processus orphelins (zombies), puis éteindre ou
 * redémarrer VRAIMENT la machine (appels système sync + reboot).
 *
 * Compilation : gcc -O2 -Wall -Wextra -o sentinelle-init sentinelle_init.c
 *
 * Fichier de commande : le bureau écrit dans /run/sentinelle-action l'un de
 *   poweroff | reboot | session   (session = relancer le bureau, par ex. après un changement de thème)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ACTION_FILE "/run/sentinelle-action"
#define PATH_ENV "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

static volatile sig_atomic_t g_stop_request = 0; /* 1 = poweroff, 2 = reboot (signal reçu) */

static void log_line(const char *message)
{
    int console = open("/dev/console", O_WRONLY | O_NOCTTY);
    if (console >= 0) {
        dprintf(console, "[sentinelle-init] %s\n", message);
        close(console);
    }
    int kmsg = open("/dev/kmsg", O_WRONLY);
    if (kmsg >= 0) {
        dprintf(kmsg, "sentinelle-init: %s\n", message);
        close(kmsg);
    }
}

static void on_signal(int number)
{
    if (number == SIGUSR1 || number == SIGTERM)
        g_stop_request = 1;
    else if (number == SIGUSR2 || number == SIGINT) /* Ctrl+Alt+Suppr */
        g_stop_request = 2;
}

static void mount_if_needed(const char *source, const char *target, const char *type, unsigned long flags,
                            const char *data)
{
    mkdir(target, 0755);
    if (mount(source, target, type, flags, data) != 0 && errno != EBUSY)
        fprintf(stderr, "sentinelle-init: montage %s: %s\n", target, strerror(errno));
}

/* Lance un programme et attend sa fin (pour les étapes de préparation). Retourne son code de sortie. */
static int run_and_wait(char *const argv[])
{
    pid_t child = fork();
    if (child < 0)
        return -1;
    if (child == 0) {
        execvp(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR)
        ;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Lance un programme sans l'attendre (service d'arrière-plan). */
static pid_t spawn(char *const argv[])
{
    pid_t child = fork();
    if (child == 0) {
        setsid();
        execvp(argv[0], argv);
        _exit(127);
    }
    return child;
}

static int file_contains(const char *path, const char *needle)
{
    char buffer[4096];
    int descriptor = open(path, O_RDONLY);
    if (descriptor < 0)
        return 0;
    ssize_t count = read(descriptor, buffer, sizeof buffer - 1);
    close(descriptor);
    if (count <= 0)
        return 0;
    buffer[count] = '\0';
    return strstr(buffer, needle) != NULL;
}

/* Lit l'action demandée par le bureau ("poweroff" par défaut). */
static void read_action(char *out, size_t size)
{
    snprintf(out, size, "poweroff");
    FILE *handle = fopen(ACTION_FILE, "r");
    if (!handle)
        return;
    char line[64] = "";
    if (fgets(line, sizeof line, handle)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (!strcmp(line, "poweroff") || !strcmp(line, "reboot") || !strcmp(line, "session") || !strcmp(line, "shell"))
            snprintf(out, size, "%s", line);
    }
    fclose(handle);
}

static void prepare_system(void)
{
    setenv("PATH", PATH_ENV, 1);
    setenv("HOME", "/root", 1);
    setenv("TERM", "linux", 1);
    setenv("LANG", "C.UTF-8", 1);

    mount_if_needed("devpts", "/dev/pts", "devpts", 0, "gid=5,mode=620");
    mount_if_needed("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, NULL);
    mount_if_needed("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=755");
    mount_if_needed("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777");
    mkdir("/run/lock", 0755);
    mkdir("/var/log", 0755);

    char name[] = "sentinelle";
    if (sethostname(name, strlen(name)) != 0) { /* nom par défaut conservé */ }

    /* périphériques : udev détecte les cartes (écran, réseau, entrée) */
    if (access("/lib/systemd/systemd-udevd", X_OK) == 0) {
        char *udevd[] = {"/lib/systemd/systemd-udevd", "--daemon", NULL};
        run_and_wait(udevd);
        char *trigger[] = {"udevadm", "trigger", "--action=add", NULL};
        run_and_wait(trigger);
        char *settle[] = {"udevadm", "settle", "--timeout=10", NULL};
        run_and_wait(settle);
    }

    /* pilotes utiles (ignorés s'ils sont déjà dans le noyau) */
    const char *modules[] = {"simpledrm", "bochs", "virtio_gpu", "vmwgfx", "evdev", "usbhid", "hid_generic",
                             "psmouse", "e1000", "e1000e", "r8169", "virtio_net", "nf_tables", NULL};
    for (int i = 0; modules[i]; i++) {
        char *modprobe[] = {"modprobe", "-q", (char *)modules[i], NULL};
        run_and_wait(modprobe);
    }

    /* plantages : le noyau confie les core dumps à sentinelle-crash (rapport + notification) */
    mkdir("/var/crash", 0755);
    if (access("/usr/lib/sentinelle/crash", X_OK) == 0) {
        FILE *pattern = fopen("/proc/sys/kernel/core_pattern", "w");
        if (pattern) {
            fputs("|/usr/lib/sentinelle/crash %p %s %e %t", pattern);
            fclose(pattern);
        }
    }
    /* surveillant système (mémoire, disque, processus bloqués, température) */
    char *watchd[] = {"/usr/lib/sentinelle/watchd", NULL};
    if (access(watchd[0], X_OK) == 0)
        spawn(watchd);

    /* boucle locale + réseau (DHCP sur chaque interface filaire, en arrière-plan) */
    char *loop_up[] = {"ip", "link", "set", "lo", "up", NULL};
    run_and_wait(loop_up);
    char *net_script[] = {"/usr/lib/sentinelle/network-up", NULL};
    if (access(net_script[0], X_OK) == 0)
        spawn(net_script);
}

/* Attend la fin du bureau en récoltant les orphelins ; réagit aux signaux d'arrêt. Retourne le code de sortie. */
static int wait_for_session(pid_t session)
{
    for (;;) {
        int status = 0;
        pid_t finished = waitpid(-1, &status, 0);
        if (finished == session)
            return WIFEXITED(status) ? WEXITSTATUS(status) : 128;
        if (finished < 0) {
            if (errno == EINTR) {
                if (g_stop_request) {
                    kill(session, SIGTERM); /* demande au bureau de se fermer proprement */
                    sleep(3);
                    kill(session, SIGKILL);
                }
                continue;
            }
            if (errno == ECHILD)
                return 127;
        }
        /* sinon : un orphelin récolté, on continue */
    }
}

static void power_off(const char *action)
{
    log_line(!strcmp(action, "reboot") ? "redémarrage" : "arrêt");
    kill(-1, SIGTERM);
    sleep(1);
    kill(-1, SIGKILL);
    sync();
    umount2("/run/media", MNT_DETACH);
    reboot(!strcmp(action, "reboot") ? RB_AUTOBOOT : RB_POWER_OFF);
}

int main(void)
{
    if (getpid() != 1) {
        fprintf(stderr, "sentinelle-init doit être lancé comme processus 1 par le noyau.\n");
        return 1;
    }
    struct sigaction handler;
    memset(&handler, 0, sizeof handler);
    handler.sa_handler = on_signal;
    sigemptyset(&handler.sa_mask);
    sigaction(SIGUSR1, &handler, NULL);
    sigaction(SIGUSR2, &handler, NULL);
    sigaction(SIGTERM, &handler, NULL);
    sigaction(SIGINT, &handler, NULL);
    reboot(RB_DISABLE_CAD); /* Ctrl+Alt+Suppr → SIGINT envoyé à PID 1, pas de redémarrage brutal */

    prepare_system();

    /* mode diagnostic : paramètre « sentinelle.selftest » sur la ligne de commande du noyau */
    if (file_contains("/proc/cmdline", "sentinelle.selftest")) {
        sleep(6);
        char *test[] = {"sh", "-c", "python3 /opt/sentinelle/selftest.py 2>&1 | tee /dev/console /dev/ttyS0 2>/dev/null",
                        NULL};
        run_and_wait(test);
        power_off("poweroff");
    }

    char action[32] = "poweroff";
    int crashes = 0;
    time_t last_start = 0;
    for (;;) {
        unlink(ACTION_FILE);
        log_line("démarrage du bureau");
        {   /* l'écran de démarrage (lancé par l'initramfs) s'efface avant que le bureau prenne l'écran */
            pid_t killer = fork();
            if (killer == 0) { execl("/usr/bin/pkill", "pkill", "-x", "sn-splash", (char *)NULL); _exit(0); }
            if (killer > 0) waitpid(killer, NULL, 0);
        }
        last_start = time(NULL);
        pid_t session = fork();
        if (session == 0) {
            setsid();
            char *argv[] = {"/opt/sentinelle/session", NULL};
            execv(argv[0], argv);
            _exit(127);
        }
        int code = wait_for_session(session);
        read_action(action, sizeof action);

        if (g_stop_request)
            snprintf(action, sizeof action, "%s", g_stop_request == 2 ? "reboot" : "poweroff");
        else if (access(ACTION_FILE, F_OK) != 0 && code != 0) {
            /* le bureau est tombé sans le dire : on le relance, mais pas en boucle folle */
            if (time(NULL) - last_start < 10)
                crashes++;
            else
                crashes = 0;
            if (crashes < 3) {
                log_line("le bureau s'est arrêté de façon inattendue, relance");
                continue;
            }
            log_line("le bureau plante en boucle : écran de secours");
            snprintf(action, sizeof action, "shell");
            /* écran bleu de secours (graphique) ; s'il ne peut pas démarrer, on retombe sur le shell texte */
            if (access("/opt/sentinelle/crashscreen", X_OK) == 0) {
                char *blue[] = {"/opt/sentinelle/crashscreen", NULL};
                unlink(ACTION_FILE);
                run_and_wait(blue);
                if (access(ACTION_FILE, F_OK) == 0) {
                    read_action(action, sizeof action);
                    if (!strcmp(action, "session"))
                        crashes = 0;
                }
            }
        }
        if (!strcmp(action, "session")) {
            crashes = 0;
            continue;
        }
        if (!strcmp(action, "shell")) {
            char *rescue[] = {"/bin/sh", "-l", NULL};
            pid_t shell = fork();
            if (shell == 0) {
                setsid();
                int console = open("/dev/console", O_RDWR);
                if (console >= 0) {
                    dup2(console, 0);
                    dup2(console, 1);
                    dup2(console, 2);
                }
                execv(rescue[0], rescue);
                _exit(127);
            }
            wait_for_session(shell);
            crashes = 0;
            continue;
        }
        break;
    }
    power_off(action);
    for (;;)
        pause();
}
