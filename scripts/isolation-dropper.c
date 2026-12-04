#include <errno.h>
#include <grp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int signal_ready(void) {
    const char *token = getenv("URP_READY_TOKEN");
    if (token == NULL || strlen(token) != 64 ||
        strspn(token, "0123456789abcdef") != 64) {
        dprintf(2, "dropper: invalid readiness token\n");
        return 125;
    }
    if (dprintf(2, "__URP_ISOLATION_READY__:%s__", token) < 0) {
        dprintf(2, "dropper: readiness marker failed: %s\n", strerror(errno));
        return 125;
    }
    unsetenv("URP_READY_TOKEN");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        dprintf(2, "dropper: missing target\n");
        return 125;
    }
    if (geteuid() == 0) {
        if (setgroups(0, NULL) != 0 && errno != EPERM) {
            dprintf(2, "dropper: setgroups: %s\n", strerror(errno));
            return 125;
        }
        if (setgid(65534) != 0) {
            dprintf(2, "dropper: setgid: %s\n", strerror(errno));
            return 125;
        }
        if (setuid(65534) != 0) {
            dprintf(2, "dropper: setuid: %s\n", strerror(errno));
            return 125;
        }
    }

    char **child = calloc((size_t)argc, sizeof(*child));
    if (child == NULL) {
        dprintf(2, "dropper: calloc: %s\n", strerror(errno));
        return 125;
    }
    const char *argv0 = getenv("URP_ARGV0");
    child[0] = (argv0 != NULL && *argv0 != '\0') ? (char *)argv0 : argv[1];
    for (int index = 2; index < argc; ++index) {
        child[index - 1] = argv[index];
    }
    child[argc - 1] = NULL;

    int ready_status = signal_ready();
    if (ready_status != 0) {
        return ready_status;
    }
    execv(argv[1], child);
    perror("execv");
    return 127;
}
