#define _GNU_SOURCE

#include <errno.h>
#include <grp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#define URP_SANDBOX_UID 65533
#define URP_SANDBOX_GID 65533
#define URP_LINUX_CAPABILITY_VERSION_3 0x20080522U

struct urp_capability_header {
    uint32_t version;
    int32_t pid;
};

struct urp_capability_data {
    uint32_t effective;
    uint32_t permitted;
    uint32_t inheritable;
};

static int verify_unprivileged_identity(void) {
    const char *parent_uid = getenv("URP_EXPECTED_PARENT_UID");
    const char *parent_gid = getenv("URP_EXPECTED_PARENT_GID");
    if (parent_uid == NULL || parent_gid == NULL || strcmp(parent_uid, "0") == 0 ||
        strcmp(parent_gid, "0") == 0) {
        dprintf(2, "dropper: expected an unprivileged parent uid/gid mapping\n");
        return 125;
    }
    if (getuid() != URP_SANDBOX_UID || geteuid() != URP_SANDBOX_UID ||
        getgid() != URP_SANDBOX_GID || getegid() != URP_SANDBOX_GID) {
        dprintf(2, "dropper: bubblewrap did not apply the requested sandbox uid/gid\n");
        return 125;
    }
    int supplementary_groups = getgroups(0, NULL);
    if (supplementary_groups < 0) {
        dprintf(2, "dropper: getgroups: %s\n", strerror(errno));
        return 125;
    }
    if (supplementary_groups != 0) {
        dprintf(2, "dropper: supplementary groups were not cleared\n");
        return 125;
    }
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) {
        dprintf(2, "dropper: no_new_privs is not set\n");
        return 125;
    }

    struct urp_capability_header header = {
        .version = URP_LINUX_CAPABILITY_VERSION_3,
        .pid = 0,
    };
    struct urp_capability_data capabilities[2] = {{0}, {0}};
    if (syscall(SYS_capget, &header, capabilities) != 0) {
        dprintf(2, "dropper: capget: %s\n", strerror(errno));
        return 125;
    }
    for (size_t index = 0; index < 2; ++index) {
        if (capabilities[index].effective != 0 || capabilities[index].permitted != 0 ||
            capabilities[index].inheritable != 0) {
            dprintf(2, "dropper: sandbox retained process capabilities\n");
            return 125;
        }
    }
    return 0;
}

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
    int identity_status = verify_unprivileged_identity();
    if (identity_status != 0) {
        return identity_status;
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
