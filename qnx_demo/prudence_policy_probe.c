/*
 * Controlled runtime audit of the pinned upstream PRUDENCE QNX policy.
 *
 * This is an audit probe, not the PRUDENCE rover application. It exercises:
 *   user_root_t -> prudence_supervisor_t
 *   prudence_supervisor_t -> prudence_motor_t -> /dev/rover/motor attach
 *   prudence_supervisor_t -> prudence_rover_io_t -> /dev/rover/status attach
 *   prudence_supervisor_t -> prudence_ai_t
 *   prudence_ai_t -> motor type transition (expected deny)
 *   prudence_ai_t -> /dev/rover/motor attach (expected deny)
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <secpol/secpol.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int attach_path(const char *path, const char *label, int expect_allow) {
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        int saved = errno;
        if (!expect_allow && (saved == EPERM || saved == EACCES)) {
            printf("PRUDENCE_%s_ATTACH=DENY stage=dispatch_create errno=%d pid=%d\n",
                   label, saved, (int)getpid());
            fflush(stdout);
            return 0;
        }
        printf("PRUDENCE_%s_ATTACH=HARNESS_ERROR stage=dispatch_create errno=%d\n", label, saved);
        fflush(stdout);
        return 1;
    }

    resmgr_attr_t attr;
    memset(&attr, 0, sizeof(attr));
    attr.nparts_max = 1;
    attr.msg_max_size = 2048;

    resmgr_connect_funcs_t connect_funcs;
    resmgr_io_funcs_t io_funcs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);

    iofunc_attr_t io_attr;
    iofunc_attr_init(&io_attr, S_IFCHR | 0666, NULL, NULL);

    errno = 0;
    int id = secpol_resmgr_attach(NULL, dpp, &attr, path, _FTYPE_ANY, 0,
                                  &connect_funcs, &io_funcs, &io_attr, NULL);
    int saved = errno;
    if (id >= 0) {
        (void)resmgr_detach(dpp, id, 0);
        dispatch_destroy(dpp);
        printf("PRUDENCE_%s_ATTACH=ALLOW path=%s pid=%d\n", label, path, (int)getpid());
        fflush(stdout);
        return expect_allow ? 0 : 1;
    }

    dispatch_destroy(dpp);
    printf("PRUDENCE_%s_ATTACH=DENY path=%s errno=%d pid=%d\n",
           label, path, saved, (int)getpid());
    fflush(stdout);
    return expect_allow || (saved != EPERM && saved != EACCES) ? 1 : 0;
}

static int spawn_as(const char *target_type, const char *mode,
                    const char *label, int expect_allow) {
    posix_spawnattr_t attr;
    int init_rc = posix_spawnattr_init(&attr);
    if (init_rc != 0) {
        printf("PRUDENCE_%s_TRANSITION=HARNESS_ERROR stage=attr_init errno=%d\n", label, init_rc);
        fflush(stdout);
        return 1;
    }

    errno = 0;
    if (secpol_posix_spawnattr_settypeid(NULL, &attr, target_type, SECPOL_TYPE_NAME) == -1) {
        int saved = errno;
        posix_spawnattr_destroy(&attr);
        printf("PRUDENCE_%s_TRANSITION=DENY stage=settypeid errno=%d parent_pid=%d\n",
               label, saved, (int)getpid());
        fflush(stdout);
        return expect_allow || (saved != EPERM && saved != EACCES) ? 1 : 0;
    }

    char *argv[] = {(char *)"prudence_policy_probe", (char *)mode, NULL};
    pid_t child = -1;
    int rc = posix_spawn(&child, "/proc/boot/prudence_policy_probe", NULL, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    if (rc != 0) {
        printf("PRUDENCE_%s_TRANSITION=DENY stage=spawn errno=%d parent_pid=%d\n",
               label, rc, (int)getpid());
        fflush(stdout);
        return expect_allow || (rc != EPERM && rc != EACCES) ? 1 : 0;
    }

    printf("PRUDENCE_%s_TRANSITION=ALLOW parent_pid=%d child_pid=%d\n",
           label, (int)getpid(), (int)child);
    fflush(stdout);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited == -1 && errno == EINTR);
    if (waited == -1 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("PRUDENCE_%s_CHILD=FAIL status=%d errno=%d\n", label, status, errno);
        fflush(stdout);
        return 1;
    }
    /* A successful transition is a failure when the caller expected denial. */
    return expect_allow ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--supervisor") == 0) {
        int failures = 0;
        printf("PRUDENCE_SUPERVISOR_START pid=%d\n", (int)getpid());
        fflush(stdout);
        failures += spawn_as("prudence_motor_t", "--motor", "MOTOR", 1);
        failures += spawn_as("prudence_rover_io_t", "--rover-io", "ROVER_IO", 1);
        failures += spawn_as("prudence_ai_t", "--ai", "AI", 1);
        printf("PRUDENCE_SUPERVISOR_DONE failures=%d\n", failures);
        /* The shared QEMU harness checks its generic marker first; retain the\n         * policy-specific marker as the required post-marker proof. */\n        printf("=== SECPOL_AUDIT_DONE ===\\n");\n        printf("=== PRUDENCE_POLICY_RUNTIME_AUDIT_DONE ===\\n");\n        fflush(stdout);\n        return failures ? EXIT_FAILURE : EXIT_SUCCESS;
    }
    if (argc == 2 && strcmp(argv[1], "--motor") == 0)
        return attach_path("/dev/rover/motor", "MOTOR", 1);
    if (argc == 2 && strcmp(argv[1], "--rover-io") == 0)
        return attach_path("/dev/rover/status", "ROVER_IO", 1);
    if (argc == 2 && strcmp(argv[1], "--ai") == 0) {
        int failures = 0;
        failures += spawn_as("prudence_motor_t", "--motor", "AI_TO_MOTOR", 0);
        failures += attach_path("/dev/rover/motor", "AI_MOTOR", 0);
        printf("PRUDENCE_AI_DONE failures=%d\n", failures);
        fflush(stdout);
        return failures ? EXIT_FAILURE : EXIT_SUCCESS;
    }
    fprintf(stderr, "usage: %s --supervisor|--motor|--rover-io|--ai\n", argv[0]);
    return 2;
}
