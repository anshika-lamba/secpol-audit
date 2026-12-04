/*
 * minimal_resmgr.c — Minimal QNX Neutrino 8.0 Resource Manager for Codelab
 *
 * Build (QNX SDP 8.0):
 *   qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -o minimal_resmgr minimal_resmgr.c -lsecpol
 *
 * The live codelab image keeps the allowed instance running so a separate
 * codelab_probe_t process can open its pathname. The denied instance exits
 * immediately after secpol_resmgr_attach() returns EACCES.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __QNXNTO__
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <secpol/secpol.h>
#endif

int main(int argc, char *argv[]) {
    const char *dev_path = (argc > 1) ? argv[1] : "/dev/codelab_allow";

#ifdef __QNXNTO__
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        fprintf(stderr, "dispatch_create failed: errno=%d (%s)\n", errno, strerror(errno));
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    resmgr_connect_funcs_t connect_funcs;
    resmgr_io_funcs_t io_funcs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);

    iofunc_attr_t io_attr;
    iofunc_attr_init(&io_attr, S_IFCHR | 0666, NULL, NULL);

    errno = 0;
    int id = secpol_resmgr_attach(
        NULL, dpp, &rattr, dev_path, _FTYPE_ANY, 0,
        &connect_funcs, &io_funcs, &io_attr, NULL
    );
    if (id == -1) {
        int err = errno;
        printf("ATTACH=DENIED path=%s pid=%d errno=%d (%s)\n",
               dev_path, (int)getpid(), err, strerror(err));
        fflush(stdout);
        dispatch_destroy(dpp);
        return EXIT_FAILURE;
    }

    printf("ATTACH=ALLOW path=%s pid=%d id=%d\n", dev_path, (int)getpid(), id);
    fflush(stdout);

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        fprintf(stderr, "dispatch_context_alloc failed: errno=%d (%s)\n",
                errno, strerror(errno));
        resmgr_detach(dpp, id, 0);
        dispatch_destroy(dpp);
        return EXIT_FAILURE;
    }

    for (;;) {
        ctp = dispatch_block(ctp);
        if (ctp == NULL) {
            if (errno == EINTR) {
                ctp = dispatch_context_alloc(dpp);
                if (ctp != NULL) {
                    continue;
                }
            }
            fprintf(stderr, "dispatch_block failed: errno=%d (%s)\n",
                    errno, strerror(errno));
            break;
        }
        if (dispatch_handler(ctp) == -1) {
            fprintf(stderr, "dispatch_handler failed: errno=%d (%s)\n",
                    errno, strerror(errno));
            break;
        }
    }

    if (ctp != NULL) {
        dispatch_context_free(ctp);
    }
    resmgr_detach(dpp, id, 0);
    dispatch_destroy(dpp);
    return EXIT_FAILURE;
#else
    printf("Host syntax-check build only (path=%s, pid=%d)\n", dev_path, (int)getpid());
    return EXIT_SUCCESS;
#endif
}
