/*
 * secpol_inspector.c — Read-Only QNX Neutrino 8.0 Resource Manager (/dev/secpol_inspector)
 *
 * Exposes a bounded, read-only JSON status snapshot containing the active
 * kernel security policy ID (`secpol_get_policy_id()`) and daemon PID.
 * Never exposes arbitrary shell execution, process memory writes, or privileged ioctls.
 *
 * Build (QNX SDP 8.0):
 *   qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -o build/secpol_inspector secpol_inspector.c -lsecpol
 * Host unit test:
 *   gcc -Wall -Wextra -Werror -DINSPECTOR_HOST_TEST -o test_inspector secpol_inspector.c
 */

#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define INSPECTOR_DEV_PATH "/dev/secpol_inspector"
#define INSPECTOR_SNAP_MAX 1024

static int format_inspector_snapshot(
    char *buf,
    size_t buf_size,
    int pid,
    uint32_t policy_id,
    int policy_rc
) {
    if (buf == NULL || buf_size < 64) {
        return -1;
    }
    int n = snprintf(
        buf,
        buf_size,
        "{\"device\":\"%s\",\"mode\":\"read_only\",\"pid\":%d,"
        "\"policy_id\":%" PRIu32 ",\"policy_active\":%s}\n",
        INSPECTOR_DEV_PATH,
        pid,
        policy_id,
        (policy_rc == 0 && policy_id > 0) ? "true" : "false"
    );
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

#ifndef INSPECTOR_HOST_TEST
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <secpol/secpol.h>
#include <unistd.h>

static int io_read_inspector(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    int status = iofunc_read_verify(ctp, msg, ocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    uint32_t policy_id = 0;
    int prc = secpol_get_policy_id(&policy_id);
    char snap[INSPECTOR_SNAP_MAX];
    int slen = format_inspector_snapshot(snap, sizeof(snap), (int)getpid(), policy_id, prc);
    if (slen < 0) {
        return EIO;
    }
    if (ocb->offset >= slen) {
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    size_t avail = (size_t)(slen - ocb->offset);
    size_t nbytes = msg->i.nbytes < avail ? msg->i.nbytes : avail;
    SETIOV(ctp->iov, snap + ocb->offset, nbytes);
    _IO_SET_READ_NBYTES(ctp, (int)nbytes);
    ocb->offset += (off_t)nbytes;
    return _RESMGR_NPARTS(1);
}

int main(void) {
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        return EXIT_FAILURE;
    }
    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    resmgr_connect_funcs_t cfuncs;
    resmgr_io_funcs_t ifuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
    ifuncs.read = io_read_inspector;

    iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFNAM | 0444, NULL, NULL);

    int id = secpol_resmgr_attach(
        NULL, dpp, &rattr, INSPECTOR_DEV_PATH, _FTYPE_ANY, 0, &cfuncs, &ifuncs, &attr, NULL
    );
    if (id == -1) {
        dispatch_destroy(dpp);
        return EXIT_FAILURE;
    }
    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        resmgr_detach(dpp, id, 0);
        dispatch_destroy(dpp);
        return EXIT_FAILURE;
    }
    printf("INSPECTOR_READY pid=%d path=%s\n", (int)getpid(), INSPECTOR_DEV_PATH);
    fflush(stdout);
    while (dispatch_block(ctp) != NULL) {
        dispatch_handler(ctp);
    }
    dispatch_context_free(ctp);
    resmgr_detach(dpp, id, 0);
    dispatch_destroy(dpp);
    return EXIT_SUCCESS;
}
#else
#include <assert.h>
int main(void) {
    char buf[INSPECTOR_SNAP_MAX];
    int n = format_inspector_snapshot(buf, sizeof(buf), 1234, 4059372418u, 0);
    assert(n > 0);
    assert(strstr(buf, "\"mode\":\"read_only\"") != NULL);
    assert(strstr(buf, "\"policy_id\":4059372418") != NULL);
    assert(strstr(buf, "\"policy_active\":true") != NULL);
    assert(format_inspector_snapshot(buf, 16, 1, 0, 0) == -1);
    printf("test_secpol_inspector_host: ALL PASSED\n");
    return 0;
}
#endif
