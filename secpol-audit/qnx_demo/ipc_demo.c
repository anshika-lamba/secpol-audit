/*
 * ipc_demo.c — QNX Neutrino 8.0 Healthy MsgSend/MsgReceive, Deadlock Recovery & ClockCycles Benchmark
 *
 * Modes (QNX 8.0 target):
 *   --healthy   : Request/reply round-trip over ChannelCreate/ConnectAttach/MsgSend/MsgReceive/MsgReply
 *   --benchmark : Measure N round-trips with ClockCycles() and print raw cycle deltas + SYSPAGE cycles_per_sec
 *   --timeout   : Demonstrate TimerTimeout() recovery from a missing-reply stall
 *
 * Build (QNX SDP 8.0):
 *   qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O2 -o build/ipc_demo ipc_demo.c
 */

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __QNXNTO__
#include <sys/neutrino.h>
#include <sys/syspage.h>
#include <unistd.h>

typedef struct {
    int chid;
    int iterations;
    int withhold_reply;
} server_cfg_t;

static void *ipc_server_thread(void *arg) {
    server_cfg_t *cfg = (server_cfg_t *)arg;
    char req[64];
    char resp[64] = "PONG";
    for (int i = 0; i < cfg->iterations; ++i) {
        int rcvid = MsgReceive(cfg->chid, req, sizeof(req), NULL);
        if (rcvid <= 0) {
            break;
        }
        if (!cfg->withhold_reply) {
            (void)MsgReply(rcvid, 0, resp, sizeof(resp));
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    int mode_bench = (argc > 1 && strcmp(argv[1], "--benchmark") == 0);
    int mode_timeout = (argc > 1 && strcmp(argv[1], "--timeout") == 0);
    int iters = mode_bench ? 100 : 1;

    int chid = ChannelCreate(0);
    if (chid == -1) {
        return EXIT_FAILURE;
    }
    server_cfg_t cfg = { .chid = chid, .iterations = iters, .withhold_reply = mode_timeout ? 1 : 0 };
    pthread_t tid;
    if (pthread_create(&tid, NULL, ipc_server_thread, &cfg) != 0) {
        ChannelDestroy(chid);
        return EXIT_FAILURE;
    }

    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        ChannelDestroy(chid);
        return EXIT_FAILURE;
    }

    char req[64] = "PING";
    char resp[64];
    uint64_t cps = SYSPAGE_ENTRY(qtime)->cycles_per_sec;
    printf("IPC_BENCH_META:{\"cycles_per_sec\":%" PRIu64 ",\"iterations\":%d}\n", cps, iters);

    for (int i = 0; i < iters; ++i) {
        if (mode_timeout) {
            uint64_t ns = 50000000ULL; /* 50 ms bounded timeout */
            (void)TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL);
        }
        uint64_t t0 = ClockCycles();
        long rc = MsgSend(coid, req, sizeof(req), resp, sizeof(resp));
        uint64_t t1 = ClockCycles();
        if (rc == -1) {
            printf("IPC_RESULT:{\"iter\":%d,\"status\":\"ERROR\",\"errno\":%d}\n", i, errno);
        } else {
            printf("IPC_RESULT:{\"iter\":%d,\"status\":\"OK\",\"cycles\":%" PRIu64 "}\n", i, t1 - t0);
        }
    }

    ConnectDetach(coid);
    ChannelDestroy(chid);
    (void)pthread_join(tid, NULL);
    return EXIT_SUCCESS;
}
#else
int main(void) {
    printf("ipc_demo: host stub (compile with QNX SDP 8.0 qcc for native MsgSend/ClockCycles execution)\n");
    return 0;
}
#endif
