/**
 * QNX 8.0 Real-Time Safety-Critical IPC Microservice (ADAS Sensor -> Actuator)
 * Demonstrates:
 *   1. Least-privilege hardening via procmgr_ability() + UID/GID drop (QNX 8.0 best practice)
 *   2. Deterministic synchronous IPC (ChannelCreate / MsgReceive / MsgSend / MsgReply)
 *   3. Priority Inheritance (default QNX channel) vs Priority Inversion trap (--no-inherit)
 *   4. Structured slog2f() telemetry for QNX-PULSE host inspection
 *
 * Build on QNX SDP 8.0 host:
 *   qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra qnx8_rt_sensor_ipc.c -lslog2 -o qnx8_rt_sensor_ipc
 *   qcc -Vgcc_ntoaarch64le -O2 -Wall -Wextra qnx8_rt_sensor_ipc.c -lslog2 -o qnx8_rt_sensor_ipc_arm64
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#endif

#define PULSE_HDR_ACTUATE  0x1001u
#define PULSE_HDR_HEALTH   0x1002u
#define NONROOT_UID        1000
#define NONROOT_GID        1000

typedef struct {
    uint32_t hdr_type;
    uint32_t seq_id;
    int32_t  brake_pressure_kpa;
    uint64_t t_send_ns;
} rt_brake_cmd_t;

typedef struct {
    int32_t  status_code;
    uint32_t seq_id;
    uint64_t t_reply_ns;
} rt_brake_ack_t;

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

#ifdef __QNX__
static slog2_buffer_t g_slog_buf = NULL;

static void init_slog2(const char *prog_name) {
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.buffer_set_name = prog_name;
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "rt_ipc";
    cfg.buffer_config[0].num_pages = 4;
    if (slog2_register(&cfg, &g_slog_buf, 0) == -1) {
        fprintf(stderr, "[qnx8] slog2_register failed (is slogger2 running?): %s\n", strerror(errno));
    }
}

/**
 * QNX 8.0 Least-Privilege Ability Lockdown:
 * Permit bounded priority elevation for real-time threads while permanently
 * denying and locking hazardous root-only capabilities before dropping UID 0.
 */
static void harden_qnx8_abilities(void) {
    int rc = procmgr_ability(
        0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_INHERIT_NO,
        PROCMGR_AID_PRIORITY,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK,
        PROCMGR_AID_REBOOT,
        PROCMGR_AID_SPAWN_SETUID,
        PROCMGR_AID_MEM_PHYS,
        PROCMGR_AID_EOL
    );
    if (rc != EOK) {
        fprintf(stderr, "[qnx8] procmgr_ability failed: %s\n", strerror(rc));
        exit(EXIT_FAILURE);
    }
    if (geteuid() == 0) {
        if (setgid(NONROOT_GID) == -1 || setuid(NONROOT_UID) == -1) {
            perror("[qnx8] privilege drop failed");
            exit(EXIT_FAILURE);
        }
    }
}

static int run_actuator_server(int disable_inherit) {
    unsigned flags = disable_inherit ? _NTO_CHF_FIXED_PRIORITY : 0u;
    int chid = ChannelCreate(flags);
    if (chid == -1) {
        perror("ChannelCreate");
        return EXIT_FAILURE;
    }

    if (g_slog_buf) {
        slog2f(g_slog_buf, 100, SLOG2_INFO,
               "actuator_srv online pid=%d chid=%d priority_inheritance=%s",
               getpid(), chid, disable_inherit ? "DISABLED" : "ENABLED");
    }
    printf("QNX8_SERVER_READY pid=%d chid=%d inherit=%d\n", getpid(), chid, !disable_inherit);
    fflush(stdout);

    rt_brake_cmd_t cmd;
    rt_brake_ack_t ack;
    struct _msg_info info;

    for (;;) {
        int rcvid = MsgReceive(chid, &cmd, sizeof(cmd), &info);
        if (rcvid == -1) {
            if (errno == EINTR) continue;
            perror("MsgReceive");
            break;
        }
        if (rcvid == 0) {
            continue; /* kernel pulse */
        }

        ack.status_code = EOK;
        ack.seq_id = cmd.seq_id;
        ack.t_reply_ns = monotonic_ns();

        uint64_t rtt_us = (ack.t_reply_ns > cmd.t_send_ns) ? (ack.t_reply_ns - cmd.t_send_ns) / 1000ULL : 0ULL;
        if (g_slog_buf && rtt_us > 500ULL) {
            slog2f(g_slog_buf, 200, SLOG2_ERROR,
                   "WCET_BREACH seq=%u rtt_us=%llu client_pid=%d prio=%d",
                   cmd.seq_id, (unsigned long long)rtt_us, info.pid, info.priority);
        }

        if (MsgReply(rcvid, EOK, &ack, sizeof(ack)) == -1) {
            perror("MsgReply");
        }
    }
    ChannelDestroy(chid);
    return EXIT_SUCCESS;
}

static int run_sensor_client(pid_t srv_pid, int chid, int count) {
    int coid = ConnectAttach(0, srv_pid, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) {
        perror("ConnectAttach");
        return EXIT_FAILURE;
    }

    uint64_t max_us = 0;
    for (int i = 1; i <= count; i++) {
        rt_brake_cmd_t cmd = {
            .hdr_type = PULSE_HDR_ACTUATE,
            .seq_id = (uint32_t)i,
            .brake_pressure_kpa = 8500 + (i % 500),
            .t_send_ns = monotonic_ns()
        };
        rt_brake_ack_t ack;
        memset(&ack, 0, sizeof(ack));

        if (MsgSend(coid, &cmd, sizeof(cmd), &ack, sizeof(ack)) == -1) {
            perror("MsgSend");
            ConnectDetach(coid);
            return EXIT_FAILURE;
        }
        uint64_t rtt_us = (monotonic_ns() - cmd.t_send_ns) / 1000ULL;
        if (rtt_us > max_us) max_us = rtt_us;
        usleep(2000);
    }

    printf("QNX8_CLIENT_DONE msgs=%d max_rtt_us=%llu\n", count, (unsigned long long)max_us);
    ConnectDetach(coid);
    return EXIT_SUCCESS;
}
#endif

int main(int argc, char *argv[]) {
#ifdef __QNX__
    init_slog2("qnx8_rt_sensor_ipc");
    harden_qnx8_abilities();
    if (argc >= 4 && strcmp(argv[1], "client") == 0) {
        int count = (argc >= 5) ? atoi(argv[4]) : 50;
        return run_sensor_client((pid_t)atoi(argv[2]), atoi(argv[3]), count);
    }
    int disable_inherit = (argc >= 2 && strcmp(argv[1], "--no-inherit") == 0);
    return run_actuator_server(disable_inherit);
#else
    (void)argc;
    (void)argv;
    printf("qnx8_rt_sensor_ipc: cross-compile with QNX SDP 8.0 toolchain:\n");
    printf("  qcc -Vgcc_ntox86_64 -O2 -Wall qnx8_rt_sensor_ipc.c -lslog2 -o qnx8_rt_sensor_ipc\n");
    printf("Monotonic host clock check: %llu ns\n", (unsigned long long)monotonic_ns());
    return EXIT_SUCCESS;
#endif
}
