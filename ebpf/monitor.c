// SPDX-License-Identifier: GPL-2.0
// eBPF kernel programs for sysai process/file/network observation.
// Compile: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c monitor.c -o monitor_bpfel.o
// Or use: go generate ./internal/observer/ (preferred, uses bpf2go)

//go:build ignore

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define TASK_COMM_LEN 16
#define PATH_MAX      256
#define ARGS_MAX      128

// EventType must match the Go constants in observer.go.
enum event_type {
    EVENT_PROCESS_SPAWN   = 0,
    EVENT_PROCESS_EXIT    = 1,
    EVENT_FILE_OPEN       = 2,
    EVENT_NETWORK_CONNECT = 3,
};

// event is the normalized struct written to the ring buffer.
struct event {
    __u64 timestamp_ns;
    __u32 type;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __s32 ret;
    char  comm[TASK_COMM_LEN];
    char  path[PATH_MAX];
    char  args[ARGS_MAX];
    __u8  src_ip[16];
    __u8  dst_ip[16];
    __u16 src_port;
    __u16 dst_port;
    __u8  proto;
    __u8  _pad[3];
};

// Ring buffer map — single shared buffer, preserves cross-CPU event order.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24); // 16 MB
} events SEC(".maps");

// own_pid is set by userspace to filter out our own events.
const volatile __u32 own_pid = 0;

static __always_inline int should_skip(__u32 pid) {
    return (own_pid != 0 && pid == own_pid);
}

// trace_execve: captures process spawns.
SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_skip(pid))
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    e->type         = EVENT_PROCESS_SPAWN;
    e->pid          = pid;
    e->uid          = bpf_get_current_uid_gid() & 0xffffffff;
    e->ret          = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));

    // Read filename from first execve arg (user-space pointer).
    const char *filename = (const char *)ctx->args[0];
    bpf_probe_read_user_str(e->path, sizeof(e->path), filename);

    // Read first argument string (argv[1]) for context.
    const char **argv = (const char **)ctx->args[1];
    const char *arg1 = NULL;
    bpf_probe_read_user(&arg1, sizeof(arg1), &argv[1]);
    if (arg1)
        bpf_probe_read_user_str(e->args, sizeof(e->args), arg1);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// trace_openat: captures file opens on sensitive paths.
SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_skip(pid))
        return 0;

    // Read filename to check if it's worth reporting.
    const char *filename = (const char *)ctx->args[1];
    char path[PATH_MAX];
    bpf_probe_read_user_str(path, sizeof(path), filename);

    // Only report opens in sensitive directories.
    if (path[0] != '/')
        return 0;
    if (path[1] != 'e' && path[1] != 'h' && path[1] != 'r' && path[1] != 't')
        return 0; // quick pre-filter for /etc, /home, /root, /tmp

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    e->type         = EVENT_FILE_OPEN;
    e->pid          = pid;
    e->uid          = bpf_get_current_uid_gid() & 0xffffffff;
    e->ret          = 0;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    bpf_probe_read_kernel_str(e->path, sizeof(e->path), path);

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// trace_connect: captures outbound TCP/UDP connections.
SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect(struct trace_event_raw_sys_enter *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_skip(pid))
        return 0;

    // Read sockaddr from second arg.
    struct sockaddr sa;
    bpf_probe_read_user(&sa, sizeof(sa), (void *)ctx->args[1]);

    // Skip loopback (127.x and ::1).
    if (sa.sa_family == 2) { // AF_INET
        struct sockaddr_in *sin = (struct sockaddr_in *)&sa;
        __u32 dst = __builtin_bswap32(sin->sin_addr.s_addr);
        if ((dst >> 24) == 127)
            return 0;
    }

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    e->type         = EVENT_NETWORK_CONNECT;
    e->pid          = pid;
    e->uid          = bpf_get_current_uid_gid() & 0xffffffff;
    bpf_get_current_comm(e->comm, sizeof(e->comm));

    if (sa.sa_family == 2) { // AF_INET
        struct sockaddr_in sin;
        bpf_probe_read_user(&sin, sizeof(sin), (void *)ctx->args[1]);
        e->proto    = 4;
        e->dst_port = __builtin_bswap16(sin.sin_port);
        bpf_probe_read_kernel(e->dst_ip, 4, &sin.sin_addr.s_addr);
    } else if (sa.sa_family == 10) { // AF_INET6
        struct sockaddr_in6 sin6;
        bpf_probe_read_user(&sin6, sizeof(sin6), (void *)ctx->args[1]);
        e->proto    = 6;
        e->dst_port = __builtin_bswap16(sin6.sin6_port);
        bpf_probe_read_kernel(e->dst_ip, 16, &sin6.sin6_addr);
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

// trace_exit: captures process exits.
SEC("tracepoint/sched/sched_process_exit")
int trace_exit(struct trace_event_raw_sched_process_template *ctx) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid >> 32;

    if (should_skip(pid))
        return 0;

    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;

    e->timestamp_ns = bpf_ktime_get_ns();
    e->type         = EVENT_PROCESS_EXIT;
    e->pid          = pid;
    e->uid          = bpf_get_current_uid_gid() & 0xffffffff;
    bpf_get_current_comm(e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
