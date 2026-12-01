//go:build ignore

// iometer accounts per-cgroup logical I/O. It attaches to the syscall-exit
// tracepoints for the read/write family and accumulates the bytes actually
// transferred (the syscall return value) into a per-cpu hash keyed by the
// calling task's cgroup v2 id and its ancestors. Userspace resolves cgroup
// ids to tenants and reads the monotonic counters as deltas. This counts logical (syscall-layer)
// bytes, which is the intended signal for a filesystem-independent throttle.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "GPL";

struct io_bytes {
	__u64 read_bytes;
	__u64 write_bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct io_bytes);
} io_bytes_map SEC(".maps");

// syscalls:sys_exit_* tracepoint argument layout: 8 bytes of common fields,
// then __syscall_nr at offset 8, then the return value at offset 16.
struct sys_exit_args {
	__u64 _common;
	long __syscall_nr;
	long ret;
};

static __always_inline void account_cgroup(__u64 cg, long ret, int is_write) {
	struct io_bytes *v = bpf_map_lookup_elem(&io_bytes_map, &cg);
	if (!v) {
		struct io_bytes init = {};
		bpf_map_update_elem(&io_bytes_map, &cg, &init, BPF_NOEXIST);
		v = bpf_map_lookup_elem(&io_bytes_map, &cg);
		if (!v)
			return;
	}
	// Per-cpu element: this cpu owns it, so a plain add is race-free.
	if (is_write)
		v->write_bytes += (__u64)ret;
	else
		v->read_bytes += (__u64)ret;
}

static __always_inline void account(long ret, int is_write) {
	if (ret <= 0)
		return;

	__u64 current = bpf_get_current_cgroup_id();
	account_cgroup(current, ret, is_write);
	// Charge ancestors during the syscall, while the command still exists.
	// Enumerating children in userspace loses commands that finish between
	// samples. The hosting hierarchy is root/phpanel/tenant/command; bounding
	// the loop also keeps verifier cost and per-syscall work bounded.
	for (__u32 level = 0; level < 64; level++) {
		__u64 ancestor = bpf_get_current_ancestor_cgroup_id(level);
		if (!ancestor || ancestor == current)
			break;
		account_cgroup(ancestor, ret, is_write);
	}
}

SEC("tracepoint/syscalls/sys_exit_read")
int trace_read(struct sys_exit_args *ctx) {
	account(ctx->ret, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_pread64")
int trace_pread64(struct sys_exit_args *ctx) {
	account(ctx->ret, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_readv")
int trace_readv(struct sys_exit_args *ctx) {
	account(ctx->ret, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_write")
int trace_write(struct sys_exit_args *ctx) {
	account(ctx->ret, 1);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_pwrite64")
int trace_pwrite64(struct sys_exit_args *ctx) {
	account(ctx->ret, 1);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_writev")
int trace_writev(struct sys_exit_args *ctx) {
	account(ctx->ret, 1);
	return 0;
}
