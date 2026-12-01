//go:build linux

package iothrottle

// Generate the eBPF object + Go bindings from bpf/iometer.c. Run on a Linux
// host with clang and libbpf headers (see docs/design/w2-soft-io-throttle.md);
// the generated iometer_bpfel.go and iometer_bpfel.o are committed so normal
// builds and CI do not need clang.
//
// The second -I is the multiarch path where <asm/types.h> lives (linux-libc-dev).
// It is amd64 here; regenerating on arm64 needs -I/usr/include/aarch64-linux-gnu.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -type io_bytes iometer ./bpf/iometer.c -- -I/usr/include -I/usr/include/x86_64-linux-gnu
