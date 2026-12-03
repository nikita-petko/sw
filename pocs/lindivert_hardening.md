I haven't run any of this. The commands are templates from what I know of the repo and the kernel tooling, so check each against your kernel and tree. Everything below is from the PoC doc's Phase 8 plan plus the gaps I flagged along the way.

# Results:

0. 2. Baseline.

All VM Tests: Pass
107 Harness: 91/107 with a kernel panic.
100% of xmake test suites pass.

## 0. Preparation

1. Commit the current state and tag it (for example `lindivert-abi1`). That is the baseline for comparing results.
2. Run the full baseline once, because I only ran subsets after Phase 6:
   ```sh
   scripts/tests/test_lindivert_hold_vm.sh                          # every VM test, repeat 3×
   scripts/tests/test_lindivert_localhost_vm.sh --embedded          # the full 107-check harness, expect 91/107 (same 16 failing as NFQUEUE)
   xmake test
   ```
3. Build a hardened test kernel. The stock Arch kernel has no KASAN, lockdep or KCSAN, so this step blocks everything else. You need two kernels, because KCSAN and KASAN can't be enabled together.
   - **Kernel A (memory and locking):** `CONFIG_KASAN=y` (generic, inline), `CONFIG_KASAN_VMALLOC=y`, `CONFIG_PROVE_LOCKING=y`, `CONFIG_DEBUG_ATOMIC_SLEEP=y`, `CONFIG_DEBUG_LIST=y`, `CONFIG_DEBUG_OBJECTS=y` (including `_RCU_HEAD` and `_TIMERS`), `CONFIG_KMEMLEAK=y`, `CONFIG_UBSAN=y`, `CONFIG_FAULT_INJECTION=y` with `FAILSLAB`/`FAIL_PAGE_ALLOC`, `CONFIG_PROVE_RCU=y`, `CONFIG_DEBUG_PREEMPT=y`, `CONFIG_LOCKUP_DETECTOR=y`.
   - **Kernel B (data races):** `CONFIG_KCSAN=y` and `KCSAN_REPORT_ONCE_IN_MS=100`. Start with `KCSAN_STRICT=n`.
   - Both need `CONFIG_NETFILTER`, `NF_CONNTRACK`, `NF_NAT`, `NF_TABLES`, `NFT_QUEUE`, `NETFILTER_NETLINK_QUEUE`, `VETH`, `NET_NS`, `MODULES`, `MODULE_SIG` (for the signing test later), `CPU_HOTPLUG` and `DEVTMPFS`, plus virtio and 9p/serial for QEMU.
   - Build it with `make -j8`, then `make INSTALL_MOD_PATH=<dir> modules_install`.
4. Make the VM scripts use that kernel.
   - `scripts/tests/lindivert_vm.sh` honours `KERNEL_IMAGE=...`. It also expects the module tree at `/usr/lib/modules/<release>`, which is root-owned, so either install the modules there with sudo or change `modroot` in the script to take an env var.
   - Build the module against that tree: `xmake f --lindivert_kdir=<kernel build dir> -m debug`, then `xmake build lindivert swbench`.
   - `test_lindivert_hold_vm.sh` picks the newest `.ko`, so remove the stale ones under `build/linux/x86_64/*/`.
   - The test script's kernel-log check already greps for `KASAN`, `lockdep` and `Call Trace`. Leave `oops=panic` on.
5. Confirm the kernel is really instrumented by loading a deliberate-bug test module, or read `/sys/kernel/debug/kmemleak` and `/proc/lockdep_stats` in the VM. Otherwise a clean run proves nothing.

## 1. Sanitizer runs (Kernel A, then Kernel B)

6. Run the whole VM suite on Kernel A, 5 or more times, with `--slub-debug FZP` (the default) and 8 CPUs. Any `BUG`, `KASAN`, lockdep splat or `WARNING` is a failure. Then repeat on Kernel B and triage every KCSAN report.
7. Check these likely spots by hand:
   - **`READ_ONCE`/`WRITE_ONCE` pairing on `release_bit`** (written in `lindivert_hook_start/stop`, read in the hook and in resume) and on the `started`, `hold_mode` and `layers` flags.
   - **Per-CPU stats and the injector marker.** `lindivert_injector` is a per-CPU pointer set with BH off.
   - **The consumer index.** `ring->cons->cons` is user-writable shared memory, read with `READ_ONCE`.
   - **`ready` flag publication** in `lindivert_ring_push` (the `smp_store_release` path).
   - **`lindivert_release_used` and the release-bit pool**, under `lindivert_handles_lock`.
8. **Memory leaks.** After each test, trigger `echo scan > /sys/kernel/debug/kmemleak` and read it. The `lindivert_held` cache check already runs at module exit. Add the same check around sockets: `sock_put` in `lindivert_entry_free` for socket-owned packets (`backend_sigkill`, `backend_tcp`) must balance.
9. **Module exit with pending RCU callbacks.** `prog.c` uses `kvfree_rcu`. Check that `lindivert_exit` (or `lindivert_release`) calls `kvfree_rcu_barrier()` or `rcu_barrier()` before the module text can go away. I didn't verify this. Test by closing handles and doing `rmmod` immediately while `SET_PROGRAM` swaps happen, `filter_swap`-style, in a loop.
10. **Fault injection.** Use `/sys/kernel/debug/failslab/*` and `fail_page_alloc`, scoped to the `lindivert` process via `/proc/<pid>/make-it-fail`. Run `fuzz`, `filter_swap`, the hold paths and `OPEN`/`mmap` under it, and expect only clean `ENOMEM` and no leaks or oopses. Check these paths specifically: `kmem_cache_zalloc` in hold, `__xa_insert`, `skb_gso_segment`, `pskb_expand_head` in resume-mod, `memdup_user`, and every `kvmalloc` in `prog.c`.

## 2. Targeted stress tests (add as new `t_*` tests in `scripts/tests/test_lindivert_hold.sh`)

11. **Netns churn.**
    - In a loop of 1000+ iterations, create a netns, open a handle there (via `nsenter` or `setns`), start it, push traffic so packets are held, then kill the process and delete the namespace.
    - Also delete the namespace while the handle is open and packets are held. The handle takes a `get_net` reference, so check that `ip netns del` returns, that the namespace actually goes away after the handle closes, and that held packets are released or dropped exactly once.
    - Add a held packet whose in-device is in a namespace that dies. The netdevice notifier (`lindivert_netdev_event`) must drop it.
12. **Module reload under traffic.**
    - Loop `insmod`, start handles, run traffic, close handles, `rmmod` for 500+ cycles with a flood always running on the forward path. The module must stay unloadable and traffic must never stall while no handle exists.
    - Also loop `lagsw` start and stop cycles, with the embedded module and `LAGSW_LINDIVERT_UNLOAD_ON_EXIT=1`, in the `test_lindivert_localhost_vm.sh` harness.
    - Try `rmmod` while handles are open (must get `EBUSY`) and `rmmod -f` (must not be needed).
13. **CPU hotplug.** In the VM, run `for i in 1..N: echo 0 > /sys/devices/system/cpu/cpuK/online; sleep; echo 1 > ...` against multi-flow traffic with held packets. Per-CPU stats, the hrtimer wake and the delayed work (`expiry`) must survive CPUs going away.
14. **Many handles and priority chains.** Open 8 to 64 handles per namespace at mixed and equal priorities, mixing sniff, hold, modify and inject, all started and stopped in random order under load. Check the chain order, that a packet is held at most once per handle, and that stop/start of one handle doesn't disturb the others. Also test the release-mark pool exhaustion path (more than 8 holding multi-hook handles), where the extra ones run without the guard, so loopback would be double-held there. Decide whether that is acceptable or needs an error.
15. **Resource limits, abuse and teardown races.**
    - `OPEN` with the largest ring (256 MB) many times: check for memory accounting (`GFP_KERNEL_ACCOUNT` or memcg) and add a per-user or global cap if needed.
    - `max_held` at 65536 with big packets.
    - `hold_ms` expiry storms.
    - `STOP`, `close` and `VERDICT` racing from different threads on one fd.
    - `mmap` and `munmap` while the ring is live.
    - `fork` with an open handle.
    - `poll` loops after `STOP`.
16. **Edge cases not covered so far.** Fragmented packets; IP options; GSO/GRO super-packets at all three hooks; a packet larger than the slot (`SNAP` limit); checksum-offload packets at `LOCAL_OUT` with `CHECKSUM_PARTIAL`; loopback with multiple handles; a destination change on a held `LOCAL_OUT` packet that gets re-routed; and conntrack/NAT with `RESUME_MOD` at `LOCAL_OUT`.

## 3. Static analysis and long fuzzing

17. Kernel static checks on the module sources: `make C=2 CF=-D__CHECK_ENDIAN__` (sparse), `scripts/checkpatch.pl --no-tree -f lindivert/lindivert/*.c`, Coccinelle (`make coccicheck MODE=report M=...`), `smatch` if you have it, and `clang`'s `-Weverything` / `scan-build`. Fix or document every finding.
18. Run the filter-VM fuzzer much longer and on more seeds: `build/.../lindivert_vm_fuzz 50000000 <seed>` for 20+ seeds, built with ASan+UBSan (and once with TSan if you touch it). Also run `lindivert_vm_test` under `--policies=build.sanitizer.address,build.sanitizer.undefined`.
19. **syzkaller.**
    - Write syzlang descriptions for the eight ioctls (`openat$lindivert`, `ioctl$LINDIVERT_IOC_*`, the `mmap` of ring and consumer page, struct layouts from `lindivert_abi.h`).
    - Run it in QEMU on Kernel A for at least several days. Use a coverage-enabled build (`CONFIG_KCOV=y`). Give it `CAP_NET_ADMIN` inside a user and netns sandbox, since `open()` checks `ns_capable`.
    - Triage every crash.
20. **User-space side.** Build `lagsw` (lindivert backend) and `swbench` with ASan+UBSan, then TSan separately, and run the full `backend_*` tests plus the localhost harness under them. `LindivertChannel` has cross-thread use: `recv` on one thread, `send` and `send_batch` on another, and `close` and `shutdown_recv` from elsewhere.

## 4. Security review

21. **Threat model** (write it into §15 of the doc).
    - An unprivileged user with a user namespace gets `CAP_NET_ADMIN` there, so they can open `/dev/lindivert` if the node allows it. The udev rule uses a group for exactly this reason.
    - Hostile user-space inputs: programs, sets, verdict lists, injected packets, the `cons` index, `mmap` ranges.
    - Hostile packets: malformed IP/TCP/UDP headers, fragments, options.
    - Cross-namespace effects: a handle in one namespace must never see or touch packets from another.
22. **Walk each ioctl and the hook path for:**
    - TOCTOU (user memory is copied once; the verified program is the one that runs).
    - Integer overflow in size computations (`slots * slot_bytes`, set element totals, `n * sizeof`).
    - Every length used from user space (`len`, `count`, `n_insns`, `n_sets`, `elems`).
    - Bounds in the VM interpreter, which runs against a 256-byte prefix.
    - Information leaks: uninitialised bytes in ring slots, the `lindivert_abi_stats` copy, and `copy_to_user` structures with padding.
    - Privilege checks.
    - Resource exhaustion: a ring per `OPEN`, held packets per handle, and sockets pinned by held packets (a held socket-owned packet keeps its owner alive; check that a malicious reader can't pin unlimited memory).
23. Decide policies the code doesn't have yet:
    - Whether to refuse `open()` outside `init_user_ns` by default (a module parameter to allow it).
    - A global cap on rings and held packets, and memcg accounting.
    - The overflow `drop` policy (risk 10: today a full ring lets the packet through).
    - Whether packets hold-expired by the module should be logged or rate-limited.
24. Get a second person to review `hold.c`, `inject.c`, `prog.c` and `lindivert_vm.h`. The riskiest spots are the held-entry take protocol with the `ready` flag, resume through `nf_hook_slow`, `lindivert_entry_resume_mod` (skb reshaping and re-routing) and the `kvfree_rcu` program swap.

## 5. Kernel matrix

25. Pick the kernels: the current LTS series (for example 6.1, 6.6, 6.12), the newest stable, and one old enough to matter to your users. Get the kernel images and header trees from distro packages (Debian/Ubuntu `linux-image-*` plus `linux-headers-*`) or build them.
26. For each: `xmake f --lindivert_kdir=<headers> -m release && xmake build lindivert`, then boot that kernel in the VM through `KERNEL_IMAGE` and run the full suite.
27. **Expect compile breakage on older kernels** and add `#if LINUX_VERSION_CODE` shims. Likely candidates are `hrtimer_setup()` (new in 6.13), `<net/gso.h>` (6.9+), `inet_dsfield_to_dscp`, `ip_route_input` and `ip_route_me_harder` signatures, `nf_hook_slow` and hook state fields, `skb_gso_segment`, `u64_to_user_ptr`, `put_user` on `__u32`, and `misc_register` details. Record the supported range in the doc.
28. Fill in the per-kernel result table (builds, passes N/N, notes), also for arm64 if you ship it (`scripts/build/build_aarch64.sh`; the doc's xmake flow needs a cross kernel tree).

## 6. Signing, installation and real hardware (things that were never exercised)

29. **Enforcing kernel.** Boot a kernel with `CONFIG_MODULE_SIG=y` and `module.sig_enforce=1` (or Secure Boot via OVMF and shim). Then verify the full chain:
    - An unsigned embedded module is refused with `ENODATA`, and `lagsw` falls through to the next step and reports it.
    - A module signed with an untrusted key gives `ENOKEY`.
    - A module signed with a trusted key loads. For this, build the kernel with your key as `CONFIG_MODULE_SIG_KEY` or load it into the keyring (MOK).
    - Lockdown mode and `kernel.modules_disabled=1`.
    - Check the error text matches what `lagsw` prints.
30. **udev, for real.** On a real machine with root: `sudo scripts/package/linux/setup_lindivert_access.sh install --user $USER --lagsw ./lagsw`, log out and in, then check `status`. Run `lagsw` unprivileged, check `ls -l /dev/lindivert`, and run `remove`. Also try it with the module loaded and not yet loaded, and with a custom `--group`.
31. **`setcap` for real:** a `lagsw` with `cap_net_admin,cap_sys_module+ep` run by a non-root user, with the embedded module, with and without the udev rule.
32. Optional: DKMS (`dkms.conf`, `MODULE_SIG` handling and a MOK enrolment script) and `modules_install`, if you want the installed-module path to be more than a theory.
33. **Bare metal.**
    - Repeat the bench three times on a release build with the new backend rows: `sudo BENCH_PPS="20000 50000" scripts/tests/test_lindivert_hold.sh build/linux/x86_64/release/lindivert.ko build/linux/x86_64/release/swbench bench`.
    - Add 100 kpps and a real NIC (not veth) run.
    - Use the engine's real packet rates for the gate.
    - Run `lagsw` on a real gateway with `forward: true`, which was only covered through the bench tool.

## 7. Feature gaps to close or consciously accept

34. Overflow `drop` policy, and a decision on the 60 s fail-open horizon versus longer engine delays. Today a longer delay silently isn't applied.
35. Packets above about 4000 bytes (slot size) pass undelayed: raise the slot size, or support multi-slot packets.
36. IPv6 (design says "tested later"), `PRE_ROUTING`, outbound injection and `PATCH`. All would be additions under the ABI rules.
37. The NFQUEUE backend still uses the slow FNV hash in both its paths (`backends/nfqueue/backend.cc`). It is a cheap win but unrelated.

## 8. Exit criteria and wrap-up

38. Phase 8 is done when:
    - The full suite passes 5× on Kernel A (KASAN, lockdep) with no reports, and KCSAN reports are triaged.
    - Every stress test in §2 passes and its test is committed.
    - Static analysis is clean or each finding is explained.
    - syzkaller has run for the agreed time with no open crashes.
    - The kernel matrix table is filled in.
    - The signing path is proven on an enforcing kernel.
    - The security review is written up and its findings are fixed.
39. Update the doc: a "Phase 8 results" section, the §0 bullet, the risks (§14) and the §16 decision, and change the README status line from "unhardened implementation".
40. Any ABI change found along the way needs a version bump and an update to `vm_test`'s frozen offsets, the header assertions and `abicheck`. Prefer additions (new flags or ioctls) that don't need a bump.
41. Then make the go/no-go call on the out-of-tree cost, and decide whether `lindivert` becomes a default backend or stays opt-in.

I'd do steps 3 to 6 first, since a KASAN and lockdep kernel will probably surface most of what's wrong, and step 9 (the `rcu_barrier` check) is the one I'd look at before anything else.
