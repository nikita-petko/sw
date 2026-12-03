-- Phase 2 benchmark tools of pocs/linux_kernel_module_backend.md. Linux only, not built by default: `xmake build swbench`.
-- Run through bench.py (see its header); the module itself is built with `xmake build lindivert`.
if is_plat("linux") and is_host("linux") then
    target("swbench")
        set_kind("binary")
        set_default(false)
        add_files("swbench.cc")
        -- `swbench backend ...` drives the real lagsw backend (backends/lindivert) with traffic.
        add_files("backend_cmd.cc", "stress.cc", "../../backends/lindivert/backend.cc", "../../backends/lindivert/module.cc", "../../backends/lindivert/embedded.cc")
        add_files("../../backends/linux_shared/filters.cc", "../../backends/linux_shared/checksums.cc", "../../backends/linux_shared/privileges.cc")
        add_files("../../src/log/*.cc", "../../tests/support/platform_stub.cc")
        add_includedirs("../../include", "../../src", "../../tests")
        add_includedirs("../../backends/lindivert", "../../backends/linux_shared", "../../tests/lindivert_vm")
        if is_plat("linux") then
            add_packages("lindivert")
        end
        add_syslinks("pthread")
        add_syslinks("netfilter_queue", "nfnetlink", "mnl")
    target_end()
end
