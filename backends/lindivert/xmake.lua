-- Linux packet backend on the lindivert kernel module (see pocs/linux_kernel_module_backend.md). Apply to a target with add_rules("backend.lindivert").
-- It needs no libraries: the module is driven through ioctl and an mmap'd ring.
-- Select it with `xmake f --linux_backend=lindivert`; the default is the NFQUEUE backend.
--
-- The module (lindivert/module/lindivert) is built with the executable against the configured kernel (--lindivert_kdir, else the running kernel's headers),
-- stripped, signed when --lindivert_sign_key and --lindivert_sign_cert are given, and embedded in the executable, which loads it from memory at startup
-- when the system does not have it (backends/lindivert/module.cc, section 9.3 and Phase 7 of the PoC document). A module is built for one kernel:
-- to run on others as well, build the module against them (xmake f --lindivert_kdir=<tree>; xmake build lindivert) and embed those files too:
--     xmake f --linux_backend=lindivert --linux_lindivert_extra="lindivert-6.1.ko lindivert-6.8.ko"
-- `xmake f --linux_lindivert_embed=n` builds lagsw without a module (it then expects an installed one, see section 9.3); that is also what a
-- machine without the kernel headers needs.
local scriptdir = os.scriptdir()

option("linux_backend")
    set_default("nfqueue")
    set_showmenu(true)
    set_values("nfqueue", "lindivert")
    set_description("Packet backend of Linux builds: nfqueue (nftables + NFQUEUE, the default) or lindivert (the lindivert kernel module)")
option_end()

option("linux_lindivert_embed")
    set_default(true)
    set_showmenu(true)
    set_description("Build the lindivert module with lagsw and embed it in the executable (needs the kernel headers of the target kernel)")
option_end()

option("linux_lindivert_extra")
    set_showmenu(true)
    set_description("Space-separated prebuilt lindivert .ko files for other kernels, embedded as they are next to the one built here")
option_end()

rule("backend.lindivert")
    add_deps("backend.linux_shared")
    on_load(function (target)
        if not target:is_plat("linux") then
            raise("the lindivert backend is only available on Linux")
        end
        target:add("files", path.join(scriptdir, "backend.cc"), path.join(scriptdir, "module.cc"), path.join(scriptdir, "filter_program.cc"),
                   path.join(scriptdir, "..", "..", "lindivert", "library", "src", "abi.c"),
                   path.join(scriptdir, "..", "..", "lindivert", "library", "src", "handle.c"))
        target:add("includedirs", scriptdir, path.join(scriptdir, "..", "..", "lindivert", "module", "include"),
                   path.join(scriptdir, "..", "..", "lindivert", "library", "include"),
                   path.join(scriptdir, "..", "..", "lindivert", "library", "src"))
        target:add("defines", "LAGSW_BACKEND_LINDIVERT")
        target:add("files", path.join(scriptdir, "embedded.cc"))

        local embed = import("embed", {rootdir = path.join(scriptdir, "modules")})
        local build_here, extras = embed.plan()
        if build_here or #extras > 0 then
            local gendir = path.join(target:autogendir(), "lagsw_lindivert")
            target:data_set("lindivert_embed", {build_here = build_here, extras = extras, gendir = gendir})
            target:add("includedirs", gendir)
            target:add("defines", "LAGSW_LINDIVERT_EMBEDDED")
        end
    end)

    before_build(function (target)
        local plan = target:data("lindivert_embed")
        if plan then
            import("embed", {rootdir = path.join(scriptdir, "modules")}).generate(target, plan.gendir, plan.build_here, plan.extras)
        end
    end)
rule_end()
