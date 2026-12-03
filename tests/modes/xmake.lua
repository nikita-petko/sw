-- Unit tests for the packet scheduling modes. Run with `xmake test modes_test`.
target("modes_test")
    set_kind("binary")
    set_default(false)
    set_rundir(os.projectdir())
    add_files("modes_test.cc", "../support/platform_stub.cc")
    add_files("../../src/log/*.cc", "../../src/packet_headers.cc", "../../src/packet_mode/*.cc", "../../src/passive_latency/*.cc")
    add_includedirs("../../include", "../../src", "..")
    if is_plat("linux") then
        add_packages("lindivert")
    end
    add_options("server_discovery", "region_enforcement", "passive_latency", "pcap_files", "desync_countdown", "forwarded_address_discovery", "backend_monitor", "net_monitor")
    add_tests("default")
