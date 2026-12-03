-- Unit tests of the lindivert ring consumer (no root, no module). Run with `xmake test lindivert_ring_test`. Linux only.
if is_plat("linux") and is_host("linux") then
    target("lindivert_ring_test")
        set_kind("binary")
        set_default(false)
        add_files("ring_test.cc")
        add_includedirs("../../lindivert/module/include", "..")
        add_tests("default")
    target_end()
end
