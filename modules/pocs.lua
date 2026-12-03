includes("../lindivert/pocs/linux_kernel_module_backend")
if is_plat("windows") then
    includes("../pocs/windivert_benchmark")
    includes("../pocs/tcp_tls_proxy")
    includes("../pocs/tls_segment_removal")
end
