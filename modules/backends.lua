if is_plat("linux") then
    add_repositories("lindivert " .. path.join(os.projectdir(), "lindivert"))
    add_requires("lindivert")
end

includes("../backends/windivert")
includes("../backends/stub")
includes("../backends/linux_shared")
includes("../backends/nfqueue")
includes("../backends/lindivert")
includes("../lindivert/module")
