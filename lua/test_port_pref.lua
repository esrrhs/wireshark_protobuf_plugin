-- test_port_pref.lua
--
-- Regression tests for the TCP port preference policy.
-- Extracts the port-selection function from packet-evil.lua and exercises it
-- with a plain Lua interpreter (no Wireshark).
--
-- Run from the repository root or from lua/:
--   lua lua/test_port_pref.lua
--
-- SPDX-License-Identifier: GPL-2.0-or-later

local function script_dir()
    local src = debug.getinfo(1, "S").source
    if type(src) == "string" and src:sub(1, 1) == "@" then
        local dir = src:sub(2):match("^(.*[/\\])")
        if dir and dir ~= "" then
            return dir
        end
    end
    return "./"
end

local f = assert(io.open(script_dir() .. "packet-evil.lua", "r"))
local src = f:read("*a")
f:close()

local block = src:match("%-%- Port selection policy %(pure.-evil_port_pref = {[^}]-}")
if not block then
    error("port selection policy block not found in packet-evil.lua")
end
assert(load(block, "packet-evil.lua:port", "t"))()

local choose = evil_port_pref.choose
local failed, passed = 0, 0
local function check(cond, name)
    if cond then
        passed = passed + 1
        print("[PASS] " .. name)
    else
        failed = failed + 1
        io.stderr:write("[FAIL] " .. name .. "\n")
    end
end

print("=== Port preference policy (lua/packet-evil.lua) ===")

check(evil_port_pref.LEGACY_DEFAULT_PORT == 12345, "legacy default constant is 12345")

-- myname.tcp.port explicit override wins over everything
check(choose(7777, 0, 9999) == 7777, "tcp.port override beats config.xml")
check(choose(7777, 6666, 9999) == 7777, "tcp.port override beats legacy and config.xml")
check(choose(12345, 0, 9999) == 12345, "tcp.port=12345 is an explicit override over config.xml")

-- legacy explicit (not old default) wins over config.xml, like old Lua
check(choose(0, 6666, 9999) == 6666, "legacy non-default override beats config.xml")
check(choose(0, 6666, nil) == 6666, "legacy non-default override used without config.xml")

-- legacy == old default 12345 yields to config.xml (old Lua behaviour)
check(choose(0, 12345, 9999) == 9999, "legacy saved old default 12345 yields to config.xml port")
check(choose(0, 12345, nil) == 12345, "legacy 12345 used when config.xml has no port")

-- nothing set
check(choose(0, 0, 9999) == 9999, "no preference: config.xml port used")
check(choose(0, 0, nil) == 0, "no preference and no config: 0 (register nothing, like C++)")
check(choose(nil, nil, nil) == 0, "nil inputs: 0")

print(string.format("=== %d passed, %d failed ===", passed, failed))
os.exit(failed == 0 and 0 or 1)
