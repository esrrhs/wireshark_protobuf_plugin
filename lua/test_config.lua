-- test_config.lua
--
-- Regression tests for config.xml parsing and mapping-reload policy.
-- Extracts the "-- BEGIN EVIL_CONFIG" .. "-- END EVIL_CONFIG" block from
-- packet-evil.lua and exercises it with a plain Lua interpreter
-- (no Wireshark, no build).
--
-- Run from the repository root or from lua/:
--   lua lua/test_config.lua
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

local function load_config_block()
    local path = script_dir() .. "packet-evil.lua"
    local f, err = io.open(path, "r")
    if not f then
        error("cannot open " .. path .. ": " .. tostring(err))
    end
    local src = f:read("*a")
    f:close()
    local block = src:match("%-%- BEGIN EVIL_CONFIG\n(.-)\n%-%- END EVIL_CONFIG")
    if not block then
        error("EVIL_CONFIG block not found in " .. path)
    end
    local chunk, load_err = load(block, path .. ":EVIL_CONFIG", "t")
    if not chunk then
        error("failed to load config block: " .. tostring(load_err))
    end
    chunk()
    if not evil_config or type(evil_config.parse) ~= "function" then
        error("evil_config.parse was not defined by the config block")
    end
    return evil_config
end

local cfg = load_config_block()
local failed = 0
local passed = 0

local function fail(msg)
    failed = failed + 1
    io.stderr:write("[FAIL] " .. msg .. "\n")
end

local function pass(name)
    passed = passed + 1
    print("[PASS] " .. name)
end

local function check(cond, name, detail)
    if cond then
        pass(name)
    else
        fail(name .. (detail and (": " .. detail) or ""))
    end
end

local SAMPLE = [[
<Msg>
    <Config port="12345" proto="test.proto" clientregid="1" serverregid="101" regkey="aaa" key="bbb"/>
    <MsgId id="1001" name="testpkg.LoginRequest"/>
    <MsgId id="1002" name="testpkg.LoginResponse"/>
</Msg>
]]

print("=== Config parser tests (lua/packet-evil.lua EVIL_CONFIG) ===")

-- Happy path: existing config.xml layout
do
    local p = cfg.parse(SAMPLE)
    check(p.ok == true and p.status == "ok", "sample config parses")
    check(p.port == 12345, "port is 12345", "got " .. tostring(p.port))
    check(p.proto == "test.proto", "proto filename is test.proto",
        "got " .. tostring(p.proto))
    check(p.msgs[1001] == "testpkg.LoginRequest", "id 1001 maps to LoginRequest")
    check(p.msgs[1002] == "testpkg.LoginResponse", "id 1002 maps to LoginResponse")
    check(p.msgs[1] == nil, "ids not listed in the file are absent")
end

-- Attribute order must not matter
do
    local xml = [[
<Msg>
    <Config proto="GameProtos.proto" port="8888" key="bbb" regkey="aaa" clientregid="1" serverregid="101"/>
    <MsgId name="testpkg.LoginRequest" id="1001"/>
</Msg>
]]
    local p = cfg.parse(xml)
    check(p.ok and p.port == 8888 and p.proto == "GameProtos.proto",
        "Config attributes may appear in any order")
    check(p.msgs[1001] == "testpkg.LoginRequest",
        "MsgId name may appear before id")
end

-- UTF-8 BOM and extra whitespace around the root
do
    local p = cfg.parse("\239\187\191  \n" .. SAMPLE)
    check(p.ok and p.port == 12345, "UTF-8 BOM is tolerated")
end

-- Empty / non-XML is a parse failure
do
    local p1 = cfg.parse("")
    check(p1.ok == false and p1.status == "parse_failed", "empty string is parse_failed")
    local p2 = cfg.parse(nil)
    check(p2.ok == false and p2.status == "parse_failed", "nil is parse_failed")
    local p3 = cfg.parse("this is not xml <<<")
    check(p3.ok == false and p3.status == "parse_failed", "plain text is parse_failed")
    check(p3.error and p3.error:find("Msg", 1, true),
        "non-XML error mentions the missing root element")
end

-- Config-only file (no MsgId) is valid and yields an empty map
do
    local xml = [[<Msg><Config port="9999" proto="x.proto" clientregid="1" serverregid="101" regkey="a" key="b"/></Msg>]]
    local p = cfg.parse(xml)
    check(p.ok and p.port == 9999, "Config without MsgId still parses")
    local n = 0
    for _ in pairs(p.msgs) do n = n + 1 end
    check(n == 0, "Config without MsgId has an empty mapping")
end

-- Mapping policy: successful parse replaces defaults (no stale leftovers)
do
    local parsed = cfg.parse(SAMPLE)
    local map = cfg.mappings_for(parsed, "ok")
    check(map[1001] == "testpkg.LoginRequest" and map[1002] == "testpkg.LoginResponse",
        "successful load uses file mappings")
    check(map[1] == nil and map[2] == nil,
        "successful load does not keep built-in ids that are absent from the file")
end

-- Mapping policy: auto-search miss keeps built-in defaults
do
    local map = cfg.mappings_for(nil, "not_found")
    check(map[1] == "ntesgame.MsgName1" and map[1001] == "testpkg.LoginRequest",
        "auto-search miss uses built-in defaults")
end

-- Mapping policy: explicit miss / parse failure uses an empty map
do
    local empty1 = cfg.mappings_for(nil, "not_found_explicit")
    local empty2 = cfg.mappings_for(cfg.parse("not xml"), "parse_failed")
    check(empty1[1001] == nil and empty1[1] == nil,
        "explicit missing path does not fall back to defaults")
    check(empty2[1001] == nil and empty2[1] == nil,
        "parse failure does not fall back to defaults")
end

-- Reload must drop mappings that disappeared from the file
do
    local first = cfg.parse(SAMPLE)
    local map = cfg.mappings_for(first, "ok")
    check(map[1001] == "testpkg.LoginRequest" and map[1002] == "testpkg.LoginResponse",
        "first load registers both message ids")

    local second_xml = [[
<Msg>
    <Config port="12345" proto="test.proto" clientregid="1" serverregid="101" regkey="aaa" key="bbb"/>
    <MsgId id="1001" name="testpkg.LoginRequest"/>
</Msg>
]]
    local second = cfg.parse(second_xml)
    map = cfg.mappings_for(second, "ok")
    check(map[1001] == "testpkg.LoginRequest", "reload keeps ids still present in the file")
    check(map[1002] == nil, "reload drops ids removed from the file (no stale mapping)")
end

-- Reload of a broken file must not keep the previous mapping
do
    local first = cfg.mappings_for(cfg.parse(SAMPLE), "ok")
    check(first[1001] == "testpkg.LoginRequest", "precondition: first load succeeded")
    local broken = cfg.parse("????")
    local after = cfg.mappings_for(broken, "parse_failed")
    check(after[1001] == nil, "failed reload clears the previous mapping")
end

-- defaults() returns a shallow copy, not the shared table
do
    local a = cfg.defaults()
    a[42] = "mutated"
    check(cfg.DEFAULT_MSGS[42] == nil, "mutating a defaults() copy does not change DEFAULT_MSGS")
    check(cfg.defaults()[42] == nil, "a later defaults() copy is not tainted")
end

print(string.format("=== %d passed, %d failed ===", passed, failed))
if failed > 0 then
    os.exit(1)
end
print("=== All config parser tests passed ===")
os.exit(0)
