-- packet-evil.lua
--
-- Wireshark Protobuf Dissector Plugin in Lua
-- Supports Wireshark 2.6 / 3.x / 4.x with Lua enabled.
--
-- Features:
--   1. TCP Desegmentation / Reassembly (handles fragmentation and sticky packets)
--   2. Dissects 4-byte Data Size + 2-byte Packet ID header
--   3. Delegates Protobuf payload to Wireshark built-in Protobuf dissector
--   4. Configurable TCP port (myname.tcp.port, legacy myname.port), config.xml path,
--      and Packet ID -> Message mapping
--   5. Reloads config.xml on Lua script reload (Ctrl+Shift+L)
--   6. Rejects invalid / overflowing length fields without unbounded reassembly
--   7. Expert infos for invalid length, truncation, unknown IDs, and config errors
--   8. Best-effort auto-register of the .proto directory into Protobuf Search Paths
--
-- SPDX-License-Identifier: GPL-2.0-or-later

-- BEGIN EVIL_FRAMING
-- Pure PDU-length policy. Keep in sync with evil/evil_framing.h.
-- This block is extracted and unit-tested by lua/test_pdu_framing.lua;
-- it must not depend on any Wireshark API.
--
-- Frame: [4-byte BE datasize][2-byte BE packet-id][datasize-2 bytes body]
-- Total length = 4 + datasize. Minimum valid datasize is 2.
--
-- evil_framing.decide(remaining, datasize) assumes remaining and datasize
-- are non-negative integers. datasize is a uint32 (0..2^32-1).
--
-- Returns one of:
--   { status = "ok",        pdu_len = N }
--   { status = "need_more", need = N }   -- N extra bytes; 0 means one more segment
--   { status = "malformed", reason = "..." }
--
-- Callers must NOT request TCP desegmentation on "malformed" (avoids
-- multi-GB reassembly) and must NOT continue parsing later PDUs in the
-- same buffer (the stream is no longer trusted).

local EVIL_LEN_FIELD_SIZE = 4
local EVIL_FRAME_HDR_LEN  = 6
local EVIL_MIN_DATASIZE   = 2
-- 16 MiB cap: see EVIL_MAX_PDU_LEN in evil/evil_framing.h
local EVIL_MAX_PDU_LEN    = 16 * 1024 * 1024

local function evil_decide_pdu(remaining, datasize)
    remaining = remaining or 0
    datasize  = datasize or 0
    if remaining < EVIL_LEN_FIELD_SIZE then
        return { status = "need_more", need = 0 }
    end
    if datasize < EVIL_MIN_DATASIZE then
        return { status = "malformed", reason = "data size smaller than packet-id field" }
    end
    -- Single check covers both the 16 MiB cap and 32-bit 4+datasize overflow
    -- (datasize == 0xFFFFFFFF would wrap a uint32 total to 3).
    if datasize > EVIL_MAX_PDU_LEN - EVIL_LEN_FIELD_SIZE then
        return { status = "malformed", reason = "data size exceeds maximum or would overflow" }
    end
    local pdu_len = EVIL_LEN_FIELD_SIZE + datasize
    if remaining < pdu_len then
        return { status = "need_more", need = pdu_len - remaining }
    end
    return { status = "ok", pdu_len = pdu_len }
end

evil_framing = {
    LEN_FIELD_SIZE = EVIL_LEN_FIELD_SIZE,
    FRAME_HDR_LEN  = EVIL_FRAME_HDR_LEN,
    MIN_DATASIZE   = EVIL_MIN_DATASIZE,
    MAX_PDU_LEN    = EVIL_MAX_PDU_LEN,
    decide         = evil_decide_pdu,
}
-- END EVIL_FRAMING

-- BEGIN EVIL_CONFIG
-- Pure config.xml parsing and mapping-reload policy.
-- The XML layout matches libecho/config.h (CMsgLoader): a <Msg> root,
-- a <Config port="..." proto="..."> element, and <MsgId id="..." name="..."/>
-- entries (attribute order is not significant).
-- This block is extracted and unit-tested by lua/test_config.lua;
-- it must not depend on any Wireshark API.

local EVIL_DEFAULT_MSGS = {
    [1]    = "ntesgame.MsgName1",
    [2]    = "ntesgame.MsgName2",
    [1001] = "testpkg.LoginRequest",
    [1002] = "testpkg.LoginResponse"
}

local function evil_parse_config_xml(content)
    if type(content) ~= "string" or not content:match("%S") then
        return { ok = false, status = "parse_failed", error = "empty config" }
    end
    -- Strip a UTF-8 BOM if present
    if content:sub(1, 3) == "\239\187\191" then
        content = content:sub(4)
    end
    if not content:match("<Msg") then
        return { ok = false, status = "parse_failed", error = "root <Msg> element not found" }
    end

    local cfg = {
        ok     = true,
        status = "ok",
        port   = nil,
        proto  = nil,
        msgs   = {},
        error  = nil,
    }

    local config_tag = content:match("<Config%s+([^>]+)/?>")
    if config_tag then
        local port_str = config_tag:match('port="([%d]+)"')
        if port_str then
            local p = tonumber(port_str)
            if p and p > 0 then
                cfg.port = p
            end
        end
        local proto = config_tag:match('proto="([^"]*)"')
        if proto and proto ~= "" then
            cfg.proto = proto
        end
    end

    for tag in content:gmatch("<MsgId%s+([^>]+)/?>") do
        local id   = tonumber(tag:match('id="([%d]+)"'))
        local name = tag:match('name="([^"]+)"')
        if id and name and name ~= "" then
            cfg.msgs[id] = name
        end
    end

    return cfg
end

local function evil_copy_map(src)
    local map = {}
    if src then
        for id, name in pairs(src) do
            map[id] = name
        end
    end
    return map
end

local function evil_builtin_defaults()
    return evil_copy_map(EVIL_DEFAULT_MSGS)
end

-- Build the mapping used by the dissector from a parse result.
--   ok            -> only the MsgId entries in the file (no stale defaults)
--   not_found     -> built-in defaults (backward compatible auto-search miss)
--   anything else -> empty map (explicit path miss or parse failure)
local function evil_mappings_for(parsed, status)
    if status == "not_found" then
        return evil_builtin_defaults()
    end
    if parsed and parsed.ok then
        return evil_copy_map(parsed.msgs)
    end
    return {}
end

evil_config = {
    DEFAULT_MSGS  = EVIL_DEFAULT_MSGS,
    parse         = evil_parse_config_xml,
    defaults      = evil_builtin_defaults,
    mappings_for  = evil_mappings_for,
    copy_map      = evil_copy_map,
}
-- END EVIL_CONFIG

local evil_proto = Proto("myname", "MyName Protocol (Lua)")

-- Header fields
local f_datasize      = ProtoField.uint32("myname.datasize",      "Data Size",     base.DEC, nil, 0x0, "Size of the message data (packet-id + body)")
local f_packetid      = ProtoField.uint16("myname.packetid",      "Packet ID",     base.DEC, nil, 0x0, "Numeric identifier of the message type")
local f_packetname    = ProtoField.string("myname.packetname",    "Packet Name",   base.ASCII)
local f_config_status = ProtoField.string("myname.config_status", "Config Status", base.ASCII)

evil_proto.fields = { f_datasize, f_packetid, f_packetname, f_config_status }

-- Preferences
-- Primary port pref matches the C++ plugin: myname.tcp.port, default 0 = use config.xml.
-- Legacy myname.port is kept so older preference files and -o myname.port:N still work.
local default_port = 0
evil_proto.prefs["tcp.port"] = Pref.uint(
    "TCP Port",
    default_port,
    "TCP port to dissect. 0 means use the port from config.xml (same as the C++ plugin)."
)
evil_proto.prefs.port = Pref.uint(
    "Legacy TCP Port (myname.port)",
    default_port,
    "Deprecated alias for TCP Port. Used only when myname.tcp.port is 0. Prefer myname.tcp.port."
)
evil_proto.prefs.config_path = Pref.string("Config file", "", "Path to config.xml. Empty: search the working directory, this script's directory, and the Wireshark plugin directories.")

-- Expert infos (ProtoExpert on 2.6+; older-style add_expert_info is the fallback)
local ef_invalid_len, ef_truncated, ef_unknown_id, ef_config
pcall(function()
    if not (ProtoExpert and expert and expert.group and expert.severity) then
        return
    end
    ef_invalid_len = ProtoExpert.new("myname.invalid_length", "Invalid data size",
        expert.group.MALFORMED, expert.severity.ERROR)
    ef_truncated = ProtoExpert.new("myname.truncated", "Truncated message",
        expert.group.MALFORMED, expert.severity.WARN)
    ef_unknown_id = ProtoExpert.new("myname.unknown_id", "Unknown packet ID",
        expert.group.PROTOCOL, expert.severity.WARN)
    ef_config = ProtoExpert.new("myname.config_error", "Configuration error",
        expert.group.PROTOCOL, expert.severity.ERROR)
    evil_proto.experts = { ef_invalid_len, ef_truncated, ef_unknown_id, ef_config }
end)

-- Runtime mapping and last-load status. Rebuilt on every evil_proto.init()
-- so Ctrl+Shift+L (and preference changes) re-read config.xml.
local msg_map = evil_config.defaults()
local config_state = {
    status        = "not_found",
    error         = "config.xml not found; using built-in defaults",
    path          = nil,
    port          = nil,
    proto         = nil,
    proto_path    = nil,
    proto_dir     = nil,
    proto_search  = nil, -- result of auto-register attempt
    proto_missing = false,
}

local function file_exists(path)
    if not path or path == "" then return false end
    local f = io.open(path, "r")
    if f then
        f:close()
        return true
    end
    return false
end

local function read_file(path)
    local f, err = io.open(path, "r")
    if not f then
        return nil, err
    end
    local content = f:read("*a")
    f:close()
    return content
end

local function lua_script_dir()
    local src = debug.getinfo(1, "S").source
    if type(src) == "string" and src:sub(1, 1) == "@" then
        local dir = src:sub(2):match("^(.*[/\\])")
        if dir and dir ~= "" then
            return dir
        end
    end
    return nil
end

local function default_search_paths()
    local paths = { "config.xml" }
    local sdir = lua_script_dir()
    if sdir then
        paths[#paths + 1] = sdir .. "config.xml"
    end
    pcall(function()
        if type(PERSISTENT_DIR) == "string" and PERSISTENT_DIR ~= "" then
            paths[#paths + 1] = PERSISTENT_DIR .. "/plugins/config.xml"
        end
    end)
    pcall(function()
        if type(USER_DIR) == "string" and USER_DIR ~= "" then
            paths[#paths + 1] = USER_DIR .. "/plugins/config.xml"
        end
    end)
    return paths
end

local function resolve_proto_path(proto_name, config_path)
    if not proto_name or proto_name == "" then
        return nil
    end
    -- Prefer directories next to config.xml / the script over a bare
    -- cwd-relative hit, so ensure_protobuf_search_path registers a
    -- stable directory (not ".") into protobuf_search_paths.
    local dirs = {}
    if config_path then
        local dir = config_path:match("^(.*[/\\])")
        if dir then
            dirs[#dirs + 1] = dir
        end
    end
    local sdir = lua_script_dir()
    if sdir then
        dirs[#dirs + 1] = sdir
    end
    pcall(function()
        if type(PERSISTENT_DIR) == "string" and PERSISTENT_DIR ~= "" then
            dirs[#dirs + 1] = PERSISTENT_DIR .. "/plugins/"
        end
        if type(USER_DIR) == "string" and USER_DIR ~= "" then
            dirs[#dirs + 1] = USER_DIR .. "/plugins/"
        end
    end)
    dirs[#dirs + 1] = "./"
    for _, d in ipairs(dirs) do
        local candidate = d .. proto_name
        if file_exists(candidate) then
            return candidate
        end
    end
    -- Absolute or already-qualified path last
    if file_exists(proto_name) then
        return proto_name
    end
    return nil
end

-- Wireshark has no Lua API to mutate the live "Protobuf Search Paths" UAT.
-- Closest approach: resolve the .proto directory from config.xml and append
-- it to the personal-profile protobuf_search_paths UAT file when Dir is
-- available.  apply_preferences() is deliberately not called: it would
-- persist this run's preference overrides into the user's preferences.
-- The appended row reliably helps the *next* Wireshark/tshark session;
-- the same session may still
-- show UNKNOWN field names because the UAT is read before Lua init.
-- set_preference cannot set UAT rows (returns nil).  If Dir/write fails,
-- the header still dissects; for immediate field names use Preferences →
-- Protobuf or tshark -o 'uat:protobuf_search_paths:"DIR","TRUE"'.
local function ensure_protobuf_search_path(proto_dir)
    if not proto_dir or proto_dir == "" then
        return "skipped"
    end
    local dir = proto_dir:gsub("[/\\]+$", "")
    if dir == "" or dir == "." then
        return "skipped"
    end

    local uat_path = nil
    local ok_dir = pcall(function()
        if Dir and Dir.personal_config_path then
            uat_path = Dir.personal_config_path("protobuf_search_paths")
        end
    end)
    if not ok_dir or not uat_path or uat_path == "" then
        return "api_unavailable"
    end

    local existing = ""
    local rf = io.open(uat_path, "r")
    if rf then
        existing = rf:read("*a") or ""
        rf:close()
    end

    -- Rows are separated by \n, \r\n or a lone \r (old Mac).  Split on any
    -- of them so an existing row is recognised regardless of line endings.
    local already = false
    local normalized = existing:gsub("\r\n", "\n"):gsub("\r", "\n")
    for row in (normalized .. "\n"):gmatch("(.-)\n") do
        local path_field = row:match('^%s*"(.-)"') or row:match("^%s*([^,]+)")
        if path_field then
            path_field = path_field:gsub("[/\\]+$", "")
            if path_field == dir then
                already = true
                break
            end
        end
    end
    if already then
        return "already_present"
    end

    -- Create the personal configuration directory and any missing parents
    -- (a fresh profile may not have ~/.config or ~/.config/wireshark yet).
    -- Dir.make only creates one level, so create each level top-down.
    pcall(function()
        if Dir and Dir.make then
            local parent = uat_path:match("^(.*)[/\\][^/\\]+$")
            if parent and parent ~= "" then
                local prefix = ""
                local rest = parent
                if rest:sub(1, 1) == "/" then
                    prefix = "/"
                    rest = rest:sub(2)
                end
                for part in rest:gmatch("[^/\\]+") do
                    prefix = (prefix == "" or prefix == "/") and (prefix .. part)
                        or (prefix .. "/" .. part)
                    Dir.make(prefix)
                end
            end
        end
    end)

    local wf = io.open(uat_path, "a")
    if not wf then
        return "write_failed"
    end
    -- If the existing file does not end with a newline, start a new line so
    -- the appended row is not glued onto the previous row.
    local prefix = ""
    -- Only a trailing LF terminates the last row for our purposes.  A lone
    -- trailing CR still gets an LF after it, so the new row starts on its
    -- own line for readers that split on LF.
    if existing ~= "" and existing:sub(-1) ~= "\n" then
        prefix = "\n"
    end
    wf:write(prefix .. string.format('"%s","TRUE"\n', dir))
    wf:close()

    -- Do NOT call apply_preferences(): it writes the whole in-memory
    -- preference set (including this run's -o overrides) to the user's
    -- preferences file, and it does not make the Protobuf dissector pick up
    -- the new search path in the current session anyway.  The appended row
    -- takes effect on the next Wireshark/tshark start.
    return "registered"
end

local function dirname_of(path)
    if not path then return nil end
    local dir = path:match("^(.*[/\\])")
    if dir and dir ~= "" then
        return dir
    end
    return "./"
end

local function load_config()
    local pref_path = nil
    pcall(function()
        local p = evil_proto.prefs.config_path
        if type(p) == "string" then
            -- Trim whitespace
            p = p:gsub("^%s+", ""):gsub("%s+$", "")
            if p ~= "" then
                pref_path = p
            end
        end
    end)

    local path, content
    if pref_path then
        path = pref_path
        content = read_file(path)
        if not content then
            config_state = {
                status        = "not_found_explicit",
                error         = "config file not found: " .. path,
                path          = path,
                port          = nil,
                proto         = nil,
                proto_path    = nil,
                proto_dir     = nil,
                proto_search  = nil,
                proto_missing = false,
            }
            msg_map = evil_config.mappings_for(nil, config_state.status)
            return
        end
    else
        for _, candidate in ipairs(default_search_paths()) do
            local data = read_file(candidate)
            if data then
                path = candidate
                content = data
                break
            end
        end
        if not content then
            config_state = {
                status        = "not_found",
                error         = "config.xml not found; using built-in defaults",
                path          = nil,
                port          = nil,
                proto         = nil,
                proto_path    = nil,
                proto_dir     = nil,
                proto_search  = nil,
                proto_missing = false,
            }
            msg_map = evil_config.mappings_for(nil, config_state.status)
            return
        end
    end

    local parsed = evil_config.parse(content)
    if not parsed.ok then
        config_state = {
            status        = "parse_failed",
            error         = "failed to parse " .. path .. ": " .. (parsed.error or "invalid XML"),
            path          = path,
            port          = nil,
            proto         = nil,
            proto_path    = nil,
            proto_dir     = nil,
            proto_search  = nil,
            proto_missing = false,
        }
        msg_map = evil_config.mappings_for(parsed, config_state.status)
        return
    end

    msg_map = evil_config.mappings_for(parsed, "ok")

    local proto_missing = false
    local proto_path = nil
    local proto_dir = nil
    local proto_search = nil
    if parsed.proto then
        proto_path = resolve_proto_path(parsed.proto, path)
        if not proto_path then
            proto_missing = true
        else
            proto_dir = dirname_of(proto_path)
            proto_search = ensure_protobuf_search_path(proto_dir)
        end
    end

    local err = nil
    if proto_missing then
        err = "protobuf definition not found: " .. parsed.proto
    elseif proto_search == "write_failed" or proto_search == "api_unavailable" then
        -- Header dissection still works; field names may need a manual
        -- Protobuf search path.  Keep status ok but record the limitation.
        err = "protobuf file found at " .. tostring(proto_path)
            .. " but could not auto-register search path ("
            .. tostring(proto_search) .. ")"
    end

    config_state = {
        status        = proto_missing and "proto_missing" or "ok",
        error         = err,
        path          = path,
        port          = parsed.port,
        proto         = parsed.proto,
        proto_path    = proto_path,
        proto_dir     = proto_dir,
        proto_search  = proto_search,
        proto_missing = proto_missing,
    }
end

-- Get Wireshark built-in protobuf dissector
local pb_dissector = Dissector.get("protobuf")

-- Frame layout:
-- [4 bytes datasize (BE)][2 bytes packetid (BE)][body (datasize - 2 bytes)]
local FRAME_HDR_LEN = evil_framing.FRAME_HDR_LEN

local function tvb_reported_len(tvb)
    local ok, n = pcall(function()
        if tvb.reported_len then
            return tvb:reported_len()
        end
        if tvb.reported_length then
            return tvb:reported_length()
        end
        return tvb:len()
    end)
    if ok and type(n) == "number" then
        return n
    end
    return tvb:len()
end

local function expert_add(ti, ef, pi_group, pi_severity, text)
    if not ti then return end
    if ef and ti.add_proto_expert_info then
        local ok = pcall(function()
            ti:add_proto_expert_info(ef, text)
        end)
        if ok then return end
    end
    if ti.add_expert_info then
        pcall(function()
            ti:add_expert_info(pi_group, pi_severity, text)
        end)
    end
end

local function add_malformed(ti, text)
    ti:append_text(" [" .. text .. "]")
    expert_add(ti, ef_invalid_len, PI_MALFORMED, PI_ERROR, text)
end

local function add_truncated(ti, text)
    ti:append_text(" [" .. text .. "]")
    expert_add(ti, ef_truncated, PI_MALFORMED, PI_WARN, text)
end

local function mappings_ready()
    return config_state.status == "ok"
        or config_state.status == "proto_missing"
        or config_state.status == "not_found"
end

local function attach_config_feedback(ti)
    if not ti then
        return
    end
    if config_state.status == "ok" and not config_state.error then
        return
    end
    local text = config_state.error or config_state.status
    local item = ti:add(f_config_status, text)
    local severity = PI_WARN
    if config_state.status == "not_found_explicit" or config_state.status == "parse_failed" then
        severity = PI_ERROR
    end
    expert_add(item, ef_config, PI_PROTOCOL, severity, text)
end

local function add_packet_name(ti, tvb, offset, packid, msg_name)
    local name_item = ti:add(f_packetname, tvb(offset, 2), msg_name)
    if msg_name == "unknown" and mappings_ready() then
        expert_add(name_item, ef_unknown_id, PI_PROTOCOL, PI_WARN,
            string.format("Unknown packet ID %d (no mapping in config.xml)", packid))
    end
    return name_item
end

-- Snapshot / short-frame truncation: missing bytes will not arrive later.
-- Only display fields that are fully present (do not read a 4-byte length
-- or 2-byte packet-id from a shorter remainder).
local function show_truncated_pdu(tvb, pinfo, tree, offset, remaining)
    pinfo.cols.protocol = "myname"
    pinfo.cols.info = "Truncated PDU"
    local ti = tree:add(evil_proto, tvb(offset, remaining))
    attach_config_feedback(ti)
    if remaining >= evil_framing.LEN_FIELD_SIZE then
        ti:add(f_datasize, tvb(offset, 4))
        if remaining >= FRAME_HDR_LEN then
            local packid = tvb(offset + 4, 2):uint()
            local msg_name = msg_map[packid] or "unknown"
            ti:add(f_packetid, tvb(offset + 4, 2))
            add_packet_name(ti, tvb, offset + 4, packid, msg_name)
            local body_len = remaining - FRAME_HDR_LEN
            if body_len > 0 and pb_dissector and msg_name ~= "unknown" then
                local pb_tvb = tvb(offset + FRAME_HDR_LEN, body_len):tvb()
                pinfo.private["pb_msg_type"] = "message," .. msg_name
                pcall(function()
                    pb_dissector:call(pb_tvb, pinfo, ti)
                end)
            end
        end
    end
    add_truncated(ti, "Truncated PDU")
end

local function is_snaplen_truncated(tvb, available)
    return available < tvb_reported_len(tvb)
end

-- Per-message dissect routine (full, validated PDU)
local function dissect_message(tvb, pinfo, tree)
    local total_len = tvb:len()
    if total_len < FRAME_HDR_LEN then return 0 end

    pinfo.cols.protocol = "myname"

    local datasize = tvb(0, 4):uint()
    local packid = tvb(4, 2):uint()
    local msg_name = msg_map[packid] or "unknown"

    pinfo.cols.info = string.format("PacketId=%d (%s)", packid, msg_name)

    local ti = tree:add(evil_proto, tvb(0, total_len))
    attach_config_feedback(ti)
    ti:add(f_datasize, tvb(0, 4))
    ti:add(f_packetid, tvb(4, 2))
    add_packet_name(ti, tvb, 4, packid, msg_name)

    -- Delegate Protobuf body to Wireshark built-in protobuf dissector
    local body_len = total_len - FRAME_HDR_LEN
    if body_len > 0 and pb_dissector and msg_name ~= "unknown" then
        local pb_tvb = tvb(FRAME_HDR_LEN, body_len):tvb()
        -- Wireshark 2.6+ / 3.x / 4.x passes message type via pinfo.private["pb_msg_type"]
        pinfo.private["pb_msg_type"] = "message," .. msg_name
        pcall(function()
            pb_dissector:call(pb_tvb, pinfo, ti)
        end)
    end

    return total_len
end

-- Main dissector with TCP desegmentation (reassembly) support
function evil_proto.dissector(tvb, pinfo, tree)
    local offset = 0
    local available = tvb:len()

    while offset < available do
        local remaining = available - offset

        -- Need at least 4 bytes to read the length field.
        -- If this tvbuff was already cut short by snapshot length, the
        -- missing bytes will not arrive later -- do not desegment.
        if remaining < evil_framing.LEN_FIELD_SIZE then
            if is_snaplen_truncated(tvb, available) then
                show_truncated_pdu(tvb, pinfo, tree, offset, remaining)
                return
            end
            pinfo.desegment_offset = offset
            pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
            return
        end

        local datasize = tvb(offset, 4):uint()
        local decision = evil_framing.decide(remaining, datasize)

        if decision.status == "malformed" then
            -- Do not desegment and do not parse further PDUs: framing is lost.
            pinfo.cols.protocol = "myname"
            pinfo.cols.info = "Invalid data size " .. tostring(datasize)
            local ti = tree:add(evil_proto, tvb(offset, remaining))
            attach_config_feedback(ti)
            ti:add(f_datasize, tvb(offset, 4))
            add_malformed(ti, decision.reason)
            return
        end

        if decision.status == "need_more" then
            -- If this tvbuff was already cut short by snapshot length (or a
            -- short frame), the missing bytes will not arrive in a later
            -- segment. Show a truncated PDU instead of requesting reassembly.
            if is_snaplen_truncated(tvb, available) then
                show_truncated_pdu(tvb, pinfo, tree, offset, remaining)
                return
            end

            pinfo.desegment_offset = offset
            if decision.need and decision.need > 0 then
                pinfo.desegment_len = decision.need
            else
                pinfo.desegment_len = DESEGMENT_ONE_MORE_SEGMENT
            end
            return
        end

        local pdu_tvb = tvb(offset, decision.pdu_len):tvb()
        dissect_message(pdu_tvb, pinfo, tree)

        offset = offset + decision.pdu_len
    end
end

-- Register protocol to TCP port
local current_port = nil
local tcp_table = DissectorTable.get("tcp.port")

-- Port selection policy (pure, no Wireshark API; unit-tested by
-- lua/test_port_pref.lua).
--
-- Preference names:
--   myname.tcp.port  primary, shared with the C++ plugin, default 0
--   myname.port      legacy Lua name, default 0 (its old default was 12345)
--
-- Order:
--   1. myname.tcp.port > 0                       -> explicit override
--   2. legacy myname.port > 0 and != 12345       -> explicit override
--   3. port from config.xml
--   4. legacy myname.port == 12345               -> 12345
--   5. otherwise 0 (register nothing)
--
-- Step 2/4 keep the old Lua behaviour: the old code used config.xml's port
-- whenever myname.port still held its default 12345, so an old preferences
-- file that saved "myname.port: 12345" must not start overriding config.xml.
-- A user who really wants 12345 over a different config.xml port can set
-- myname.tcp.port = 12345.
local EVIL_LEGACY_DEFAULT_PORT = 12345

local function evil_choose_port(tcp_pref, legacy_pref, config_port)
    tcp_pref = tcp_pref or 0
    legacy_pref = legacy_pref or 0
    if tcp_pref > 0 then
        return tcp_pref
    end
    if legacy_pref > 0 and legacy_pref ~= EVIL_LEGACY_DEFAULT_PORT then
        return legacy_pref
    end
    if config_port and config_port > 0 then
        return config_port
    end
    if legacy_pref == EVIL_LEGACY_DEFAULT_PORT then
        return legacy_pref
    end
    return 0
end

evil_port_pref = {
    LEGACY_DEFAULT_PORT = EVIL_LEGACY_DEFAULT_PORT,
    choose = evil_choose_port,
}

local function read_port_preference()
    local tcp_port = default_port
    local legacy_port = default_port
    pcall(function()
        tcp_port = evil_proto.prefs["tcp.port"] or default_port
    end)
    pcall(function()
        legacy_port = evil_proto.prefs.port or default_port
    end)
    return tcp_port, legacy_port
end

function evil_proto.init()
    -- Re-read config.xml on every init: plugin load, preference apply,
    -- and Lua reload (Ctrl+Shift+L).
    load_config()

    local tcp_pref, legacy_pref = read_port_preference()
    local use_port = evil_choose_port(tcp_pref, legacy_pref, config_state.port)

    if current_port and current_port ~= use_port then
        tcp_table:remove(current_port, evil_proto)
    end
    current_port = use_port
    if current_port and current_port > 0 then
        tcp_table:add(current_port, evil_proto)
    end
end
