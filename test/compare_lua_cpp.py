#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare Lua and C/C++ myname dissectors on the same pcap.

Both implementations are expected to agree on the shared header fields:

    myname.datasize, myname.packetid, myname.packetname

Documented differences (asserted, not treated as failures):

  * The C++ plugin renders the protobuf body as one or more myname.body
    strings (protobuf TextFormat via libecho).  The Lua plugin has no
    myname.body field; it delegates the payload to Wireshark's built-in
    protobuf dissector (protobuf.* fields) when the message type is known.
  * The Lua protocol long name is "MyName Protocol (Lua)"; the C++ long
    name is "MyName Protocol".  The filter name is "myname" for both.

The test fails if the shared header fields diverge, if the happy-path
C++ body is missing the expected LoginRequest values, or if an unknown
packet-id is not reported as "unknown" on both sides.

Also compares TCP reassembly cases on the same stream (continuous seq):
split PDU across two segments, two PDUs in one segment (sticky), and an
illegal length field.  Both dissectors must agree on the shared headers
and surface invalid-length on the bad-length pcap.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys


FIELDS = ["frame.number", "myname.datasize", "myname.packetid", "myname.packetname"]


class CompareError(Exception):
    pass


def run(cmd, cwd=None, env=None):
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc


def parse_field_lines(text: str):
    rows = []
    for raw in text.splitlines():
        line = raw.strip("\r")
        if not line.strip():
            continue
        parts = line.split("\t")
        # tshark may emit trailing tabs; pad to expected width
        while len(parts) < len(FIELDS):
            parts.append("")
        row = dict(zip(FIELDS, parts[: len(FIELDS)]))
        rows.append(row)
    return rows


def tshark_fields(tshark, extra_args, pcap, field_names, cwd):
    cmd = [tshark, "-r", pcap, "-T", "fields"] + list(extra_args)
    for f in field_names:
        cmd.extend(["-e", f])
    return run(cmd, cwd=cwd)


def tshark_verbose(tshark, extra_args, pcap, cwd):
    cmd = [tshark, "-r", pcap, "-V"] + extra_args
    return run(cmd, cwd=cwd)


def format_rows(rows):
    # Join by FIELDS keys.  Do not use str.format(**row) with dotted names
    # such as "frame.number": format() treats the part before the dot as the
    # field name, which raised KeyError: 'frame' in CI.
    lines = []
    for row in rows:
        lines.append("\t".join(row.get(name, "") for name in FIELDS))
    return "\n".join(lines)


def compare_header_rows(label, lua_rows, cpp_rows):
    if len(lua_rows) != len(cpp_rows):
        raise CompareError(
            "%s: packet count differs: lua=%d cpp=%d\n  lua:\n%s\n  cpp:\n%s"
            % (
                label,
                len(lua_rows),
                len(cpp_rows),
                format_rows(lua_rows),
                format_rows(cpp_rows),
            )
        )
    if not lua_rows:
        raise CompareError("%s: no packets dissected on either side" % label)
    for i, (lua, cpp) in enumerate(zip(lua_rows, cpp_rows)):
        for key in ("myname.datasize", "myname.packetid", "myname.packetname"):
            if lua.get(key, "") != cpp.get(key, ""):
                raise CompareError(
                    "%s: %s differs on packet %s: lua=%r cpp=%r"
                    % (label, key, lua.get("frame.number", i + 1), lua.get(key), cpp.get(key))
                )


def require_contains(haystack, needle, label):
    if needle not in haystack:
        raise CompareError("%s: expected to find %r" % (label, needle))


def assert_known_body_difference(lua_v, cpp_v, label):
    """C++ must expose myname.body; Lua must not."""
    if "myname.body" not in cpp_v and "Body:" not in cpp_v:
        # -V prints "Body: ..." and the filter name may appear as "myname.body"
        raise CompareError(
            "%s: C++ verbose output is missing the myname.body / Body tree "
            "(this is a required C++-only field)" % label
        )
    # Lua verbose output should not register a myname.body field.
    # Match a field filter occurrence, not the English word "body".
    lua_has_field = (
        "myname.body" in lua_v or "\n    Body:" in lua_v or "\n        Body:" in lua_v
    )
    if lua_has_field:
        raise CompareError(
            "%s: Lua verbose output unexpectedly contains myname.body; "
            "the Lua dissector is supposed to delegate to protobuf.* instead"
            % label
        )


def run_shell(cmd, label):
    if not cmd:
        return
    proc = subprocess.run(cmd, shell=True)
    if proc.returncode != 0:
        raise CompareError("%s command failed (rc=%d): %s" % (label, proc.returncode, cmd))


def with_cpp_plugin(install_cmd, uninstall_cmd, fn):
    """Run fn() with the C++ plugin loaded, then remove it again."""
    run_shell(install_cmd, "install-cpp")
    try:
        return fn()
    finally:
        run_shell(uninstall_cmd, "uninstall-cpp")


def run_case(name, tshark, pcap, lua_args, cpp_args, cwd, expect_name, expect_id=None,
             install_cpp=None, uninstall_cpp=None):
    print("=== case: %s ===" % name)

    def _cpp():
        return (
            tshark_fields(tshark, cpp_args, pcap, FIELDS, cwd),
            tshark_verbose(tshark, cpp_args, pcap, cwd),
        )

    if install_cpp or uninstall_cpp:
        cpp_f, cpp_v_proc = with_cpp_plugin(install_cpp, uninstall_cpp, _cpp)
    else:
        cpp_f, cpp_v_proc = _cpp()

    lua_f = tshark_fields(tshark, lua_args, pcap, FIELDS, cwd)
    lua_v_proc = tshark_verbose(tshark, lua_args, pcap, cwd)
    if lua_f.returncode != 0:
        raise CompareError(
            "%s: lua tshark failed (rc=%d)\n%s\n%s"
            % (name, lua_f.returncode, lua_f.stdout, lua_f.stderr)
        )
    if cpp_f.returncode != 0:
        raise CompareError(
            "%s: cpp tshark failed (rc=%d)\n%s\n%s"
            % (name, cpp_f.returncode, cpp_f.stdout, cpp_f.stderr)
        )

    lua_rows = parse_field_lines(lua_f.stdout)
    cpp_rows = parse_field_lines(cpp_f.stdout)
    print("Lua fields:\n%s" % (format_rows(lua_rows) or "(empty)"))
    print("C++ fields:\n%s" % (format_rows(cpp_rows) or "(empty)"))
    if lua_f.stderr.strip():
        print("Lua stderr:\n%s" % lua_f.stderr.strip())
    if cpp_f.stderr.strip():
        print("C++ stderr:\n%s" % cpp_f.stderr.strip())

    compare_header_rows(name, lua_rows, cpp_rows)
    for row in lua_rows + cpp_rows:
        if row.get("myname.packetname") != expect_name:
            raise CompareError(
                "%s: expected packetname=%r, got %r"
                % (name, expect_name, row.get("myname.packetname"))
            )
        if expect_id is not None and row.get("myname.packetid") != str(expect_id):
            raise CompareError(
                "%s: expected packetid=%s, got %r"
                % (name, expect_id, row.get("myname.packetid"))
            )

    if lua_v_proc.returncode != 0:
        raise CompareError(
            "%s: lua tshark -V failed (rc=%d)\n%s" % (name, lua_v_proc.returncode, lua_v_proc.stderr)
        )
    if cpp_v_proc.returncode != 0:
        raise CompareError(
            "%s: cpp tshark -V failed (rc=%d)\n%s" % (name, cpp_v_proc.returncode, cpp_v_proc.stderr)
        )

    return lua_rows, cpp_rows, lua_v_proc.stdout, cpp_v_proc.stdout, lua_v_proc.stderr, cpp_v_proc.stderr


def self_test() -> int:
    """Pure-Python checks for parse/format (no tshark required)."""
    sample = "1\t12\t1001\ttestpkg.LoginRequest\n"
    rows = parse_field_lines(sample)
    expected = {
        "frame.number": "1",
        "myname.datasize": "12",
        "myname.packetid": "1001",
        "myname.packetname": "testpkg.LoginRequest",
    }
    if rows != [expected]:
        print("[FAIL] parse_field_lines: got %r" % rows, file=sys.stderr)
        return 1
    formatted = format_rows(rows)
    if formatted != "1\t12\t1001\ttestpkg.LoginRequest":
        print("[FAIL] format_rows: got %r" % formatted, file=sys.stderr)
        return 1
    compare_header_rows("self", rows, [dict(expected)])
    try:
        compare_header_rows(
            "self", rows, [dict(expected, **{"myname.packetid": "0"})]
        )
    except CompareError:
        pass
    else:
        print("[FAIL] compare_header_rows did not detect a field mismatch", file=sys.stderr)
        return 1
    print("[PASS] compare_lua_cpp self-test")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in argv:
        return self_test()

    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--tshark", default=shutil.which("tshark") or "tshark")
    parser.add_argument(
        "--pcap-dir",
        required=True,
        help="directory with test.pcap, unknown_id.pcap, split.pcap, sticky.pcap, bad_length.pcap",
    )
    parser.add_argument("--lua-script", required=True, help="path to packet-evil.lua")
    parser.add_argument(
        "--config-dir",
        required=True,
        help="directory containing a valid config.xml and test.proto (used as cwd and as myname.config_path)",
    )
    parser.add_argument(
        "--bad-config",
        default=None,
        help="optional path to an invalid config.xml for the bad-config case",
    )
    parser.add_argument("--port", default="12345", help="TCP port preference override")
    parser.add_argument(
        "--install-cpp",
        default=None,
        help="shell command that installs evil.so before each C++ tshark run",
    )
    parser.add_argument(
        "--uninstall-cpp",
        default=None,
        help="shell command that removes evil.so after each C++ tshark run "
        "(required so the Lua run does not also load the C++ plugin)",
    )
    args = parser.parse_args(argv)

    pcap_dir = os.path.abspath(args.pcap_dir)
    config_dir = os.path.abspath(args.config_dir)
    lua_script = os.path.abspath(args.lua_script)
    happy = os.path.join(pcap_dir, "test.pcap")
    unknown = os.path.join(pcap_dir, "unknown_id.pcap")
    split = os.path.join(pcap_dir, "split.pcap")
    sticky = os.path.join(pcap_dir, "sticky.pcap")
    bad_length = os.path.join(pcap_dir, "bad_length.pcap")
    config_xml = os.path.join(config_dir, "config.xml")

    for path in (happy, unknown, split, sticky, bad_length, lua_script, config_xml):
        if not os.path.isfile(path):
            print("missing required file:", path, file=sys.stderr)
            return 2

    # Both plugins now share myname.tcp.port (default 0 = config.xml).
    # Lua still accepts legacy myname.port; CI uses the unified name.
    lua_base = [
        "-X",
        "lua_script:" + lua_script,
        "-o",
        "myname.config_path:" + config_xml,
        "-o",
        "myname.tcp.port:" + args.port,
    ]
    cpp_base = [
        "-o",
        "myname.config_path:" + config_xml,
        "-o",
        "myname.tcp.port:" + args.port,
    ]

    try:
        case_kw = dict(install_cpp=args.install_cpp, uninstall_cpp=args.uninstall_cpp)
        _, _, lua_v, cpp_v, _, _ = run_case(
            "happy",
            args.tshark,
            happy,
            lua_base,
            cpp_base,
            config_dir,
            expect_name="testpkg.LoginRequest",
            expect_id=1001,
            **case_kw,
        )
        assert_known_body_difference(lua_v, cpp_v, "happy")
        for token in ("alice", "secret123", "42"):
            require_contains(cpp_v, token, "happy C++ body")
        print("[PASS] happy: header fields match; C++ body has LoginRequest values")
        print("[PASS] happy: documented body-presentation difference holds")

        _, _, lua_uv, cpp_uv, _, _ = run_case(
            "unknown_id",
            args.tshark,
            unknown,
            lua_base,
            cpp_base,
            config_dir,
            expect_name="unknown",
            expect_id=9999,
            **case_kw,
        )
        for label, text in (("Lua", lua_uv), ("C++", cpp_uv)):
            if "Unknown packet ID" not in text and "unknown_id" not in text:
                raise CompareError(
                    "unknown_id: %s verbose output does not mention an unknown packet ID"
                    % label
                )
        print("[PASS] unknown_id: both sides report packetname=unknown with expert info")

        def non_empty_name_rows(rows):
            return [r for r in rows if (r.get("myname.packetname") or "").strip()]

        def run_framing_case(name, pcap, require_invalid_length=False, expect_pdu_count=1):
            print("=== case: %s ===" % name)

            def _cpp():
                return (
                    tshark_fields(args.tshark, cpp_base, pcap, FIELDS, config_dir),
                    tshark_verbose(args.tshark, cpp_base, pcap, config_dir),
                )

            if args.install_cpp or args.uninstall_cpp:
                cpp_f, cpp_v_proc = with_cpp_plugin(
                    args.install_cpp, args.uninstall_cpp, _cpp
                )
            else:
                cpp_f, cpp_v_proc = _cpp()
            lua_f = tshark_fields(args.tshark, lua_base, pcap, FIELDS, config_dir)
            lua_v_proc = tshark_verbose(args.tshark, lua_base, pcap, config_dir)
            if lua_f.returncode != 0:
                raise CompareError(
                    "%s: lua tshark failed (rc=%d)\n%s\n%s"
                    % (name, lua_f.returncode, lua_f.stdout, lua_f.stderr)
                )
            if cpp_f.returncode != 0:
                raise CompareError(
                    "%s: cpp tshark failed (rc=%d)\n%s\n%s"
                    % (name, cpp_f.returncode, cpp_f.stdout, cpp_f.stderr)
                )
            lua_rows = parse_field_lines(lua_f.stdout)
            cpp_rows = parse_field_lines(cpp_f.stdout)
            print("Lua fields:\n%s" % (format_rows(lua_rows) or "(empty)"))
            print("C++ fields:\n%s" % (format_rows(cpp_rows) or "(empty)"))
            if lua_f.stderr.strip():
                print("Lua stderr:\n%s" % lua_f.stderr.strip())
            if cpp_f.stderr.strip():
                print("C++ stderr:\n%s" % cpp_f.stderr.strip())

            if require_invalid_length:
                # Both sides should expose datasize and invalid-length expert;
                # packetname/packetid stay empty (no body parse).
                if len(lua_rows) != len(cpp_rows) or not lua_rows:
                    raise CompareError(
                        "%s: packet count differs or empty: lua=%d cpp=%d"
                        % (name, len(lua_rows), len(cpp_rows))
                    )
                for i, (lua, cpp) in enumerate(zip(lua_rows, cpp_rows)):
                    if lua.get("myname.datasize") != cpp.get("myname.datasize"):
                        raise CompareError(
                            "%s: datasize differs on packet %s: lua=%r cpp=%r"
                            % (
                                name,
                                lua.get("frame.number", i + 1),
                                lua.get("myname.datasize"),
                                cpp.get("myname.datasize"),
                            )
                        )
                for label, verbose in (("Lua", lua_v_proc.stdout), ("C++", cpp_v_proc.stdout)):
                    ok = (
                        "invalid_length" in verbose
                        or "Invalid data size" in verbose
                        or "data size smaller" in verbose
                        or "data size exceeds" in verbose
                    )
                    if not ok:
                        raise CompareError(
                            "%s: %s verbose output missing invalid-length expert\n%s"
                            % (name, label, verbose)
                        )
                print("[PASS] %s: datasize matches; both sides flag invalid length" % name)
                return

            def count_pdu_names(rows):
                """tshark -T fields joins multiple PDUs in one frame with commas."""
                names = []
                for r in rows:
                    raw = (r.get("myname.packetname") or "").strip()
                    if not raw:
                        continue
                    names.extend([n for n in raw.split(",") if n])
                return names

            lua_names = count_pdu_names(lua_rows)
            cpp_names = count_pdu_names(cpp_rows)
            if len(lua_names) != expect_pdu_count or len(cpp_names) != expect_pdu_count:
                raise CompareError(
                    "%s: expected %d dissected PDU(s), got lua=%d cpp=%d\n  lua: %s\n  cpp: %s"
                    % (
                        name,
                        expect_pdu_count,
                        len(lua_names),
                        len(cpp_names),
                        format_rows(lua_rows),
                        format_rows(cpp_rows),
                    )
                )
            if lua_names != cpp_names:
                raise CompareError(
                    "%s: packetname list differs: lua=%r cpp=%r"
                    % (name, lua_names, cpp_names)
                )
            for n in lua_names:
                if n != "testpkg.LoginRequest":
                    raise CompareError(
                        "%s: expected LoginRequest, got %r" % (name, n)
                    )

            # Also require matching datasize/packetid field strings on
            # PDU-bearing rows (comma-joined when sticky).
            lua_hit = non_empty_name_rows(lua_rows)
            cpp_hit = non_empty_name_rows(cpp_rows)
            if len(lua_hit) != len(cpp_hit):
                raise CompareError(
                    "%s: PDU-bearing row count differs: lua=%d cpp=%d"
                    % (name, len(lua_hit), len(cpp_hit))
                )
            for i, (lua, cpp) in enumerate(zip(lua_hit, cpp_hit)):
                for key in ("myname.datasize", "myname.packetid", "myname.packetname"):
                    if lua.get(key, "") != cpp.get(key, ""):
                        raise CompareError(
                            "%s: %s differs on PDU row %d: lua=%r cpp=%r"
                            % (name, key, i + 1, lua.get(key), cpp.get(key))
                        )
            print(
                "[PASS] %s: Lua and C++ agree on %d reassembled/coalesced PDU(s)"
                % (name, expect_pdu_count)
            )

        run_framing_case("split", split, expect_pdu_count=1)
        run_framing_case("sticky", sticky, expect_pdu_count=2)
        run_framing_case("bad_length", bad_length, require_invalid_length=True)

        if args.bad_config:
            bad = os.path.abspath(args.bad_config)
            if not os.path.isfile(bad):
                raise CompareError("bad-config file not found: " + bad)
            lua_bad = [
                "-X",
                "lua_script:" + lua_script,
                "-o",
                "myname.config_path:" + bad,
                "-o",
                "myname.tcp.port:" + args.port,
            ]
            cpp_bad = [
                "-o",
                "myname.config_path:" + bad,
                "-o",
                "myname.tcp.port:" + args.port,
            ]
            # Bind the port via the preference so the packet is still
            # dissected when config.xml cannot supply a port.
            lua_rows, cpp_rows, lua_bv, cpp_bv, lua_be, cpp_be = run_case(
                "bad_config",
                args.tshark,
                happy,
                lua_bad,
                cpp_bad,
                config_dir,
                expect_name="unknown",
                **case_kw,
            )
            for label, text, err in (
                ("Lua", lua_bv + "\n" + lua_be, lua_be),
                ("C++", cpp_bv + "\n" + cpp_be, cpp_be),
            ):
                combined = text
                if (
                    "failed to parse" not in combined
                    and "config_error" not in combined
                    and "Config Status" not in combined
                    and "configuration error" not in combined.lower()
                    and "Configuration error" not in combined
                ):
                    raise CompareError(
                        "bad_config: %s output does not show a visible config error\n%s"
                        % (label, combined)
                    )
            print("[PASS] bad_config: both sides surface a visible config parse error")
            # Also a documented difference: with a broken config, Lua does
            # not fall back to defaults when the path was given explicitly.
            if any(r.get("myname.packetname") == "testpkg.LoginRequest" for r in lua_rows + cpp_rows):
                raise CompareError(
                    "bad_config: a broken explicit config must not keep the LoginRequest mapping"
                )
            print("[PASS] bad_config: explicit bad path does not keep stale mappings")

    except CompareError as exc:
        print("[FAIL]", exc, file=sys.stderr)
        return 1

    print("=== Lua vs C++ comparison PASSED ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
