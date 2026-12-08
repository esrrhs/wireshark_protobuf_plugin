#!/usr/bin/env bash
# Shared Linux CI steps: Lua unit tests, libecho CTest, plugin build,
# tshark E2E, and Lua-vs-C++ same-pcap comparison.
#
# Expected to run from the repository root after cmake, g++, lua, protobuf,
# tshark, and wireshark-dev have been installed.  Works as root (container)
# or as an unprivileged user with sudo (GitHub-hosted Ubuntu runners).
#
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ "$(id -u)" -eq 0 ]]; then
  SUDO=""
else
  SUDO="sudo"
fi

find_lua() {
  local c
  for c in lua lua5.4 lua5.3 lua5.2 lua5.1; do
    if command -v "$c" >/dev/null 2>&1; then
      echo "$c"
      return 0
    fi
  done
  return 1
}

echo "=== Lua unit tests ==="
LUA_BIN="$(find_lua)"
echo "Using Lua interpreter: $LUA_BIN ($("$LUA_BIN" -v 2>&1 | head -n 1))"
"$LUA_BIN" lua/test_pdu_framing.lua
"$LUA_BIN" lua/test_config.lua
"$LUA_BIN" lua/test_port_pref.lua

echo "=== libecho build + CTest ==="
cmake -S libecho -B libecho/build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build libecho/build --config Release
ctest --test-dir libecho/build --output-on-failure

echo "=== Prepare test inputs ==="
mkdir -p run_test
cp -f libecho/test/test.proto libecho/test/config.xml run_test/
python3 test/make_test_pcap.py --out-dir run_test
# Invalid XML used by the bad-config comparison / E2E case
cat > run_test/bad_config.xml << 'XML'
this is not xml <<<
XML

echo "=== Build C/C++ dissector plugin ==="
mkdir -p build_evil
WS_CFLAGS="$(pkg-config --cflags wireshark)"
WS_VER="$(pkg-config --modversion wireshark || true)"
echo "Wireshark ${WS_VER:-unknown}  uid=$(id -u) user=$(id -un) home=${HOME:-}"
echo "CFLAGS: $WS_CFLAGS"

COMMON_FLAGS="-fPIC -Wall -DPLUGIN_VERSION=\"1.0.0\" -DHAVE_PLUGINS=1 $WS_CFLAGS -Ievil -Ilibecho/libecho"
# shellcheck disable=SC2086
gcc -c $COMMON_FLAGS evil/packet-evil.c -o build_evil/packet-evil.o
# shellcheck disable=SC2086
gcc -c $COMMON_FLAGS evil/plugin.c -o build_evil/plugin.o
g++ -shared -fPIC \
  -Wl,--no-as-needed \
  build_evil/packet-evil.o build_evil/plugin.o \
  libecho/build/libecho.a \
  -lwireshark -lwsutil -lprotobuf -lstdc++ \
  -o build_evil/evil.so

echo "=== Exported plugin symbols ==="
nm -D --defined-only build_evil/evil.so | grep -E 'plugin_(version|want_|register|describe)' || true
echo "=== NEEDED ==="
objdump -p build_evil/evil.so | awk '/NEEDED/{print}'

GLOB_PLUGINS="$(tshark -G folders | awk -F'\t' '/^Global Plugins:/{print $2; exit}')"
echo "Global Plugins: $GLOB_PLUGINS"
if [[ -z "$GLOB_PLUGINS" ]]; then
  echo "failed to resolve Global Plugins directory from tshark -G folders" >&2
  tshark -G folders >&2 || true
  exit 1
fi

DEST="${GLOB_PLUGINS}/epan"
$SUDO mkdir -p "$DEST"

install_cpp() {
  $SUDO cp -f "$ROOT/build_evil/evil.so" "$DEST/"
  $SUDO chmod 755 "$DEST/evil.so"
}

uninstall_cpp() {
  $SUDO rm -f "$DEST/evil.so"
}

# Stage inputs under /tmp so tshark can always read them (workspace
# paths have shown EACCES on some GitHub runner images) and so libecho
# can also find config.xml via cwd-relative lookup if the pref is unset.
E2E_DIR=/tmp/ws_evil_e2e
rm -rf "$E2E_DIR"
mkdir -p "$E2E_DIR"
cp -f run_test/test.pcap run_test/unknown_id.pcap \
      run_test/split.pcap run_test/sticky.pcap run_test/bad_length.pcap \
      run_test/config.xml run_test/test.proto run_test/bad_config.xml \
      "$E2E_DIR/"
cp -f lua/packet-evil.lua "$E2E_DIR/"
chmod -R a+rX "$E2E_DIR"

echo "=== Install plugin and list tshark plugins ==="
install_cpp
tshark -G plugins 2>/tmp/ws-plugins.err | tee /tmp/ws-plugins.txt
if [[ -s /tmp/ws-plugins.err ]]; then
  echo "tshark stderr:" >&2
  cat /tmp/ws-plugins.err >&2
fi
grep -F evil.so /tmp/ws-plugins.txt
uninstall_cpp

echo "=== E2E: C/C++ plugin happy path ==="
install_cpp
(
  cd "$E2E_DIR"
  output="$(tshark -o "myname.config_path:$E2E_DIR/config.xml" \
                   -o "myname.tcp.port:12345" \
                   -r "$E2E_DIR/test.pcap" \
                   -Y 'myname.packetname == "testpkg.LoginRequest"' \
                   -T fields -e myname.packetid -e myname.packetname \
                   2>/tmp/ws-e2e-cpp.err || true)"
  if [[ -s /tmp/ws-e2e-cpp.err ]]; then
    echo "e2e cpp stderr:" >&2
    cat /tmp/ws-e2e-cpp.err >&2
  fi
  echo "C++ Plugin Output: $output"
  echo "$output" | grep -F "testpkg.LoginRequest"
)
uninstall_cpp

echo "=== E2E: Lua plugin happy path ==="
(
  cd "$E2E_DIR"
  output="$(tshark -X "lua_script:$E2E_DIR/packet-evil.lua" \
                   -o "myname.config_path:$E2E_DIR/config.xml" \
                   -o "myname.tcp.port:12345" \
                   -r "$E2E_DIR/test.pcap" \
                   -Y 'myname.packetname == "testpkg.LoginRequest"' \
                   -T fields -e myname.packetid -e myname.packetname \
                   2>/tmp/ws-e2e-lua.err || true)"
  if [[ -s /tmp/ws-e2e-lua.err ]]; then
    echo "e2e lua stderr:" >&2
    cat /tmp/ws-e2e-lua.err >&2
  fi
  echo "Lua Plugin Output: $output"
  echo "$output" | grep -F "testpkg.LoginRequest"
)

echo "=== E2E: Lua TCP split reassembly smoke ==="
(
  cd "$E2E_DIR"
  output="$(tshark -X "lua_script:$E2E_DIR/packet-evil.lua" \
                   -o "myname.config_path:$E2E_DIR/config.xml" \
                   -o "myname.tcp.port:12345" \
                   -r "$E2E_DIR/split.pcap" \
                   -T fields -e myname.packetname \
                   2>/tmp/ws-e2e-lua-split.err || true)"
  if [[ -s /tmp/ws-e2e-lua-split.err ]]; then
    echo "e2e lua split stderr:" >&2
    cat /tmp/ws-e2e-lua-split.err >&2
  fi
  echo "Lua split Output: $output"
  echo "$output" | grep -F "testpkg.LoginRequest"
)

echo "=== E2E: Lua vs C++ comparison self-test ==="
python3 test/compare_lua_cpp.py --self-test

echo "=== E2E: Lua vs C++ same-pcap comparison ==="
# $SUDO is empty when running as root (container) and "sudo" otherwise.
python3 test/compare_lua_cpp.py \
  --pcap-dir "$E2E_DIR" \
  --lua-script "$E2E_DIR/packet-evil.lua" \
  --config-dir "$E2E_DIR" \
  --bad-config "$E2E_DIR/bad_config.xml" \
  --install-cpp "$SUDO cp -f '$ROOT/build_evil/evil.so' '$DEST/evil.so' && $SUDO chmod 755 '$DEST/evil.so'" \
  --uninstall-cpp "$SUDO rm -f '$DEST/evil.so'"

# Make sure we leave the runner without evil.so installed.
uninstall_cpp || true
rm -rf "$E2E_DIR"

echo "=== All Linux CI steps PASSED (Wireshark ${WS_VER:-unknown}) ==="
