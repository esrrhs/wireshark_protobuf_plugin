# wireshark-protobuf-plugin

**English** | [中文](README_zh.md)

A **Wireshark dissector plugin** that decodes custom TCP streams carrying
[Protocol Buffers (protobuf)](https://protobuf.dev/) messages at runtime –
no code generation required.

Two implementations are provided:
1. **Lua Plugin (`lua/packet-evil.lua`)**: Lightweight, cross-platform (Windows/Linux/macOS), zero compilation required, supports hot-reloading (`Ctrl+Shift+L`). Recommended for most users.
2. **C/C++ Binary Plugin (`evil/` + `libecho/`)**: High performance, native Protobuf dynamic reflection, ideal for heavy traffic or custom packet processing.

The **Lua plugin** targets **Wireshark 2.6 / 3.x / 4.x** on Linux, Windows, and macOS.
The **C/C++ plugin** is built and tested against **Wireshark 3.6 and 4.x**.
Wireshark 2.6 is still accepted by the Lua implementation, but it is not
exercised in CI and the C plugin is not built against 2.6 headers (see
[Compatibility](#compatibility)).

---

## How it works

```
TCP packet
  ┌─────────────────────────────────────────────────┐
  │ 4 bytes │  2 bytes  │  N bytes                  │
  │ datasize│ packet-id │  protobuf body (N = datasize-2) │
  └─────────────────────────────────────────────────┘
```

1. The plugin reads `config.xml` (or preference settings) to obtain the TCP **port**, the `.proto` filename, and the **packet-id → message-name** mapping.
2. At capture time:
   - **Lua plugin**: Parses the 6-byte header and passes the remaining Protobuf payload to Wireshark's built-in Protobuf dissector with the corresponding message name.
   - **C++ plugin**: Dynamically parses `.proto` using Google Protobuf reflection (`Importer` + `DynamicMessageFactory`) and deserializes every field into the tree.
3. Every field is rendered hierarchically in the Wireshark packet tree and is fully filterable.

A single PDU is capped at 16 MiB. Length fields that are too small to hold the packet-id, that would overflow a 32-bit total, or that exceed this cap are treated as malformed: the dissector does not request unbounded TCP reassembly and does not try to resynchronize later bytes in the same buffer as a new frame.

---

## Repository layout

```
wireshark_protobuf_plugin/
├── lua/                    Lua dissector plugin (Zero compilation)
│   ├── packet-evil.lua       Single-file Lua dissector with TCP desegmentation
│   ├── test_pdu_framing.lua  Pure-Lua framing tests (no Wireshark required)
│   ├── test_config.lua       Pure-Lua config.xml parser / reload tests
│   └── test_port_pref.lua    Pure-Lua TCP port preference policy tests
├── evil/                   Wireshark dissector plugin (C binary)
│   ├── packet-evil.c       Dissector – main dissection logic
│   ├── evil_framing.h      PDU length policy (min / max / overflow)
│   ├── plugin.c            Wireshark plugin entry points
│   ├── packet-evil.h
│   ├── moduleinfo.h
│   └── CMakeLists.txt      (integrated into Wireshark source tree)
├── libecho/                C++ helper library for C plugin
│   ├── CMakeLists.txt      (standalone build with CTest)
│   ├── libecho/
│   │   ├── libecho.h       C API exposed to the dissector
│   │   ├── libecho.cpp     Protobuf reflection + XML config loader
│   │   ├── config.h        XML config class
│   │   ├── tinyxml.*       Embedded TinyXML parser
│   │   └── tinystr.*
│   └── test/
│       ├── test.cpp        libecho unit tests
│       ├── test.proto      Test proto definition
│       └── config.xml      Test XML configuration
├── test/                   Shared CI / local test helpers
│   ├── make_test_pcap.py   Synthetic TCP pcaps (happy path + unknown id)
│   ├── compare_lua_cpp.py  Same-pcap Lua vs C++ comparison
│   └── run_linux_ci.sh     Linux CI entry point
├── .github/workflows/
│   └── ci.yml              GitHub Actions CI (see Continuous Integration)
├── evil/config.xml         Sample runtime config (copy next to the plugin)
├── README.md               Main documentation (English)
└── README_zh.md            Secondary documentation (Chinese)
```

---

## Solution 1: Lua Plugin (Recommended)

### Installation
Copy [`lua/packet-evil.lua`](lua/packet-evil.lua), `config.xml`, and your `.proto` file to your Wireshark Personal Plugins directory:
- **Linux**: `~/.local/lib/wireshark/plugins/`
- **Windows**: `%APPDATA%\Wireshark\plugins\`
- **macOS**: `~/.config/wireshark/plugins/`

### Features
- **Zero compilation**: Works immediately without building `.so` or `.dll`.
- **Hot reload**: Press `Ctrl + Shift + L` in Wireshark to reload the script **and re-read `config.xml`**. Mappings that disappeared from the file are dropped (no stale IDs).
- **Preferences**: *TCP Port* (`myname.tcp.port`, default `0` = use `config.xml`) and *Config file*. Legacy `myname.port` is still accepted when `tcp.port` is 0. An empty config path keeps the historical search (working directory, the script's directory, then the Wireshark plugin directories).
- **TCP Stream Reassembly**: Automatically handles TCP segmentation and fragment reassembly.
- **Visible diagnostics**: expert infos and a `myname.config_status` tree field when `config.xml` is missing or invalid, when the named `.proto` file cannot be found, or when a packet-id has no mapping.
- **Protobuf search path (best-effort)**: when `config.xml` names a `.proto` that can be resolved on disk, the Lua plugin appends that directory to the personal-profile `protobuf_search_paths` UAT (via `Dir.personal_config_path`). It does **not** call `apply_preferences()`, because that would write this session's preference overrides (for example a command-line `-o myname.tcp.port:...`) into your saved `preferences` file. The appended row reliably helps the **next** Wireshark/tshark session; the same session may still show UNKNOWN protobuf fields because the UAT is read before Lua `init()`. Wireshark has **no** Lua API to mutate the live Protobuf Search Paths table; `set_preference` cannot set UAT rows. If the directory is not writable or `Dir` is missing (very old Wireshark), or you need fields in the current `tshark` run, add the path manually under *Edit → Preferences → Protocols → Protobuf*, or pass `-o 'uat:protobuf_search_paths:"DIR","TRUE"'`.

---

## Solution 2: C/C++ Binary Plugin

### Prerequisites

| Tool | Minimum version |
|------|----------------|
| CMake | 3.16 |
| C/C++ compiler | GCC 9 / Clang 10 / MSVC 2019 (C++17) |
| Wireshark dev headers | 3.6 / 4.x (CI-tested; see [Compatibility](#compatibility)) |
| Protobuf | 3.5+ (3.x / 4.x / 21+) |

### Step 1 – build libecho

```bash
cd libecho
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

### Step 2 – build evil plugin

**Standalone compilation (Linux):**
```bash
WS_VER=$(pkg-config --modversion wireshark | cut -d. -f1,2)
gcc -shared -fPIC -DPACKAGE="evil" -DVERSION="1.0.0" -DPLUGIN_VERSION="1.0.0" \
    -DVERSION_RELEASE="$WS_VER" -DHAVE_PLUGINS=1 $(pkg-config --cflags wireshark) \
    -Ievil -Ilibecho/libecho evil/packet-evil.c evil/plugin.c \
    libecho/build/libecho.a -lprotobuf -lstdc++ -o evil.so
```

**Or integrate into Wireshark source tree:**
Copy `evil/` to `<wireshark-src>/plugins/epan/evil`, add to `PLUGIN_SRC_DIRS` in Wireshark's root `CMakeLists.txt`, and build with `cmake --build build --target evil`.

---

## Configuration (`config.xml`)

```xml
<Msg>
  <Config port="12345"
          proto="GameProtos.proto"
          clientregid="1"
          serverregid="101"
          regkey="aaa"
          key="bbb"/>

  <!-- Map numeric packet-ids to proto message names -->
  <MsgId id="1001" name="testpkg.LoginRequest"/>
  <MsgId id="1002" name="testpkg.LoginResponse"/>
</Msg>
```

> **Note:** If your message is in a protobuf package (e.g. `package testpkg;`), provide the fully qualified message name: `name="testpkg.LoginRequest"`.

The `config.xml` layout above is unchanged from earlier releases.

### Preferences

| Preference | Lua | C/C++ | Meaning |
|------------|-----|-------|---------|
| Config file / `config.xml` path | `myname.config_path` | `myname.config_path` | Explicit `config.xml`. Empty: search default locations. |
| TCP port | `myname.tcp.port` (default `0`); legacy `myname.port` (default `0`, old default was `12345`) | `myname.tcp.port` (default `0`) | `0` means use the port from `config.xml`. See the selection order below. |

Port selection order (Lua):

1. `myname.tcp.port` > 0: explicit override, wins over `config.xml`.
2. Legacy `myname.port` > 0 **and not** `12345`: explicit override, wins over `config.xml`.
3. The port from `config.xml`.
4. Legacy `myname.port` = `12345`: used only when `config.xml` has no port.
5. Otherwise `0`: no TCP port is registered, the same as the C++ plugin.

Compatibility with older Lua releases:

- Older Lua used `12345` as the default of `myname.port`, and used the `config.xml` port whenever `myname.port` still held that default. Step 4 keeps that: an old preferences file that saved `myname.port: 12345` does not override a different port in `config.xml`. If you do want port 12345 to override `config.xml`, set `myname.tcp.port: 12345`.
- **Behaviour change:** with no `config.xml` and no port preference, older Lua registered port `12345`. Now both plugins default to `0` and register nothing until `config.xml` or a port preference supplies a port. This matches the C++ plugin.

`tshark` examples:

```bash
tshark -X lua_script:packet-evil.lua -o myname.config_path:/path/to/config.xml -o myname.tcp.port:12345 -r capture.pcap
# Legacy Lua-only alias; a value other than the old default 12345 overrides config.xml:
tshark -X lua_script:packet-evil.lua -o myname.config_path:/path/to/config.xml -o myname.port:23456 -r capture.pcap
tshark -o myname.config_path:/path/to/config.xml -o myname.tcp.port:12345 -r capture.pcap
```

### What you will see when something is wrong

Problems are shown in the packet tree and as expert infos, not only on stderr:

| Situation | Field / expert | Severity |
|-----------|----------------|----------|
| `config.xml` not found (auto search) | `myname.config_status`, `myname.config_error` | Warning (Lua keeps built-in default mappings) |
| Explicit config path missing, or XML does not parse | `myname.config_status`, `myname.config_error` | Error (mappings are cleared; packet-id shows as `unknown`) |
| Named `.proto` cannot be loaded | `myname.config_status`, `myname.config_error` | Warning in Lua (file not found). Error in C++ (import failed, so bodies cannot be decoded). |
| Packet-id has no mapping | Packet Name `unknown`, `myname.unknown_id` | Warning (only when a mapping table was actually loaded) |
| Invalid / overflowing length field | `myname.invalid_length` | Error |
| Truncated PDU | `myname.truncated` | Warning |

The C/C++ plugin also prints the same config error to stderr when `ini_msg()` fails, so `tshark` console output remains useful in scripts.

Reloading Lua with `Ctrl + Shift + L` (or changing a preference) re-runs configuration loading. A successful reload uses **only** the `<MsgId>` entries in the current file; a failed explicit path or parse error does not keep the previous mapping.

---

## Usage in Wireshark

1. Open Wireshark (or `tshark`).
2. Filter expressions:
   - Show protocol: `myname`
   - Filter by Packet ID: `myname.packetid == 1001`
   - Filter by Packet Name: `myname.packetname == "testpkg.LoginRequest"`
   - Search in decoded body (C++ plugin): `myname.body contains "alice"`
   - Config problems: `myname.config_status` or expert `myname.config_error`
   - Unknown packet-id: `myname.unknown_id`

### Lua vs C++ output

Both dissectors register the same filter name (`myname`) and the same header
fields (`myname.datasize`, `myname.packetid`, `myname.packetname`).  They are
compared in CI on the same pcaps (happy path, unknown packet-id, TCP split /
sticky reassembly, illegal length, and a deliberately broken `config.xml`).
Two presentation differences are **expected and asserted**:

- The C++ plugin decodes the protobuf body with libecho and shows it as
  `myname.body` (TextFormat).  The Lua plugin has no `myname.body` field;
  it hands the payload to Wireshark's built-in protobuf dissector
  (`protobuf.*` fields) when the message type is known.
- The Lua protocol long name is `MyName Protocol (Lua)`; the C++ long name
  is `MyName Protocol`.

Do not load both plugins at the same time: they would both claim `myname`.

---

## Compatibility

| Component | Wireshark 2.6 | Wireshark 3.x | Wireshark 4.x |
|-----------|---------------|---------------|---------------|
| Lua plugin | Supported (shims for `reported_len` / expert APIs). Not run in CI. | Supported. **3.6 is tested in CI.** | Supported. **Current Ubuntu 4.x is tested in CI.** |
| C/C++ plugin | Not built or tested. The plugin ABI and headers used here match 3.6+ (`plugin_want_major` / `plugin_want_minor`). | **3.6 (Ubuntu 22.04) tested in CI.** | **Current Ubuntu 4.x tested in CI.** |

Wireshark 2.6 cannot be tested reliably on GitHub Actions: the last distro
images that shipped it (Ubuntu 18.04 / Debian 10) are retired, and adding a
best-effort EOL container would not be a maintainable job.  Please use the
Lua plugin on 2.6, or build the C plugin yourself if you still need it there.

The C plugin entry point (`evil/plugin.c`) exports `plugin_describe()` only
when `WS_PLUGIN_DESC_DISSECTOR` is available (Wireshark 4.x) and includes
`<wireshark.h>` only when the compiler can see that header (it does not
exist in 3.6).

---

## Continuous Integration (CI)

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs:

| Job | Environment | What it runs |
|-----|-------------|--------------|
| Build & Test (Ubuntu / Wireshark 4.x) | `ubuntu-latest`, distro `wireshark-dev` / `tshark` | Lua unit tests, libecho CTest, C++ plugin E2E, Lua E2E, split/sticky/bad-length framing, same-pcap Lua vs C++ comparison |
| Build & Test (Ubuntu 22.04 / Wireshark 3.6) | `ubuntu:22.04` container (Wireshark **3.6.2**) | The same Linux script as above |
| Build & Test (Windows) | `windows-latest` | Lua unit tests, libecho CTest, MSVC smoke for `evil_framing.h`. **No** `evil.dll` link and **no** tshark E2E: Windows has no `wireshark-dev` package / import libs comparable to Linux; building the plugin DLL needs a full Wireshark source tree (see Solution 2). |

Locally, after installing Lua, CMake, Protobuf, and (optionally) Wireshark:

```bash
lua lua/test_pdu_framing.lua
lua lua/test_config.lua
lua lua/test_port_pref.lua
cmake -S libecho -B libecho/build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build libecho/build
ctest --test-dir libecho/build --output-on-failure
# Full Linux suite, including tshark E2E (requires wireshark-dev + tshark):
bash test/run_linux_ci.sh
```

---

## License

GPL-2.0-or-later (same as Wireshark).
