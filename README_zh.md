# wireshark-protobuf-plugin (中文文档)

[English](README.md) | **中文**

这是一个 **Wireshark 协议解析插件（Dissector Plugin）**，支持在运行期动态解析自定义 TCP 承载的 [Protocol Buffers (protobuf)](https://protobuf.dev/) 消息，**无需预先代码生成（Code Generation）**。

本项目同时提供两种方案：
1. **Lua 脚本插件方案（推荐，零编译成本）**：单文件脚本 [`lua/packet-evil.lua`](lua/packet-evil.lua)，免编译，支持跨平台（Windows / Linux / macOS），支持 `Ctrl+Shift+L` 热重载，直接转交 Wireshark 内置 Protobuf 解析器。
2. **C/C++ 二进制插件方案（高性能）**：基于 `evil/` + `libecho/`，利用 Google Protobuf 原生运行时反射，适合超大并发流量或需要私有加解密的场景。

**Lua 插件**面向 **Wireshark 2.6 / 3.x / 4.x**（Linux / Windows / macOS）。
**C/C++ 插件**在 **Wireshark 3.6 与 4.x** 上构建并测试。
2.6 仍被 Lua 实现接受，但 CI 不会跑 2.6，C 插件也不针对 2.6 头文件构建（见[兼容性](#兼容性)）。

---

## 协议包格式与工作原理

```
TCP 应用层数据包结构：
  ┌─────────────────────────────────────────────────┐
  │ 4 bytes │  2 bytes  │  N bytes                  │
  │ datasize│ packet-id │  protobuf body (N = datasize-2) │
  └─────────────────────────────────────────────────┘
```

1. **配置读取**：插件启动时读取 `config.xml`（或首选项），获取监听的 TCP **端口号**、对应的 `.proto` **协议文件名** 以及 **消息 ID（packet-id）到 Protobuf 消息类型名称（message-name）** 的映射规则。
2. **抓包解析**：
   - **Lua 方案**：解析 4 字节长度 + 2 字节 ID，自动处理 TCP 流分包与粘包重组，将剩余的二进制载荷挂载对应消息类型名称并移交 Wireshark 原生内置 Protobuf 解析引擎。
   - **C++ 方案**：利用 Google Protobuf 运行时反射机制（`Importer` + `DynamicMessageFactory`）进行动态反序列化，解出全部字段输出到树形节点。
3. **展示与过滤**：Wireshark 数据包详情中将各字段以树形展示，支持完整过滤语法。

单个 PDU 上限为 16 MiB。长度字段过小（不足以容纳 packet-id）、会导致 32 位总长度溢出、或超过该上限时，视为畸形帧：解析器不会请求无界 TCP 重组，也不会把同一缓冲区中的后续字节重新同步成新帧。

---

## 目录结构

```
wireshark_protobuf_plugin/
├── lua/                    Lua 脚本解析器插件（推荐，免编译）
│   ├── packet-evil.lua       单文件 Lua 解析器（支持 TCP 粘包重组与 Protobuf 转发）
│   ├── test_pdu_framing.lua  纯 Lua 组帧回归测试（无需 Wireshark）
│   ├── test_config.lua       纯 Lua config.xml 解析 / 热重载测试
│   └── test_port_pref.lua    纯 Lua TCP 端口首选项策略测试
├── evil/                   C 语言 Wireshark 插件动态库源码
│   ├── packet-evil.c       核心解析逻辑（Dissector 实现）
│   ├── evil_framing.h      PDU 长度策略（过小 / 过大 / 溢出）
│   ├── plugin.c            Wireshark 插件动态加载入口
│   ├── packet-evil.h
│   ├── moduleinfo.h
│   └── CMakeLists.txt      Wireshark 源码树内构建规则
├── libecho/                C++ 底层动态解析与配置加载辅助库
│   ├── CMakeLists.txt      独立 CMake 构建配置（带 CTest 单测）
│   ├── libecho/
│   │   ├── libecho.h       对外导出的 C 接口
│   │   ├── libecho.cpp     Protobuf 动态反射与 XML 配置解析实现
│   │   ├── config.h        XML 配置结构体定义
│   │   ├── tinyxml.*       内置 TinyXML 解析库
│   │   └── tinystr.*
│   └── test/
│       ├── test.cpp        单元测试用例
│       ├── test.proto      测试协议
│       └── config.xml      测试配置
├── test/                   CI / 本地测试共用脚本
│   ├── make_test_pcap.py   构造测试 pcap（正常路径 + 未知 packet-id）
│   ├── compare_lua_cpp.py  同一 pcap 上的 Lua / C++ 对比
│   └── run_linux_ci.sh     Linux CI 入口
├── .github/workflows/
│   └── ci.yml              GitHub Actions CI 流水线（见下文）
├── evil/config.xml         运行时示例配置（复制到插件目录）
├── README.md               英文主文档
└── README_zh.md            中文说明文档
```

---

## 方案一：Lua 插件（推荐）

### 安装步骤
将 [`lua/packet-evil.lua`](lua/packet-evil.lua)、`config.xml` 以及您的 `.proto` 文件复制到 Wireshark 插件目录即可：
- **Linux 路径**：`~/.local/lib/wireshark/plugins/`
- **Windows 路径**：`%APPDATA%\Wireshark\plugins\`
- **macOS 路径**：`~/.config/wireshark/plugins/`

### 特性与优势
- **零编译**：跨平台直接可用，无需针对不同 Wireshark 版本折腾编译器和头文件。
- **热重载**：修改脚本或配置后，在 Wireshark 中按下 `Ctrl + Shift + L` 即可立即刷新（同时重读 `config.xml`）。
- **首选项**：TCP 端口使用与 C++ 相同的 `myname.tcp.port`（默认 `0` = 用 `config.xml`）；仍兼容旧的 `myname.port`。
- **TCP 流粘包/拆包重组**：内置 `desegment_offset` 与 `desegment_len` 处理机制。
- **Protobuf 搜索路径（尽力而为）**：当 `config.xml` 里的 `.proto` 能在磁盘上解析到时，Lua 插件会把该目录追加写入个人配置里的 `protobuf_search_paths` UAT（通过 `Dir.personal_config_path`）。插件**不会**调用 `apply_preferences()`，因为那会把本次会话的首选项覆盖（例如命令行 `-o myname.tcp.port:...`）写进你保存的 `preferences` 文件。追加的这一行对**下一次** Wireshark/tshark 会话可靠；同一次会话里仍可能显示 UNKNOWN 字段，因为 UAT 在 Lua `init()` 之前就已读入。Wireshark **没有**可修改活动 Protobuf Search Paths 表的 Lua API；`set_preference` 也不能设置 UAT 行。若目录不可写或缺少 `Dir`（很老的 Wireshark），或需要当前这次 `tshark` 就解出字段，请手动在 *编辑 → 首选项 → 协议 → Protobuf* 添加路径，或使用 `-o 'uat:protobuf_search_paths:"DIR","TRUE"'`。

---

## 方案二：C/C++ 二进制插件

### 环境依赖
- CMake 3.16+
- 支持 C++17 的编译器（GCC 9+ / Clang 10+ / MSVC 2019+）
- Protobuf 3.5+ (支持 3.x / 4.x / 21+)
- Wireshark 3.6 / 4.x 开发头文件（CI 已覆盖；2.6 见[兼容性](#兼容性)）

### 步骤 1：编译辅助库 libecho
```bash
cd libecho
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

### 步骤 2：编译 Wireshark 插件
**独立编译（Linux）：**
```bash
WS_VER=$(pkg-config --modversion wireshark | cut -d. -f1,2)
gcc -shared -fPIC -DPACKAGE="evil" -DVERSION="1.0.0" -DPLUGIN_VERSION="1.0.0" \
    -DVERSION_RELEASE="$WS_VER" -DHAVE_PLUGINS=1 $(pkg-config --cflags wireshark) \
    -Ievil -Ilibecho/libecho evil/packet-evil.c evil/plugin.c \
    libecho/build/libecho.a -lprotobuf -lstdc++ -o evil.so
```

**集成至 Wireshark 源码树编译：**
将 `evil/` 拷贝到 `<wireshark-src>/plugins/epan/evil`，在主 CMakeLists.txt 中注册后执行 `cmake --build build --target evil`。

---

## 配置文件说明 (`config.xml`)

```xml
<Msg>
    <!-- port: 监听的目标 TCP 端口；proto: 关联的 proto 协议定义文件名 -->
    <Config port="12345"
            proto="GameProtos.proto"
            clientregid="1"
            serverregid="101"
            regkey="aaa"
            key="bbb"/>

    <!-- 消息 ID 映射到 proto 中定义的 Message 名称 -->
    <!-- 如果 proto 包含 package（例如 package testpkg;），需填写全称：testpkg.LoginRequest -->
    <MsgId id="1001" name="testpkg.LoginRequest"/>
    <MsgId id="1002" name="testpkg.LoginResponse"/>
</Msg>
```

上述 `config.xml` 布局与以往版本兼容。

### 首选项

| 首选项 | Lua | C/C++ | 含义 |
|--------|-----|-------|------|
| 配置文件 / `config.xml` 路径 | `myname.config_path` | `myname.config_path` | 显式指定 `config.xml`。留空则搜索默认位置。 |
| TCP 端口 | `myname.tcp.port`（默认 `0`）；兼容旧的 `myname.port`（默认 `0`，旧默认值为 `12345`） | `myname.tcp.port`（默认 `0`） | `0` 表示使用 `config.xml` 中的端口。选择顺序见下文。 |

端口选择顺序（Lua）：

1. `myname.tcp.port` > 0：显式覆盖，优先于 `config.xml`。
2. 旧的 `myname.port` > 0 且**不等于** `12345`：显式覆盖，优先于 `config.xml`。
3. `config.xml` 中的端口。
4. 旧的 `myname.port` = `12345`：仅在 `config.xml` 没有端口时使用。
5. 否则为 `0`：不注册任何 TCP 端口，与 C++ 插件一致。

与旧版 Lua 的兼容性：

- 旧版 Lua 中 `myname.port` 的默认值是 `12345`，只要它仍是这个默认值，就使用 `config.xml` 中的端口。第 4 步保留了这一点：旧首选项文件里保存的 `myname.port: 12345` 不会覆盖 `config.xml` 中不同的端口。如果确实想让 12345 覆盖 `config.xml`，请设置 `myname.tcp.port: 12345`。
- **行为变化：** 既没有 `config.xml`、也没有端口首选项时，旧版 Lua 会注册端口 `12345`。现在两个插件默认都是 `0`，在 `config.xml` 或端口首选项给出端口之前不注册任何端口。这与 C++ 插件一致。

`tshark` 示例：

```bash
tshark -X lua_script:packet-evil.lua -o myname.config_path:/path/to/config.xml -o myname.tcp.port:12345 -r capture.pcap
# 旧的 Lua 专用别名；取值不是旧默认 12345 时会覆盖 config.xml：
tshark -X lua_script:packet-evil.lua -o myname.config_path:/path/to/config.xml -o myname.port:23456 -r capture.pcap
tshark -o myname.config_path:/path/to/config.xml -o myname.tcp.port:12345 -r capture.pcap
```

### 出错时在 Wireshark 里会看到什么

配置和映射问题会直接出现在数据包树和 expert info 中，而不是只打印到 stderr：

| 情况 | 字段 / expert | 级别 |
|------|----------------|------|
| 自动搜索找不到 `config.xml` | `myname.config_status`、`myname.config_error` | 警告（Lua 仍使用内置默认映射） |
| 显式路径不存在，或 XML 无法解析 | `myname.config_status`、`myname.config_error` | 错误（清空映射，packet-id 显示为 `unknown`） |
| 指定的 `.proto` 无法加载 | `myname.config_status`、`myname.config_error` | Lua 为警告（找不到文件）；C++ 为错误（导入失败，无法解码消息体） |
| packet-id 没有映射 | Packet Name 为 `unknown`，`myname.unknown_id` | 警告（仅在映射表确实加载成功时） |
| 非法 / 溢出的长度字段 | `myname.invalid_length` | 错误 |
| 截断的 PDU | `myname.truncated` | 警告 |

C/C++ 插件在 `ini_msg()` 失败时仍会把同样的错误打到 stderr，方便脚本采集 `tshark` 控制台输出。

使用 `Ctrl + Shift + L` 热重载 Lua（或修改首选项）会重新读取配置。成功重载后**只保留当前文件中的 `<MsgId>`**；显式路径失败或解析失败时，不会继续使用上一份映射。

---

## Wireshark 过滤语法示例

- 按协议过滤：`myname`
- 按消息 ID 过滤：`myname.packetid == 1001`
- 按消息名称过滤：`myname.packetname == "testpkg.LoginRequest"`
- 检索 Protobuf 字段内容（C++ 插件）：`myname.body contains "alice"`
- 查看配置问题：`myname.config_status` 或 expert `myname.config_error`
- 未知 packet-id：`myname.unknown_id`

### Lua 与 C++ 输出差异

两套实现使用相同的过滤名（`myname`）和相同的头部字段（`myname.datasize`、`myname.packetid`、`myname.packetname`）。CI 会在**同一批 pcap** 上对比它们（正常路径、未知 packet-id、TCP 拆包/粘包重组、非法长度、以及一份故意写坏的 `config.xml`）。以下展示差异是**预期且被断言**的：

- C++ 插件通过 libecho 把消息体解码为 `myname.body`（TextFormat）。Lua 插件没有 `myname.body` 字段，在消息类型已知时把载荷交给 Wireshark 内置 Protobuf 解析器（`protobuf.*` 字段）。
- Lua 协议的长名称是 `MyName Protocol (Lua)`，C++ 的长名称是 `MyName Protocol`。

不要同时加载两套插件，它们会争用 `myname`。

---

## 兼容性

| 组件 | Wireshark 2.6 | Wireshark 3.x | Wireshark 4.x |
|------|---------------|---------------|---------------|
| Lua 插件 | 支持（对 `reported_len` / expert API 有兼容处理）。CI 不跑 2.6。 | 支持。**CI 覆盖 3.6。** | 支持。**CI 覆盖当前 Ubuntu 上的 4.x。** |
| C/C++ 插件 | 不构建、不测试。当前使用的插件 ABI / 头文件对应 3.6+（`plugin_want_major` / `plugin_want_minor`）。 | **CI 覆盖 Ubuntu 22.04 的 3.6。** | **CI 覆盖当前 Ubuntu 上的 4.x。** |

Wireshark 2.6 无法在 GitHub Actions 上稳定测试：最后一批自带该版本的发行版镜像（Ubuntu 18.04 / Debian 10）已退役，再加一个尽力而为的 EOL 容器也难以维护。若仍需在 2.6 上使用，请选用 Lua 插件，或自行针对 2.6 头文件构建 C 插件。

C 插件入口（`evil/plugin.c`）仅在存在 `WS_PLUGIN_DESC_DISSECTOR` 时导出 `plugin_describe()`（Wireshark 4.x）；并且仅在编译器能找到 `<wireshark.h>` 时才包含它（3.6 没有该头文件）。

---

## 持续集成流水线 (CI)

GitHub Actions（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）会执行：

| 任务 | 环境 | 内容 |
|------|------|------|
| Build & Test (Ubuntu / Wireshark 4.x) | `ubuntu-latest`，发行版 `wireshark-dev` / `tshark` | Lua 单测、libecho CTest、C++ 插件 E2E、Lua E2E、拆包/粘包/非法长度 framing、同一 pcap 的 Lua / C++ 对比 |
| Build & Test (Ubuntu 22.04 / Wireshark 3.6) | `ubuntu:22.04` 容器（Wireshark **3.6.2**） | 与上面相同的 Linux 脚本 |
| Build & Test (Windows) | `windows-latest` | Lua 单测、libecho CTest、`evil_framing.h` 的 MSVC 冒烟编译。**不**链接 `evil.dll`、**不**跑 tshark E2E：Windows 没有与 Linux `wireshark-dev` 对等的开发包/导入库；要编插件 DLL 需要完整 Wireshark 源码树（见方案二）。 |

本地在安装 Lua、CMake、Protobuf，以及（可选）Wireshark 后可运行：

```bash
lua lua/test_pdu_framing.lua
lua lua/test_config.lua
lua lua/test_port_pref.lua
cmake -S libecho -B libecho/build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON
cmake --build libecho/build
ctest --test-dir libecho/build --output-on-failure
# 完整 Linux 套件，含 tshark E2E（需要 wireshark-dev 与 tshark）：
bash test/run_linux_ci.sh
```

---

## 开源协议

GPL-2.0-or-later（与 Wireshark 保持一致）。
