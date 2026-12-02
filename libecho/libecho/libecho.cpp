// libecho.cpp
//
// Helper library: loads config.xml, imports a .proto file at runtime,
// and uses the Protobuf reflection API to decode binary messages.
//
// Compatible with protobuf 3.x and 4.x (protobuf 3.21+).
//
// SPDX-License-Identifier: GPL-2.0-or-later

#include "libecho.h"

#include <cstdio>
#include <ctime>
#include <cstring>
#include <cstdarg>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#include <google/protobuf/descriptor.h>
#include <google/protobuf/descriptor.pb.h>
#include <google/protobuf/dynamic_message.h>
#include <google/protobuf/compiler/importer.h>
#include <google/protobuf/text_format.h>
#include <google/protobuf/io/zero_copy_stream_impl_lite.h>

#include "config.h"

using namespace google::protobuf;
using namespace google::protobuf::compiler;

/* -----------------------------------------------------------------------
 * File logger
 * --------------------------------------------------------------------- */
static void
MyLog(const char *file, const char *func, int line, const char *fmt, ...)
{
    FILE   *fp = fopen("evil.log", "a+");
    if (!fp) return;

    time_t t = time(nullptr);
    struct tm *ti = localtime(&t);
    fprintf(fp, "[%04d-%02d-%02d %02d:%02d:%02d] %s:%d %s: ",
            ti->tm_year + 1900, ti->tm_mon + 1, ti->tm_mday,
            ti->tm_hour, ti->tm_min, ti->tm_sec,
            file, line, func);

    va_list ap;
    va_start(ap, fmt);
    vfprintf(fp, fmt, ap);
    va_end(ap);
    fputc('\n', fp);
    fclose(fp);
}
#define MYLOG(...) MyLog(__FILE__, __func__, __LINE__, __VA_ARGS__)

/* -----------------------------------------------------------------------
 * Import error collector – surfaces .proto failures beyond stderr
 * --------------------------------------------------------------------- */
class EchoErrorCollector : public MultiFileErrorCollector
{
public:
    std::string text;

    void RecordImportError(const std::string &filename, int line, int column,
                           const std::string &message)
    {
        if (!text.empty())
            text += "; ";
        text += filename;
        text += ":";
        text += std::to_string(line);
        text += ":";
        text += std::to_string(column);
        text += ": ";
        text += message;
    }

    /*
     * RecordError/RecordWarning were added in C++ protobuf 4.22.0
     * (GOOGLE_PROTOBUF_VERSION 4022000).  AddError/AddWarning were removed
     * in 5.26.0.  Windows vcpkg currently ships 36.x (7036xxx), which only
     * has the Record* API; Ubuntu's 3.12/3.21 packages still use Add*.
     */
#if defined(GOOGLE_PROTOBUF_VERSION) && GOOGLE_PROTOBUF_VERSION >= 4022000
    void RecordError(absl::string_view filename, int line, int column,
                     absl::string_view message) override
    {
        RecordImportError(std::string(filename), line, column,
                          std::string(message));
    }

    void RecordWarning(absl::string_view filename, int line, int column,
                       absl::string_view message) override
    {
        (void)filename;
        (void)line;
        (void)column;
        (void)message;
    }
#else
    void AddError(const std::string &filename, int line, int column,
                  const std::string &message) override
    {
        RecordImportError(filename, line, column, message);
    }

    void AddWarning(const std::string &filename, int line, int column,
                    const std::string &message) override
    {
        (void)filename;
        (void)line;
        (void)column;
        (void)message;
    }
#endif
};

/* -----------------------------------------------------------------------
 * Global state
 * --------------------------------------------------------------------- */
static CMsgLoader                    g_config;
static std::map<int, std::string>    g_msgMap;   // id → message type name
static std::string                   g_result;   // scratch buffer for C API
static DiskSourceTree               *g_sourceTree = nullptr;
static Importer                     *g_importer  = nullptr;
static DynamicMessageFactory        *g_factory   = nullptr;
static EchoErrorCollector           *g_errors    = nullptr;

static std::string g_pref_cfg_path;
static int         g_cfg_status = ECHO_CFG_NOT_FOUND;
static std::string g_cfg_status_text = "not initialized";
static std::string g_cfg_path_used;
static std::string g_proto_filename;

static bool try_load_file(const std::string &path)
{
    FILE *fp = fopen(path.c_str(), "rb");
    if (fp) {
        fclose(fp);
        return true;
    }
    return false;
}

static std::string dirname_of(const std::string &path)
{
    const auto slash = path.find_last_of("/\\");
    if (slash == std::string::npos)
        return "./";
    return path.substr(0, slash + 1);
}

static void set_status(int status, const std::string &text)
{
    g_cfg_status = status;
    g_cfg_status_text = text;
    MYLOG("config status=%d %s", status, text.c_str());
    std::cerr << "[libecho] " << text << std::endl;
}

static void reset_runtime()
{
    g_msgMap.clear();
    g_config = CMsgLoader();
    delete g_factory;     g_factory     = nullptr;
    delete g_importer;    g_importer    = nullptr;
    delete g_sourceTree;  g_sourceTree  = nullptr;
    delete g_errors;      g_errors      = nullptr;
    g_cfg_status = ECHO_CFG_NOT_FOUND;
    g_cfg_status_text = "not initialized";
    g_cfg_path_used.clear();
    g_proto_filename.clear();
}

/* -----------------------------------------------------------------------
 * C API: set_config_path / status getters
 * --------------------------------------------------------------------- */
extern "C" void set_config_path(const char *path)
{
    if (path && path[0] != '\0')
        g_pref_cfg_path = path;
    else
        g_pref_cfg_path.clear();
}

extern "C" int get_config_status(void)
{
    return g_cfg_status;
}

extern "C" const char *get_config_status_text(void)
{
    return g_cfg_status_text.c_str();
}

extern "C" const char *get_config_path_used(void)
{
    return g_cfg_path_used.c_str();
}

extern "C" const char *get_proto_filename(void)
{
    return g_proto_filename.c_str();
}

/* -----------------------------------------------------------------------
 * C API: ini_msg
 *   Reads config.xml, imports the .proto file, builds the descriptor map.
 *   Safe to call again (preference change / reload): previous state is
 *   discarded first so a failed reload cannot leave a stale mapping.
 * --------------------------------------------------------------------- */
extern "C" void ini_msg()
{
    reset_runtime();

    std::string cfg_path;
    std::string proto_dir = "./";

    if (!g_pref_cfg_path.empty()) {
        cfg_path = g_pref_cfg_path;
        g_cfg_path_used = cfg_path;
        if (!try_load_file(cfg_path)) {
            set_status(ECHO_CFG_NOT_FOUND, "config file not found: " + cfg_path);
            return;
        }
        proto_dir = dirname_of(cfg_path);
    } else {
        const std::vector<std::string> search_dirs = {
            "./", "Release/", "Debug/", "../", "../Release/", "../Debug/"
        };
        bool found = false;
        for (const auto &dir : search_dirs) {
            if (try_load_file(dir + "config.xml")) {
                cfg_path = dir + "config.xml";
                proto_dir = dir;
                found = true;
                break;
            }
        }
        if (!found) {
            g_cfg_path_used = "config.xml";
            set_status(ECHO_CFG_NOT_FOUND,
                       "config.xml not found (searched ./, Release/, Debug/, ../, ...)");
            return;
        }
        g_cfg_path_used = cfg_path;
    }

    if (!g_config.LoadCfg(cfg_path)) {
        set_status(ECHO_CFG_PARSE_FAILED, "failed to parse " + cfg_path);
        return;
    }

    const std::string &protoname = g_config.GetMsg().m_STConfig.m_strproto;
    g_proto_filename = protoname;
    MYLOG("proto file: %s in dir: %s", protoname.c_str(), proto_dir.c_str());

    if (protoname.empty()) {
        set_status(ECHO_CFG_PROTO_IMPORT_FAILED,
                   "no proto= attribute in " + cfg_path);
        return;
    }

    g_sourceTree = new DiskSourceTree();
    g_sourceTree->MapPath("", "./");
    if (proto_dir != "./") {
        g_sourceTree->MapPath("", proto_dir);
    }
    g_sourceTree->MapPath("", "Release/");
    g_sourceTree->MapPath("", "Debug/");
    g_sourceTree->MapPath("", "../");

    g_errors   = new EchoErrorCollector();
    g_importer = new Importer(g_sourceTree, g_errors);
    g_factory  = new DynamicMessageFactory();

    const FileDescriptor *fd = g_importer->Import(protoname);
    if (!fd) {
        std::string msg = "failed to import proto '" + protoname + "'";
        if (g_errors && !g_errors->text.empty()) {
            msg += ": " + g_errors->text;
        }
        set_status(ECHO_CFG_PROTO_IMPORT_FAILED, msg);
        return;
    }

    const auto &msgs = g_config.GetMsg().m_vecSTMsgId;
    for (const auto &entry : msgs) {
        int         id   = entry.m_iid;
        std::string name = entry.m_strname;

        // Try with package prefix first, then bare name
        const Descriptor *desc =
            g_importer->pool()->FindMessageTypeByName(name);
        if (!desc) {
            // Try common package prefixes from the config
            std::string qualified = "ntesgame." + name;
            desc = g_importer->pool()->FindMessageTypeByName(qualified);
        }
        if (!desc) {
            MYLOG("FindMessageTypeByName(%s) failed", name.c_str());
            continue;
        }

        std::string fname(desc->full_name());
        g_msgMap[id] = fname;
        MYLOG("Registered id=%d name=%s", id, fname.c_str());
    }

    // Successful load: do not print to stderr (keeps tshark output clean).
    g_cfg_status = ECHO_CFG_OK;
    g_cfg_status_text = "ok";
    MYLOG("ini_msg done, %zu messages registered from %s",
          g_msgMap.size(), cfg_path.c_str());
}

/* -----------------------------------------------------------------------
 * C API: get_msg_name
 * --------------------------------------------------------------------- */
extern "C" const char *get_msg_name(int id)
{
    auto it = g_msgMap.find(id);
    if (it != g_msgMap.end()) {
        g_result = it->second;
        return g_result.c_str();
    }
    return "unknown";
}

/* -----------------------------------------------------------------------
 * C API: show_msg
 *   Deserializes binary proto data and returns a human-readable string.
 * --------------------------------------------------------------------- */
extern "C" const char *show_msg(int id, const char *data, int srclen)
{
    if (srclen < 0) {
        return "(invalid length)";
    }
    if (srclen > 0 && data == nullptr) {
        return "(invalid buffer)";
    }

    if (!g_importer || !g_factory) {
        return "(not initialized)";
    }

    auto it = g_msgMap.find(id);
    if (it == g_msgMap.end()) {
        return "(unknown message id)";
    }

    const Descriptor *desc =
        g_importer->pool()->FindMessageTypeByName(it->second);
    if (!desc) {
        return "(descriptor not found)";
    }

    const Message *prototype = g_factory->GetPrototype(desc);
    if (!prototype) {
        return "(no prototype)";
    }

    Message *msg = prototype->New();
    /* Empty body (srclen == 0) is a valid proto3 message; avoid a null pointer. */
    const char *bytes = (srclen == 0) ? "" : data;
    if (!msg->ParseFromArray(bytes, srclen)) {
        delete msg;
        return "(ParseFromArray failed – malformed data?)";
    }

    // Use TextFormat for a stable, UTF-8 safe output
    g_result.clear();
    if (!TextFormat::PrintToString(*msg, &g_result)) {
        delete msg;
        return "(TextFormat::PrintToString failed)";
    }

    delete msg;
    return g_result.c_str();
}

/* -----------------------------------------------------------------------
 * C API: get_port
 * --------------------------------------------------------------------- */
extern "C" int get_port()
{
    return g_config.GetMsg().m_STConfig.m_iport;
}
