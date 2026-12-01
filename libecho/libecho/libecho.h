#pragma once

#ifdef __cplusplus
extern "C" {
#endif

int get_port(void);
void ini_msg(void);
const char * get_msg_name(int id);
const char * show_msg(int id, const char * data, int srclen);

/*
 * Optional explicit path to config.xml.  An empty string or NULL restores
 * the default directory search used by ini_msg().  Takes effect on the
 * next ini_msg() call (including the one from proto_reg_handoff_evil).
 */
void set_config_path(const char *path);

/* Result of the most recent ini_msg() attempt. */
#define ECHO_CFG_OK                   0
#define ECHO_CFG_NOT_FOUND            1
#define ECHO_CFG_PARSE_FAILED         2
#define ECHO_CFG_PROTO_IMPORT_FAILED  3

int get_config_status(void);
const char *get_config_status_text(void);
const char *get_config_path_used(void);
const char *get_proto_filename(void);

#ifdef __cplusplus
}
#endif
