#pragma once

/*
 * Canonical C API lives in libecho/libecho/libecho.h.  Keep this wrapper so
 * #include "libecho.h" still works when -Ievil comes first (as the plugin
 * CMake and test/run_linux_ci.sh do), instead of a stale local copy of the
 * declarations.
 */
#include "../libecho/libecho/libecho.h"
