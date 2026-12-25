/* Environment variable helpers for leanroot.
 * Primary variables use the LEANROOT_* prefix; legacy PROOT_* names are
 * accepted as fallbacks for drop-in CLI compatibility.
 */
#ifndef LEANROOT_ENV_H
#define LEANROOT_ENV_H

#include <stdlib.h>
#include <string.h>

static inline const char *lr_getenv(const char *primary, const char *legacy) {
  const char *v = primary ? getenv(primary) : NULL;
  if (v && v[0]) return v;
  v = legacy ? getenv(legacy) : NULL;
  if (v && v[0]) return v;
  return NULL;
}

static inline int lr_is_internal_env(const char *entry) {
  if (!entry) return 0;
  if (strncmp(entry, "_LEANROOT_DEBUG", 15) == 0 &&
      (entry[15] == '=' || entry[15] == '\0')) {
    return 0;
  }
  return strncmp(entry, "_LEANROOT_", 10) == 0 ||
         strncmp(entry, "LEANROOT_", 9) == 0 ||
         strncmp(entry, "PROOT_", 6) == 0;
}

#endif
