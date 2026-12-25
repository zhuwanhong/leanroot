#include "procstat.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

/* 动态缓冲：只有拼装逻辑，没有固定上限。 */
typedef struct {
  char *s;
  size_t n, cap;
} buf_t;

static int bprintf(buf_t *b, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int need = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  if (need < 0) return -1;
  size_t want = b->n + (size_t)need + 1;
  if (want > b->cap) {
    size_t nc = b->cap ? b->cap : 256;
    while (nc < want) nc *= 2;
    char *ns = realloc(b->s, nc);
    if (!ns) return -1;
    b->s = ns;
    b->cap = nc;
  }
  va_start(ap, fmt);
  vsnprintf(b->s + b->n, b->cap - b->n, fmt, ap);
  va_end(ap);
  b->n += (size_t)need;
  return 0;
}

char *lr_procstat_stat(const lr_procstat_t *d) {
  buf_t b = {0};
  /* 格式照 Linux proc(5)。
     列：user nice system idle iowait irq softirq steal guest guest_nice。 */
  if (bprintf(&b, "cpu  %llu 0 %llu %llu 0 0 0 0 0 0\n", (unsigned long long)d->user_ticks,
              (unsigned long long)d->sys_ticks, (unsigned long long)d->idle_ticks) != 0)
    goto oom;
  for (int i = 0; i < d->nproc; i++) {
    if (bprintf(&b, "cpu%d %llu 0 %llu %llu 0 0 0 0 0 0\n", i, (unsigned long long)d->user_ticks,
                (unsigned long long)d->sys_ticks, (unsigned long long)d->idle_ticks) != 0)
      goto oom;
  }
  if (bprintf(&b, "intr 0\nctxt 0\nbtime %lld\nprocesses %d\nprocs_running %d\nprocs_blocked 0\n",
              d->btime, d->processes, d->procs_running) != 0)
    goto oom;
  return b.s;
oom:
  free(b.s);
  return NULL;
}

char *lr_procstat_uptime(const lr_procstat_t *d) {
  buf_t b = {0};
  /* up 和 idle 各是 秒.百分秒。 */
  if (bprintf(&b, "%llu.%02llu %llu.%02llu\n", (unsigned long long)d->up_sec,
              (unsigned long long)d->up_csec, (unsigned long long)(d->idle_ticks / 100),
              (unsigned long long)(d->idle_ticks % 100)) != 0) {
    free(b.s);
    return NULL;
  }
  return b.s;
}
