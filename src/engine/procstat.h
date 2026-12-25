// /proc/stat、/proc/uptime 的合成（旧实现的 0003 补丁那个行为，从头写）。
//
// 只做文本拼装，数据由调用方给（注入，方便单测）：tracer 每次拦截到
// 对这两个文件的 open 时，现聚合数据、现写文件。
//
// 文本格式照 Linux proc(5)：
//   ^cpu {2}\d+ 0 \d+ \d+ 0 0 0 0 0 0$    （user nice system idle iowait irq softirq steal guest guest_nice）
// 数据源：uptime 用 sysinfo(2) 的真开机时间；
// CPU 计数 = 所有被跟踪进程 /proc/<pid>/stat 的 utime+stime 之和。
#ifndef LEANROOT_PROCSTAT_H
#define LEANROOT_PROCSTAT_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
  uint64_t up_sec;        /* 开机以来的秒数（sysinfo.uptime） */
  uint64_t up_csec;       /* 小数部分，百分之一秒 */
  uint64_t user_ticks;    /* 所有进程 utime 之和（clock ticks） */
  uint64_t sys_ticks;     /* 所有进程 stime 之和 */
  uint64_t idle_ticks;    /* up - busy，取 0 下限 */
  int nproc;              /* 核数：cpu 行 + nproc 行 cpuN */
  long long btime;        /* 开机时刻（unix 秒）：now - uptime */
  int processes;          /* processes 行 */
  int procs_running;
} lr_procstat_t;

/* 合成 /proc/stat 的全部内容，malloc；失败返回 NULL。 */
char *lr_procstat_stat(const lr_procstat_t *d);

/* 合成 /proc/uptime 的一行（"<up>.<cc> <idle>.<cc>\n"），malloc；失败返回 NULL。 */
char *lr_procstat_uptime(const lr_procstat_t *d);

#endif
