#ifndef LEANROOT_CORE_CREDS_H
#define LEANROOT_CORE_CREDS_H

/*
 * 假 root（-0）下每个线程自己的一份身份。
 *
 * 原来 set*uid 那一族一律「不执行、回成功」、get*uid 那一族一律回 0。于是降权之后照样「回得去」——
 * OpenSSH 10 的 sshd-auth 降到 uid 22 之后核一下 setgid(0) / setuid(0) 是不是真失败，核不过就退
 * （「permanently_set_uid: was able to restore old [e]gid」），leanroot 里 sshd 一连就断。
 *
 * Emulates Linux credentials per kernel/sys.c：照内核 kernel/sys.c 的规矩记 真 / 有效 / 保存 / 文件系统 四组 uid 和 gid、
 * 附加组；「有特权」= 有效 uid 是 0（root 的 CAP_SETUID / CAP_SETGID 就是这么来的）。真的内核身份一点不动 ——
 * 文件权限、发信号照旧按 App 那个真 uid 判。
 *
 * 内核的身份是**按线程**的；musl / glibc 的 setuid 会让每条线程各调一遍（__synccall / SIGSETXID），
 * 所以这里也按线程记（lr_tracee_t 里一份），fork / clone 时子线程拷一份，execve 成功时保存的跟着有效的走。
 * 这一层是纯逻辑、不碰 ptrace（test/test_creds.c 直接测）。
 */

#include <stddef.h>
#include <stdint.h>

#include "userns.h"

#define LR_ID_UNCHANGED 0xffffffffu /* (uid_t)-1：setre* / setres* 里「这一格不动」 */
#define LR_NGROUPS_MAX 65536        /* 内核的 NGROUPS_MAX */

typedef struct {
  uint32_t r, e, s, fs; /* 真 / 有效 / 保存 / 文件系统 */
} lr_idset_t;

typedef struct {
  lr_idset_t uid, gid; /* 全是最外面那一层的数（内核的 kuid / kgid）；在自己那一层里看是几，照 ns 的表翻 */
  uint32_t ngroups;
  uint32_t *groups; /* malloc 的；ngroups == 0 时可以是 NULL */
  lr_userns_t *ns;  /* 在哪一层用户命名空间里（userns.h；NULL = 最外面那一层）：拿着一个引用 */
  /* 能力（原来最外面那一层是「有效 uid 是 0 就什么都有」、里面那一层两位 permitted / effective）：内核那五组，一位一样
     （LR_CAP_* 是位号）。都是在 ns 那一层里的能力 */
  uint64_t cap_inh, cap_prm, cap_eff, cap_bnd, cap_amb;
  uint32_t securebits; /* LR_SECBIT_*（prctl PR_SET_SECUREBITS；keepcaps 是其中一位） */
  uint8_t nnp;         /* no_new_privs（prctl PR_SET_NO_NEW_PRIVS）—— 真的那一位 leanroot 自己装 seccomp 时就开了，这里是客体眼里的 */
} lr_creds_t;

/* 能力的位号（内核 include/uapi/linux/capability.h；用得到的那几个）。最大的是 CAP_CHECKPOINT_RESTORE = 40（/proc/sys/kernel/cap_last_cap） */
enum {
  LR_CAP_CHOWN = 0, LR_CAP_DAC_OVERRIDE = 1, LR_CAP_DAC_READ_SEARCH = 2, LR_CAP_FOWNER = 3, LR_CAP_FSETID = 4, LR_CAP_KILL = 5,
  LR_CAP_SETGID = 6, LR_CAP_SETUID = 7, LR_CAP_SETPCAP = 8, LR_CAP_LINUX_IMMUTABLE = 9, LR_CAP_NET_BIND_SERVICE = 10,
  LR_CAP_NET_ADMIN = 12, LR_CAP_NET_RAW = 13, LR_CAP_IPC_OWNER = 15, LR_CAP_SYS_CHROOT = 18, LR_CAP_SYS_PTRACE = 19, LR_CAP_SYS_ADMIN = 21,
  LR_CAP_SYS_NICE = 23, LR_CAP_SYS_RESOURCE = 24, LR_CAP_MKNOD = 27, LR_CAP_SETFCAP = 31, LR_CAP_MAC_OVERRIDE = 32,
  LR_CAP_LAST = 40,
};
#define LR_CAP_BIT(c) (1ull << (c))
#define LR_CAP_FULL ((LR_CAP_BIT(LR_CAP_LAST) << 1) - 1)
/* fsuid 离开 / 回到 0 时 effective 跟着丢 / 拿回的那几样（内核 CAP_FS_SET） */
#define LR_CAP_FS_SET                                                                                                  \
  (LR_CAP_BIT(LR_CAP_CHOWN) | LR_CAP_BIT(LR_CAP_DAC_OVERRIDE) | LR_CAP_BIT(LR_CAP_DAC_READ_SEARCH) | LR_CAP_BIT(LR_CAP_FOWNER) | \
   LR_CAP_BIT(LR_CAP_FSETID) | LR_CAP_BIT(LR_CAP_LINUX_IMMUTABLE) | LR_CAP_BIT(LR_CAP_MKNOD) | LR_CAP_BIT(LR_CAP_MAC_OVERRIDE))
/* securebits（内核 include/uapi/linux/securebits.h）：每一样后面一位是「锁住」 */
#define LR_SECBIT_NOROOT 0x01u
#define LR_SECBIT_NO_SETUID_FIXUP 0x04u
#define LR_SECBIT_KEEP_CAPS 0x10u
#define LR_SECBIT_KEEP_CAPS_LOCKED 0x20u
#define LR_SECBIT_NO_CAP_AMBIENT_RAISE 0x40u
#define LR_SECBIT_ALL 0x55u   /* 能设的那几样 */
#define LR_SECBIT_LOCKS 0xaau /* 它们的锁 */

/* 一个刚起来的假 root：全是 0、没有附加组、在最外面那一层；能力照 root 的（permitted、effective、限定集全有）。 */
void lr_creds_init(lr_creds_t *c);
/* 起点不是 root 的（leanroot -i uid:gid）：四组 uid / gid 设好之后调 —— 不是 0 的什么能力都没有（限定集照旧全有） */
void lr_creds_start(lr_creds_t *c, uint32_t uid, uint32_t gid);
/* 深拷贝（fork / clone）。内存不够回 -1（dst 照样是一份可用的、没有附加组的）。 */
int lr_creds_copy(lr_creds_t *dst, const lr_creds_t *src);
void lr_creds_free(lr_creds_t *c);
/* 一个程序文件的能力（security.capability；内核 cpu_vfs_cap_data）：permitted、inheritable、带不带 effective 那一位 */
typedef struct {
  uint64_t prm, inh;
  int eff;
} lr_fcaps_t;
/* execve：保存的、文件系统的跟着有效的走；能力照内核 cap_bprm_creds_from_file 重算（setuid 位在 ptrace 下本来就不生效，不管它）：
   permitted = 文件给的（限定集 & fP | 可继承 & fI）、是那一层的 0 的话（securebits 没 NOROOT）= 限定集 | 可继承，再并上 ambient；
   effective = 文件带 effective 或者有效 uid 是那一层的 0 ? permitted : ambient。有文件能力的 ambient 清掉；no_new_privs 的拿不到原来没有的。
   keepcaps 清掉。fc 是 NULL = 文件没有能力。回 0；文件要的 permitted 给不全、又带 effective 的回 -EPERM（内核也不让它跑），c 不动。
   *secure：这一回 exec 算不算「提了权」（AT_SECURE） */
long lr_creds_exec(lr_creds_t *c, const lr_fcaps_t *fc, int *secure);

/* 改哪一族、怎么改 */
enum { LR_ID_UID = 0, LR_ID_GID = 1 };
enum { LR_SET = 0, LR_SETRE = 1, LR_SETRES = 2, LR_SETFS = 3 };

/*
 * set{u,g}id / setre{u,g}id / setres{u,g}id / setfs{u,g}id。参数照系统调用的顺序（用不到的给 LR_ID_UNCHANGED），是**自己那一层里**的数：
 * 先照 ns 的表翻成最外面那一层的，翻不出来 -EINVAL（setfs* 什么都不改）。
 * 回系统调用的返回值：0 / -EPERM / -EINVAL；setfs* 永远回改之前那个 fs id（自己那一层里看的；内核就这么定的，失败也是）。
 * 在里面那一层的，uid 改了之后能力照内核 cap_emulate_setxuid 跟着变（离开那一层的 0 就没了）。
 */
long lr_creds_setid(lr_creds_t *c, int which, int how, uint32_t a, uint32_t b, uint32_t d);
/*
 * uid / gid 是自己那一层里的数：翻不出来 -EINVAL（内核 chown_common 先查这个）。「有特权」= 在自己那一层有能力、而且文件的属主
 * 在这一层里翻得出来（内核 capable_wrt_inode_uidgid）。
 * chown 一族在假身份下的答案（真的属主一个都不改：文件全归 App 那一个真 uid）。uid / gid 是系统调用的那两个参数（-1 = 不改）。
 * 有特权（有效 uid 是 0）一律 0。没有特权的照内核 chown_ok 的规矩（文件当成没记过的 —— 归 root，lr_owner_chown 的 cur = NULL）。
 * 原来只要开了 -0 就一律回 0：`su guest` 之后 `chown root 文件` 也「成」。
 */
long lr_creds_chown(const lr_creds_t *c, uint32_t uid, uint32_t gid);

/* ── 文件的属主──────────────────────────────────────────────
 * 真文件全归 App 那一个宿主 uid。原来谁问都答「是你的」、chown 不记。现在 chown 了的、客体里新建的记下来（宿主上那个文件的扩展属性
 * LR_OWNER_XATTR；存不了扩展属性的 —— Linux 上的符号链接、FIFO、套接字 —— 这一趟会话里记在内存里，按 (dev, ino)），stat 报记下的；
 * 没记过的（rootfs 自带的、老环境里的文件、App 在宿主那边写的文件）**归最外面那一层的 root**（0 / 0 —— 2026-11-20 起；
 * 原来谁问都答「是你的」，降了权的照样读写 /etc/shadow、/root）。所以 root（0 / 0）建的不用记。数都是最外面那一层的（kuid / kgid）。
 * 下面各个函数的 owner / cur / dir / victim / rec 传 NULL 都是「没记过」= 归 root。 */
typedef struct {
  uint32_t uid, gid;
} lr_owner_t;
#define LR_OWNER_XATTR "user.leanroot.owner"
#define LR_OWNER_LEN 12 /* "LRo1" + uid + gid（小端） */
void lr_owner_encode(const lr_owner_t *o, unsigned char out[LR_OWNER_LEN]);
/* 读回来的那几个字节是不是一份属主（是 1、*o 填好） */
int lr_owner_decode(const void *buf, long n, lr_owner_t *o);
/* 内存里那张表（存不了扩展属性的）：记、查（有 1）、忘（删了） */
void lr_owner_mem_set(uint64_t dev, uint64_t ino, const lr_owner_t *o);
int lr_owner_mem_get(uint64_t dev, uint64_t ino, lr_owner_t *o);
void lr_owner_mem_forget(uint64_t dev, uint64_t ino);
/* stat 报的属主（照问的那个那一层翻）：rec 是记下的（NULL = 没记过 → root） */
void lr_owner_show(const lr_creds_t *reader, const lr_owner_t *rec, uint32_t *uid, uint32_t *gid);
/* 这一份跟「没记过」一样（0 / 0）：新建的不用记 */
int lr_owner_is_default(const lr_owner_t *o);
/* 新建的文件归谁：建的那个的 fsuid；属组是它的 fsgid，上级目录带 setgid 位的话是上级目录的属组（dir：上级目录记下的属主，NULL = 没记过） */
lr_owner_t lr_owner_new(const lr_creds_t *c, const lr_owner_t *dir, uint32_t dir_mode);
/* chown（内核 chown_ok / chgrp_ok）：cur 是文件现在的属主（NULL = 没记过 → root）。uid / gid 是 c 那一层里的数（-1 不改）：
   翻不出来 -EINVAL；属主是自己、改成的还是自己 / 改成自己在的组的行；在自己那一层有 CAP_CHOWN、文件的属主属组在这一层翻得出来的行；
   别的 -EPERM。成了 *out 是改完的属主 */
long lr_owner_chown(const lr_creds_t *c, const lr_owner_t *cur, uint32_t uid, uint32_t gid, lr_owner_t *out);
/* chown 之后的权限位（内核 ATTR_KILL_SUID / setattr_should_drop_sgid）：不是目录的去掉 setuid；setgid 带组执行位的、或者 c 不在文件原来的组里
   又没有 CAP_FSETID 的也去掉。cur 是改之前的属主 */
uint32_t lr_owner_chown_mode(const lr_creds_t *c, const lr_owner_t *cur, uint32_t mode);
/* chmod（内核 setattr_prepare）：不是属主、又没有 CAP_FOWNER（文件的属主在这一层翻得出来）→ -EPERM；
   不在文件的属组里、又没有 CAP_FSETID 的 → *mode 去掉 S_ISGID。cur 同上 */
long lr_owner_chmod(const lr_creds_t *c, const lr_owner_t *cur, uint32_t *mode);
/* setuid / setgid 的程序（内核 bprm_fill_uid）：没设 no_new_privs、不在 nosuid 的一层上、程序的属主属组在这一层翻得出来 ——
   setuid 位：有效 uid 成了属主；setgid 带组执行位：有效 gid 成了属组。在 lr_creds_exec 之前调（能力照新的有效 uid 算）。owner NULL = 没记过（root 的）。
   回 1 = 身份换了（内核 cap_bprm_creds_from_file 的 id_changed、euid != 真 uid 那几条 —— AT_SECURE） */
int lr_creds_exec_setid(lr_creds_t *c, const lr_owner_t *owner, uint32_t mode, int nosuid);

/* ── 文件权限照身份拦（内核 fs/namei.c 的 generic_permission / may_delete、fs/attr.c、kernel/signal.c 的 kill_ok_by_cred）──
 * 客体的文件在宿主上全归 App 那一个 uid，宿主内核拦不住降了权的客体：平台在系统调用那一下照这里的规矩自己拦（owner：记下的属主，NULL = 没记过 → root 的，
 * 跟 stat 报的一样）。mode 带文件类型那几位（S_IFDIR 之类）。 */
#define LR_MAY_EXEC 1
#define LR_MAY_WRITE 2
#define LR_MAY_READ 4
/* generic_permission：属主 / 属组 / 别人那三位（属主是自己就只看属主位，属组对得上就只看属组位）；不够的看 CAP_DAC_OVERRIDE（执行要文件有一个 x 位、
   目录不管）、CAP_DAC_READ_SEARCH（只读、目录的读和进）。回 0 / -EACCES */
long lr_perm(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode, int mask);
/* 这个身份平台可以一下都不查：fsuid 是最外面那一层的 0、三样能力（DAC_OVERRIDE、DAC_READ_SEARCH、FOWNER）都有 —— 内核也几乎不拦它
   （剩下的「执行谁都没有 x 的」平台照宿主的办）。 */
int lr_perm_trivial(const lr_creds_t *c);
/* 删 / 改名走一个目录项（may_delete）：目录要 w + x（EACCES）；粘滞位目录里不是文件的属主、也不是目录的属主、又没有 CAP_FOWNER 的 EPERM */
long lr_may_delete(const lr_creds_t *c, const lr_owner_t *dir, uint32_t dir_mode, const lr_owner_t *victim);
/* utimes / utimensat（内核 vfs_utimes → setattr_prepare）：给了具体时刻（explicit）的要是属主或者有 CAP_FOWNER（EPERM）；
   「改成现在」的属主、有 CAP_FOWNER 的行，不然要能写（EACCES） */
long lr_may_utimes(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode, int explicit_times);
/* 写 / 截断之后的权限位（内核 should_remove_suid：普通文件的 setuid、带组执行位的 setgid，写的那个对这个文件没有 CAP_FSETID 就去掉）。没变回原样 */
uint32_t lr_write_kill_mode(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode);
/* access / faccessat（不带 AT_EACCESS）用的身份：文件系统的换成真的 uid / gid；securebits 没有 NO_SETUID_FIXUP 的，真 uid 不是那一层的 0 能力清掉、
   是 0 的有效能力 = permitted（内核 access_override_creds）。dst 是 src 的一份浅拷贝（附加组共用，别 free） */
void lr_creds_for_access(lr_creds_t *dst, const lr_creds_t *src);
/* kill 一类（内核 kill_ok_by_cred）：发的那个的有效 / 真 uid 是收的那个的真 / 保存的 uid，或者在收的那个那一层有 CAP_KILL。回 1 = 许 */
int lr_kill_ok(const lr_creds_t *sender, const lr_creds_t *target);
/* 装 seccomp 过滤器（内核 seccomp_prepare_filter）：没设 no_new_privs、在自己那一层又没有 CAP_SYS_ADMIN 的 EACCES */
long lr_seccomp_may_filter(const lr_creds_t *c);

/* ── Extended attribute mapping (security.*, trusted.*, POSIX ACLs) ──────────
 * Unprivileged hosts reject writes to security.*, trusted.*, and POSIX ACLs.
 * Guest attributes under those names are stored under LR_XATTR_MAPPED + name;
 * attributes prefixed with LR_XATTR_PRIV are internal and hidden from guests. */
#define LR_XATTR_PRIV "user.leanroot."
#define LR_XATTR_MAPPED "user.leanroot.x."
#define LR_ACL_XATTR_ACCESS "system.posix_acl_access"
#define LR_ACL_XATTR_DEFAULT "system.posix_acl_default"
#define LR_ACL_XATTR_VERSION 2u
#define LR_ACL_UNDEFINED_ID 0xffffffffu
#define LR_ACL_USER_OBJ 0x01u
#define LR_ACL_USER 0x02u
#define LR_ACL_GROUP_OBJ 0x04u
#define LR_ACL_GROUP 0x08u
#define LR_ACL_MASK 0x10u
#define LR_ACL_OTHER 0x20u
#define LR_ACL_MAX_ENTRIES 128u
/* Map guest xattr name to host name. Returns 0 (pass-through), 1 (mapped),
 * -1 (internal/forbidden), or -2 (unsupported namespace -> EOPNOTSUPP). */
int lr_xattr_host_name(const char *guest, char *host, size_t n);
/* Map host xattr name to guest-visible name (NULL hides the attribute). */
const char *lr_xattr_guest_name(const lr_creds_t *c, const char *host);
/* Check write/remove permission for mapped xattrs (0 or -EPERM). */
long lr_xattr_may_write(const lr_creds_t *c, const lr_owner_t *owner, const char *guest);
/* Check read permission for mapped xattrs (1 if readable, 0 if hidden). */
int lr_xattr_may_read(const lr_creds_t *c, const char *guest);
/* Validate and convert a guest POSIX ACL xattr to outer-namespace format.
 * Sets *out_remove = 1 when a minimal access ACL or empty default ACL should
 * be removed from xattr storage. Returns byte count written or -errno. */
long lr_acl_to_disk(const lr_creds_t *c, const lr_owner_t *owner, int is_default,
                    const void *in, size_t in_len, uint32_t cur_mode, uint32_t *new_mode,
                    unsigned char *out, size_t out_cap, int *out_remove);
/* Convert a stored outer-namespace POSIX ACL xattr into caller namespace IDs. */
long lr_acl_from_disk(const lr_creds_t *c, const void *raw, size_t raw_len,
                      unsigned char *out, size_t out_cap);
/* Update ACL_USER_OBJ, ACL_MASK (or ACL_GROUP_OBJ), and ACL_OTHER for chmod(2). */
long lr_acl_chmod(unsigned char *buf, size_t len, uint32_t mode);
/* Compute inherited access ACL and file mode from a directory default ACL. */
long lr_acl_inherit(const void *def_raw, size_t def_len, uint32_t create_mode, int is_dir,
                    uint32_t *out_mode, unsigned char *out_acc, size_t out_cap, int *out_has_ext);
/* Evaluate DAC permissions using an optional POSIX access ACL (acl(5)). */
long lr_perm_acl(const lr_creds_t *c, const lr_owner_t *owner, uint32_t mode,
                 const void *acl_raw, size_t acl_len, int mask);
/* setxattr security.capability（内核 cap_convert_nscap）：头得是 v2（20 字节）或 v3（24 字节）—— 不然 -EINVAL；权限见上；
   在最外面那一层有 CAP_SETFCAP 的 v2 原样存，别的换成 v3、rootid = 设的那个那一层的 root（v3 自己带的 rootid 照它那一层翻）。回存的字节数 */
long lr_fcaps_to_disk(const lr_creds_t *c, const lr_owner_t *owner, const void *v, size_t n, unsigned char out[24]);
/* getxattr security.capability（内核 cap_inode_getsecurity）：rootid 在读的那个那一层翻得出来、又不是 0 → v3（rootid 翻过的）；
   rootid 是它那一层或上面哪一层的 root → v2；都不是 -EOVERFLOW；存着的坏了 -EINVAL。回字节数 */
long lr_fcaps_from_disk(const lr_creds_t *c, const void *raw, size_t n, unsigned char out[24]);
/* exec 时这个文件的能力算不算（内核 get_vfs_caps_from_disk）：认得的头、rootid 是这一层或上面哪一层的 root → 1、*fc 填好；不算 0 */
int lr_fcaps_for_exec(const lr_creds_t *c, const void *raw, size_t n, lr_fcaps_t *fc);

/* setgroups：没特权（见 lr_creds_may_setgroups）回 -EPERM；n 超过 LR_NGROUPS_MAX 回 -EINVAL；有哪个在自己那一层里翻不出来 -EINVAL；
   内存不够回 -ENOMEM（顺序照内核）。list 是自己那一层里的数 */
long lr_creds_setgroups(lr_creds_t *c, const uint32_t *list, size_t n);
/* 调 setgroups 够不够格（内核 may_setgroups：在自己那一层有能力、那一层 gid_map 写过而且 setgroups 没 deny） */
int lr_creds_may_setgroups(const lr_creds_t *c);
/* getgroups(size, …)：size 为 0 回个数；size 不够回 -EINVAL；够就回个数（调用方把 groups 拷过去 —— 一个一个用 lr_creds_show 翻）。 */
long lr_creds_getgroups(const lr_creds_t *c, long size);

/* ── 用户命名空间（userns.h）──────────────────────────────────── */
/* 最外面那一层的一个 id 在 c 那一层里看是几（getuid、stat 的属主……；翻不出来 65534）。which：LR_ID_UID / LR_ID_GID */
uint32_t lr_creds_show(const lr_creds_t *c, int which, uint32_t kid);
/* 在自己那一层有没有 cap 那一样能力（effective 里那一位） */
int lr_creds_capable(const lr_creds_t *c, int cap);
/* 在 target 那一层（NULL = 最外面那一层）有没有 cap（内核 cap_capable）：target 就是自己那一层 → 看自己的 effective；target 在自己下面、
   建它的（一路往上数到自己下面那一格）是自己的有效 uid → 有；别的没有 */
int lr_creds_ns_capable(const lr_creds_t *c, const lr_userns_t *target, int cap);

/* ── 能力的系统调用──────────────────────────────────────── */
/* capget / capset 头里的版本号 → 带几组（_LINUX_CAPABILITY_VERSION_1：1；_2、_3：2）；不认得的 0
   （调用方把 _3 那个数写回头里、回 -EINVAL —— capget 的数据指针是 NULL 时回 0） */
#define LR_CAP_VERSION_3 0x20080522u
int lr_caps_u32s(uint32_t version);
/* capset（内核 cap_capset）：新的 permitted 只能是原来的子集、effective 是新 permitted 的子集；inheritable 只能加原来 permitted 里有的
   （有 CAP_SETPCAP 的不限这一条），而且不出限定集。不够格 -EPERM。ambient 里不再同时在 permitted、inheritable 里的去掉。传进来的多余的位抹掉 */
long lr_creds_capset(lr_creds_t *c, uint64_t eff, uint64_t prm, uint64_t inh);
/* prctl 里管能力的那几个（PR_GET/SET_KEEPCAPS、PR_CAPBSET_READ/DROP、PR_GET/SET_SECUREBITS、PR_CAP_AMBIENT、PR_GET/SET_NO_NEW_PRIVS）：
   是 → *handled = 1，回 prctl 的返回值（照内核的检查顺序）；别的 *handled = 0 */
long lr_creds_prctl(lr_creds_t *c, long op, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, int *handled);
/* /proc/<pid>/status 里那几行（CapInh … CapAmb、NoNewPrivs 的值）：照内核的格式写进 out（%016llx），回写了多少 */
size_t lr_creds_status_caps(const lr_creds_t *c, char *out, size_t n);
/* unshare(CLONE_NEWUSER)、clone(CLONE_NEWUSER) 的孩子：c 换到新的一层（上一层是 c 现在那一层），在那一层里什么能力都有。
   chrooted：根不是挂载命名空间的根（内核 current_chrooted）。顺序照内核：层数满 -ENOSPC、chroot 过 -EPERM、有效 uid / gid 在现在这一层里
   翻不出来 -EPERM。线程数（-EINVAL）调用方先查。0 / -errno */
long lr_creds_unshare_user(lr_creds_t *c, int chrooted);
/* setns 进 target 那一层（NULL = 最外面那一层）：就是自己现在那一层 -EINVAL；在 target 里没能力 -EPERM。进去之后什么能力都有。
   线程数调用方先查（在「同一层」之后：两个都是 EINVAL，先后看不出来）。0 / -errno */
long lr_creds_setns_user(lr_creds_t *c, lr_userns_t *target);
/* 开 /proc/<pid>/uid_map、gid_map、setgroups 来写够不够格（proc 下那几个文件 0644、属主是那个进程的有效 uid）：
   自己的 fsuid 就是它的有效 uid，或者在自己那一层有能力、它的有效 uid / gid 在自己那一层翻得出来（CAP_DAC_OVERRIDE）。不够 -EACCES。
   setgroups 还要在那个进程那一层（ns）有能力（内核 proc_setgroups_open）。 */
long lr_creds_may_open_idfile(const lr_creds_t *opener, const lr_creds_t *target, int setgroups);
/* 写 /proc/<pid>/uid_map（which = LR_ID_UID）/ gid_map。ns：那个进程那一层（NULL：最外面那一层 —— 写不了）；opener：开这个文件那一刻的身份
   （内核看 file->f_cred —— 调用方开的时候抄一份留着）；writer：现在写的这个。off：写到哪儿了。成了回 n；不成 -errno，顺序照内核：
   最外面那一层 -EPERM；开的人不在这一层也不在上一层 -EPERM；off 不是 0、太长（一页）-EINVAL；写过了 -EPERM；开的人在这一层没能力 -EPERM；
   格式 -EINVAL；不够格（只映射自己的一个 id 谁都行 —— gid 还得先 deny 了 setgroups；别的要在上一层有能力；映射上一层的 0 还得建的时候
   在上一层有能力）-EPERM；上一层翻不过去 -EPERM。 */
long lr_creds_write_map(lr_userns_t *ns, int which, const lr_creds_t *opener, const lr_creds_t *writer, const char *buf, size_t n, long long off);
/* （which = LR_UNS_PROJID 的是 projid_map：照内核不要能力 —— 开的人在这一层或上一层、只写一次、上一层翻得过去就行） */

/* ── 别的命名空间（userns.h 的 lr_nsobj_t）──────────────────────────────── */
/* nsfs 的 ioctl（NS_GET_USERNS、NS_GET_PARENT）给不给那一层的句柄（内核 ns_get_owner）：owner 是 c 那一层、或者在它下面 —— 往上拿的 EPERM */
int lr_creds_sees(const lr_creds_t *c, const lr_userns_t *owner);
/* sethostname / setdomainname（内核 kernel/sys.c）：在那个 UTS 命名空间归的那一层没能力 -EPERM，太长 -EINVAL；成了写进 uts */
long lr_creds_set_uts(const lr_creds_t *c, lr_nsobj_t *uts, int domain, const char *name, size_t len);
/* setns 进一个别的种类的命名空间（UTS / IPC / cgroup……）：要在它归的那一层、自己这一层都有能力（内核 utsns_install 那几个），不够 -EPERM */
long lr_creds_setns_ok(const lr_creds_t *c, const lr_userns_t *owner);

/* ── time 命名空间（lr_nsobj_t 的 toff / tfrozen）──────────────────────────
 * 一个进程两个指针：自己在的那个（钟照它的偏移）、孩子进的那个（time_for_children）。unshare(CLONE_NEWTIME) 只换后一个（照它抄偏移），
 * fork 出来的孩子（不带 CLONE_VM 的）两个都是它；exec 那一下自己也进；setns 两个都换、当场生效。有进程进去过的偏移就定死了。NULL = 最初那一个（偏移 0、定死的） */
/* clk 那个钟在 tns 里的偏移（纳秒）：MONOTONIC / _RAW / _COARSE 用 monotonic 那一个，BOOTTIME / BOOTTIME_ALARM 用 boottime 那一个，别的 0 */
long long lr_timens_off(const lr_nsobj_t *tns, int clk);
/* /proc/<pid>/timens_offsets 读出来的样子（那个进程的 time_for_children；内核 proc_timens_show_offsets 的格式），回写了多少字节 */
size_t lr_timens_show(const lr_nsobj_t *tnsc, char *out, size_t n);
/* 写 /proc/<pid>/timens_offsets（内核 timens_offsets_write + proc_timens_set_offset）：off 不是 0、一页以上 EINVAL；一行一个「钟 秒 纳秒」
   （钟是 monotonic / boottime 或者 1 / 7，纳秒不出界，最多两行）—— 不对 EINVAL；开的人在那个命名空间归的那一层没有 CAP_SYS_TIME -EPERM；
   偏移太大、或者加上现在的钟成了负的 / 太大的 -ERANGE；有进程进去过了（最初那一个也算）-EACCES。now_mono / now_boot：现在那两个钟（纳秒）。成了回 n */
long lr_timens_write(lr_nsobj_t *tnsc, const lr_creds_t *opener, const char *buf, size_t n, long long off, long long now_mono, long long now_boot);
/* setns 进一个 time 命名空间（内核 timens_install）：要在它归的那一层、自己这一层都有 CAP_SYS_ADMIN（-EPERM）；多线程 -EUSERS（调用方先查） */
long lr_timens_setns_ok(const lr_creds_t *c, const lr_nsobj_t *tns);

/* ── pid 命名空间（内核 kernel/pid_namespace.c、pid.c）───────────────────────
   一层一个对象（LR_NS_PID；NULL = 最初那一层，第 0 层、号就是平台自己的号）。进程记两个：自己在的（定了就不变）、孩子进的；
   每条线程记它在每一层的号（平台自己存）。规矩：新的一层只能挂在「自己在的那一层」下面（孩子进的那个已经换过了 EINVAL）、最多 32 层（ENOSPC）；
   一层的号从 1 起，拿到 1 的是这一层的 init，它退了这一层就不再给号（ENOMEM）；setns 只换孩子进的那个，只能进自己在的或者它下面的 */
#define LR_PIDNS_MAX 32
static inline int lr_pidns_level(const lr_nsobj_t *ns) { return ns ? ns->plevel : 0; }
/* unshare(CLONE_NEWPID) / clone(CLONE_NEWPID) 要的新一层（内核 copy_pid_ns + create_pid_namespace）：children 跟 active 不是同一个 EINVAL、
   太深 ENOSPC；owner 是建它的那一刻那条线程所在的用户命名空间。*err 填 -errno */
lr_nsobj_t *lr_pidns_new(lr_nsobj_t *active, lr_nsobj_t *children, lr_userns_t *owner, long *err);
/* ns 那一层给一个新号（1 号退了 -ENOMEM） */
long lr_pidns_alloc(lr_nsobj_t *ns);
/* ns 在 level 那一层的祖先（level 是它自己那一层就是它；0 = 最初那一层 NULL） */
lr_nsobj_t *lr_pidns_at(lr_nsobj_t *ns, int level);
/* anc 是 ns 自己或者它上面的（NULL 是所有的上面） */
int lr_pidns_covers(const lr_nsobj_t *anc, const lr_nsobj_t *ns);
/* setns(fd, CLONE_NEWPID)（内核 pidns_install）：target 归的那一层、自己这一层都要 CAP_SYS_ADMIN（EPERM）；target 得是 active 自己或者它下面的（EINVAL） */
long lr_pidns_setns_ok(const lr_creds_t *c, const lr_nsobj_t *active, const lr_nsobj_t *target);
/* 发给一层的 init 的信号（内核 sig_task_ignored 的 SIGNAL_UNKILLABLE 那一条）：没装处理函数（handler_dfl）的丢掉 —— 除非是从上面那几层发来的 SIGKILL / SIGSTOP
   （from_above：发的那个在 init 那一层看不见）。回 1 = 丢掉 */
int lr_pidns_init_drops(int sig, int handler_dfl, int from_above);

/* ─── 网络命名空间────────────────────────────────────────────────
   平台自己那一个（最初那一个）照旧是宿主的网；别的网络命名空间里只有 lo。里面的 socket 绑的是宿主上 127.0.0.1 / ::1 的一个临时端口，
   这里一张表记「哪一个命名空间、TCP 还是 UDP、客体眼里的端口 → 宿主上的端口」：里面的程序互相连得上、跟外面的端口各管各的、外面连不进来。
   地址一律是 Linux 的 sockaddr（族两字节小端、端口大端；v4 地址从 4 起，v6 从 8 起）。端口都是主机序 */
#define LR_NLO_UP 1   /* lo 起着 */
#define LR_NLO_ADDR 2 /* 起来过一次：127.0.0.1 挂上了（再放下来也还在 —— 内核 inetdev_event 的 NETDEV_UP） */
#define LR_NP_TCP 1
#define LR_NP_UDP 2
enum { LR_NA_NONE = -1, LR_NA_OTHER = 0, LR_NA_LOOP = 1, LR_NA_ANY = 2 };
int lr_netns_addr_kind(const uint8_t *sa, size_t len); /* 不是 v4 / v6（或者短了）：LR_NA_NONE */
int lr_netns_sa_v4(const uint8_t *sa, size_t len);     /* v4，或者 v6 里的 v4 映射地址 */
uint16_t lr_netns_sa_port(const uint8_t *sa);
void lr_netns_sa_set_port(uint8_t *sa, uint16_t port);
/* bind 之前：*gport 填客体要的端口；地址不是本机的 EADDRNOTAVAIL、这个命名空间里这个端口有人占着 EADDRINUSE。sa 改成宿主上该绑的那个
   （本机地址、端口 0；v6 的「任意」而且不是只收 v6 的（dual）保持「任意」—— v4 的也得连得上）。*any：客体绑的是「任意」。
   ::1 只在 lo 起着的时候有（起来挂上、放下来摘掉；127.0.0.1 不管起没起都绑得上 —— 实测） */
long lr_netns_bind_prep(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, int dual, uint16_t *gport, int *any);
/* 宿主上绑好了（hport）：记下。gport 是 0 的取宿主那个号（跟这个命名空间里已有的撞了往后挪）。回客体眼里的端口；0 = 刚被别人占了 */
uint16_t lr_netns_port_add(const lr_nsobj_t *ns, int proto, uint16_t gport, uint16_t hport, uintptr_t key);
/*：带上客体绑的地址（sa 原样、dual：v6 的「任意」也收 v4）、SO_REUSEADDR(1) / SO_REUSEPORT(2)、建它的 uid（SO_REUSEPORT 要同一个用户）。
   bind_prep_r：同一个地址同一个端口能复用的 *share 填那一组的宿主端口（sa 的端口就填它 —— 平台照它绑，不另挑）；「任意」跟具体地址重叠的、复用不了的 EADDRINUSE */
long lr_netns_bind_prep_r(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, int dual, int reuse, uint32_t uid, uint16_t *gport, int *any, uint16_t *share);
uint16_t lr_netns_port_add_at(const lr_nsobj_t *ns, int proto, uint16_t gport, uint16_t hport, uintptr_t key, const uint8_t *gsa, size_t glen, int dual, int reuse, uint32_t uid);
void lr_netns_port_listen(uintptr_t key); /* listen 了（SO_REUSEADDR 的绑跟监听着的冲突） */
/* 连出去的：记下客体给 connect 的那个地址（getpeername 报它 ——「任意」上听的那个宿主上是 127.0.0.1；接进来的那一头报本地地址也看它） */
void lr_netns_port_dst(uintptr_t key, const uint8_t *gsa, size_t len);
size_t lr_netns_dst_key(uintptr_t key, uint8_t *sa, size_t cap); /* 回长度；没记 0 */
/* 接进来的那一头的本地地址（已经 sa_back 过）：对面（宿主端口 peer_hport）连的是哪个地址就报哪个（「任意」上听的：连 127.0.0.9 就是 127.0.0.9）。改了回 1 */
int lr_netns_local_fix(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t peer_hport);
void lr_netns_port_gone(uintptr_t key);
/* 描述符没了（平台清理的时候）：连出去过的、监听过的 TCP 那一条先留着（宿主上的端口可能还在 TIME_WAIT —— 先关的那一头；监听的那个：接进来的那几条还占着它的端口），
   key 换成 0；别的摘掉。留着的：bind 撞上了平台去宿主上试绑（lr_netns_port_reap），/proc/net 列连出去的那几条（lr_netns_lingering） */
void lr_netns_port_closed(uintptr_t key);
void lr_netns_port_drop(const lr_nsobj_t *ns, int proto, uint16_t gport); /* 那一条（平台看出来宿主上那个端口已经没人了） */
/* bind 撞上了：这个端口上没有描述符了的那几条（port_closed 留下的）问 held（宿主上带不带 SO_REUSEADDR 试绑 —— reuse）、已经没人占着的摘掉。回摘了几条 */
int lr_netns_port_reap(const lr_nsobj_t *ns, int proto, uint16_t gport, int (*held)(uint16_t hport, int reuse), int reuse);
int lr_netns_port_find(const lr_nsobj_t *ns, int proto, uint16_t gport); /* 宿主端口；0 = 没有 */
/* connect / sendto / sendmsg 的目标：lo 没有地址（从来没起来过）、不是本机的地址 ENETUNREACH；有人绑着：sa 改成宿主上那个、回 0；没人：TCP ECONNREFUSED。
   别的回正数（sa 已经改成本机地址，端口由平台填它自己的那个 —— 分三种）：
   LR_ND_SILENT 数据报发进黑洞（lo 放下来了：内核那边包发不出去、谁也不知道）；
   LR_ND_REFUSE 数据报、没人绑着：发给平台的「回绝」那个（宿主上一个 connect 着它自己的 UDP socket —— 别人发来的它不收，宿主内核回 ICMP：
     connect 着的那一头下一下 ECONNREFUSED，跟内核一样；没 connect 的照旧什么都不知道）；
   LR_ND_SINK TCP、lo 放下来了：连平台的「接不进来」的那个（宿主上 backlog 0、队列已经塞满的监听 socket —— SYN 被宿主内核扔掉，照它自己的规矩重发、
     等到超时：阻塞的照常等、非阻塞的 EINPROGRESS、SO_SNDTIMEO / TCP_SYNCNT 都算；原来当场 ETIMEDOUT）。端口 0 的数据报 EINVAL。*gport 填客体要的端口 */
enum { LR_ND_SILENT = 1, LR_ND_REFUSE = 2, LR_ND_SINK = 3 };
long lr_netns_dest(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t *gport);
/* UDP 这个端口刚有人绑上了：这个命名空间里 connect 着这个端口的那几个（连的时候没人、发去了「回绝」那个；或者原来那个关了）
   要在宿主上重新 connect 到新的那个 —— 回它们的 key 和当时 connect 给的地址（客体的写法，最多 28 字节；平台拿去再走一遍 lr_netns_dest） */
size_t lr_netns_udp_peers(const lr_nsobj_t *ns, uint16_t gport, uintptr_t *keys, uint8_t (*dsa)[28], size_t *dlen, size_t cap);
/* 宿主报回来的地址（getsockname / getpeername / accept / recvfrom）：本机或「任意」地址上、表里有的宿主端口换回客体的 */
void lr_netns_sa_back(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len);

/* 网卡（ioctl 的 SIOCGIF*、SIOCGIFCONF、/proc/net/dev 的排版宿主中立共用；有哪几块平台给 —— 别的网络命名空间里是 lo 和建的 veth：lr_netns_ifs） */
typedef struct {
  char name[16];
  int index, flags, mtu, hwfam, txq;
  uint32_t addr, mask; /* 主机序；addr 0 = 没有 IPv4 地址（有好几个的：那块网卡上第一个主地址） */
  uint8_t hw[6];       /* 硬件地址（lo 全 0；rtnetlink 的 IFLA_ADDRESS） */
  uint8_t partial;     /* 照宿主现问出来的（安卓最外面那一层）：rtnetlink 只报知道的那几样（不编 qdisc、队列数、GSO 那些） */
  uint8_t hwlen;       /* partial 的：硬件地址几个字节（0 = 没有 / 问不到：不报 IFLA_ADDRESS） */
  uint8_t veth;        /* Interface kind: LR_IFK_NONE, LR_IFK_VETH, LR_IFK_DUMMY, or LR_IFK_BRIDGE. */
  uint8_t ever;        /* Non-zero once the interface has been brought up (qdisc noqueue vs noop). */
  int link;            /* veth peer ifindex (0 for non-veth devices). */
  int link_nsid;       /* veth peer netnsid (-1 if in the same netns or non-veth). */
  uint64_t st[4];      /* rx packets, tx packets, rx bytes, tx bytes. */
  int master;          /* Master bridge ifindex (0 if unenslaved). */
} lr_netif_t;
enum { LR_IFK_NONE = 0, LR_IFK_VETH = 1, LR_IFK_DUMMY = 2, LR_IFK_BRIDGE = 3 };
#define LR_NETIF_MAX 32 /* 别的网络命名空间里最多报几块 */
int lr_netns_ifs(const lr_nsobj_t *ns, lr_netif_t *out, int cap); /* 回几块（lo 是第一块；后面照号从小到大） */
/* struct ifreq（64 位的布局：名字 16 字节、联合体从 16 起，一共 40）上的读的那几条：0 / -errno；不认识的回 1 */
long lr_netif_ioctl(const lr_netif_t *ifs, int n, unsigned long req, uint8_t ifr[40]);
/* SIOCGIFCONF：有 IPv4 地址的那几块写进 out（最多 cap 字节，整条整条地写），回写了多少；out 是 NULL：回要多少 */
int lr_netif_conf(const lr_netif_t *ifs, int n, uint8_t *out, int cap);
int lr_netif_dev_text(const lr_netif_t *ifs, int n, char *buf, size_t cap); /* /proc/net/dev */
/* /proc/net/{tcp,tcp6,udp,udp6,unix}：netstat、lsof -i、ss（sock_diag 用不了的时候）读的。有哪几个 socket、各是什么样平台给（leanroot 问宿主上的 socket，
   非 Linux 宿主看自己的 socket 表），这里照内核的排版印（tcp4_seq_show / tcp6_seq_show / udp4_format_sock / __ip6_dgram_sock_seq_show / unix_seq_show）。
   族、类型、状态都是 Linux 的数（非 Linux 平台上 AF_INET6 值不同）。内核指针一律印 0（%pK 对没权限的就是这样）；sl、计时器、引用数、rto 那几列照常见的值填 */
#define LR_PN_AF_UNIX 1
#define LR_PN_AF_INET 2
#define LR_PN_AF_INET6 10
enum { LR_PN_TCP, LR_PN_TCP6, LR_PN_UDP, LR_PN_UDP6, LR_PN_UNIX };
typedef struct {
  int family, type;             /* Linux 的族（上面那三个）、类型（1 流 / 2 数据报 / 5 seqpacket） */
  uint8_t laddr[16], raddr[16]; /* 网络序；v4 用前 4 个字节 */
  uint16_t lport, rport;        /* 主机序 */
  int state;                    /* TCP：内核的状态号（1 ESTABLISHED、5 FIN_WAIT2、7 CLOSE、8 CLOSE_WAIT、10 LISTEN …）；UDP：1 连上、7 没连；unix：10 监听着、1 连上、7 别的 */
  uint32_t txq, rxq, uid;       /* uid：读的那一个那一层用户命名空间里看 */
  unsigned long ino;
  int ulen;                     /* unix 的名字几个字节（0 = 没名字）；抽象名字 upath[0] == 0 */
  char upath[108];
  /* 下面这几样有：SOCK_DIAG（ss）要、还没 accept 的那一行要（/proc/net 不报这几格） */
  uint32_t backlog;    /* 监听着的：listen 给的 backlog（SOCK_DIAG 的发队列那一格） */
  uint64_t acked;      /* TCP：对面确认收到了的字节（还没被 accept 的那一头的收队列就是它） */
  unsigned long peer;  /* unix：对面的 inode（0 = 没有 / 不知道） */
  uint8_t shut;        /* 关了哪一半（sk_shutdown：1 收、2 发） */
  uint8_t tw;          /* TIME_WAIT 的（内核里只剩一个小的 timewait 结构：没有描述符、uid 0；/proc/net 的印法少几格） */
} lr_pnent_t;
/* 还没被 accept 的连接：内核里是一个完整的 socket、只是还没有描述符（inode 0、uid 是监听的那个的、收队列是对面写过来的）——
   平台看不见它，可连上它的那一头是看得见的：那一头连着一个监听着的、对面那一行又没有 —— 那一行就是还在 accept 队列里的。补在 v 后面（最多补到 cap），回一共几行 */
size_t lr_procnet_unaccepted(lr_pnent_t *v, size_t n, size_t cap);
/* Unix 的对面是谁（SOCK_DIAG 的 PEER）—— 平台不知道的（peer 是 0）照看得见的配：socketpair 的两头（都没名字、inode 挨着）；
   连到一个名字上的跟 accept 出来的（名字是监听的那个的）按 inode 的先后一对一对配，多出来的连上去的那几个算在监听的那个的 accept 队列里（收队列加一）。
   pn[i]：第 i 行连着的话对面的名字（客体眼里的，同 upath 的写法；len 0 = 没名字） */
typedef struct {
  char name[108];
  int len;
} lr_pnpeer_t;
void lr_procnet_unix_pair(lr_pnent_t *v, const lr_pnpeer_t *pn, size_t n);
/* TIME_WAIT 的那几行：这个命名空间里连出去过、已经没有描述符了（v 里没有它的 inode）、宿主上那个端口还被占着（held 回 1）的 ——
   先关的那一头。对面那一行还在 CLOSE_WAIT 的是 FIN_WAIT2（孤儿：完整的 socket、只是没描述符）。宿主上已经没人占着的那一条顺手摘掉。补进 out，回几行 */
/* key_is_ino：表里认 socket 的那个号就是 inode（leanroot 中描述符关闭后待清理才摘除 —— v 里没有它就算关了）；不是的（其他宿主在关闭时自行清理）只看 key 是不是 0 */
size_t lr_netns_lingering(const lr_nsobj_t *ns, const lr_pnent_t *v, size_t n, lr_pnent_t *out, size_t cap, int (*held)(uint16_t hport), int key_is_ino);
/* 哪一个文件、那几个 socket（不属于这个文件的、内核那边不在表里的 —— 没绑的 UDP、绑了没监听没连的 TCP —— 自己跳过）：malloc 的文本，失败 NULL */
char *lr_procnet_text(int which, const lr_pnent_t *v, size_t n);
/* SIOCSIFFLAGS（只改得了起没起）：要在那个命名空间的属主那一层有 CAP_NET_ADMIN（先查这个，内核 dev_ioctl 一样）、没有的网卡 ENODEV */
long lr_netns_setflags(lr_nsobj_t *ns, const lr_creds_t *c, const uint8_t ifr[40]);
/* 改网卡的那几条 ioctl（busybox 的 ip link set、ifconfig 走这条）：SIOCSIFFLAGS（起落）、SIOCSIFNAME、SIOCSIFMTU、SIOCSIFHWADDR（veth），
   SIOCSIFADDR / SIOCSIFNETMASK / SIOCSIFBRDADDR（照内核 devinet_ioctl：标签就是网卡名的那个地址 —— 没有的 SIOCSIFADDR 新加、掩码照老式分类）。
   权限先查（属主那一层 CAP_NET_ADMIN）、没有的网卡 ENODEV。别的回 -EINVAL（平台只拿这几条来调） */
long lr_netns_setif(lr_nsobj_t *ns, const lr_creds_t *c, unsigned long req, const uint8_t ifr[40]);
#define LR_NETIF_SET_REQ(r) ((r) == 0x8914 || (r) == 0x8916 || (r) == 0x891a || (r) == 0x891c || (r) == 0x8922 || (r) == 0x8923 || (r) == 0x8924)
/* lo 起来 / 放下来（SIOCSIFFLAGS、rtnetlink 的 RTM_NEWLINK 都走这里；权限调用方查过了） */
void lr_netns_set_up(lr_nsobj_t *ns, int up);

/* ─── 网络命名空间里的网卡、地址、路由、事件──────────────────────────────
   原来别的网络命名空间里只有 lo、改不了地址 / 路由、建不了网卡、不发事件。现在每个命名空间一份：
   · 网卡：lo（号 1；起没起还是 ns->nlo）+ 建的 veth（一对：对面可以在别的命名空间；号在各自的命名空间里从 2 起挑、挪过去的照旧用原来的号、撞了另挑）。
     载波：两头都起着才有。挪进别的命名空间（IFLA_NET_NS_PID / FD）先放下来、地址全丢；删一头两头一起没；命名空间没了里面的 veth 连对面一起删。
   · 地址（只做 v4）：照内核 __inet_insert_ifa 排（主地址照 scope 插、同一网段的第二个是 secondary 排最后），加的时候照 fib_add_ifaddr 补路由
     （本机的 /32 进 local 表 —— 不管起没起；起着的再加网段（lo 上的是 local 类型、别的进 main 表）和广播），删的时候照 fib_del_ifaddr 倒着删。
     lo 第一次起来自动挂 127.0.0.1/8（原来那个 LR_NLO_ADDR）。
   · 路由（只做 v4）：local（255）、main（254）两张表（还有客体自己指定的别的表号 —— 只记着、dump 报，查路由不用）；网卡放下来 scope 不是 host 的那几条悄悄没了
     （内核 fib_sync_down_dev：不发事件）、local 类型的留着。查路由（route get、连 / 发的时候挑出口和来源地址）：两张表合在一起最长前缀，同样长 local 表的先。
   · 事件：照内核的次序排进一个队列（ip monitor 那几组：LINK、IPV4_IFADDR、IPV4_ROUTE、IPV6_IFADDR、IPV6_ROUTE），rtnl.c 的 lr_rtnl_deliver 取走、拼好、交给订阅了的 socket。
   · 连得通吗（lr_netns_dest）：目标是本机的（这个命名空间 local 表里的）—— 照旧在这里面的端口表里找；走 veth 的 —— 对面那个命名空间里目标是本机地址、
     两头都起着、对面有回来的路由：在那边的端口表里找（这一头的来源地址照路由挑：prefsrc 或者出口网卡上的地址）；不然包丢了（TCP 等到超时、UDP 石沉大海）。
     计数是估的：TCP 连一次握手三个包、带地址发一个数据报一个包，照走的那几块网卡记（连上之后 send / recv 的不数 —— 当前实现不经过这里）。
   地址、端口都是主机序。错误号是宿主的（照 creds.c 别的地方：非 Linux 宿主调用方再翻） */
typedef struct {
  int ifindex;
  uint32_t local, address, bcast; /* bcast 0 = 没给（不报 IFA_BROADCAST） */
  uint8_t plen, scope, flags;     /* flags：IFA_F_SECONDARY 0x01、IFA_F_PERMANENT 0x80 */
  char label[16];
  uint32_t stamp;                 /* 加上的时刻（百分之一秒，CLOCK_MONOTONIC）：IFA_CACHEINFO */
} lr_naddr_t;
typedef struct {
  uint8_t table, type, proto, scope, dlen;
  uint8_t flags;                  /* rtm_flags：RTNH_F_LINKDOWN（16，出口是没载波的 veth）—— 取的时候现算 */
  uint32_t dst, prefsrc, gw;
  int oif;
  uint32_t prio;
} lr_nroute_t;
typedef struct {
  int ifindex;
  uint8_t addr[16];
  uint8_t plen, scope, flags, proto;
  uint32_t stamp;
} lr_naddr6_t;
typedef struct {
  uint8_t table, type, proto, scope, dlen, flags;
  uint8_t dst[16], prefsrc[16], gw[16];
  int has_prefsrc, has_gw;
  int oif;
  uint32_t prio;
} lr_nroute6_t;
typedef struct {
  const lr_nsobj_t *ns; /* 发给这个命名空间里订阅了的 */
  int type;             /* RTM_NEWLINK 16 / DELLINK 17 / NEWADDR 20 / DELADDR 21 / NEWROUTE 24 / DELROUTE 25 */
  int group;            /* RTNLGRP_*：1 LINK、5 IPV4_IFADDR、7 IPV4_ROUTE、9 IPV6_IFADDR、11 IPV6_ROUTE */
  int v6lo;             /* ::1 的那两种（地址 / 路由；内容平台不用给） */
  uint32_t seq, pid;    /* 请求直接引起的：照请求的；内核自己补的 0 */
  uint32_t change;      /* NEWLINK 的 ifi_change */
  lr_netif_t link;
  lr_naddr_t addr;
  lr_nroute_t rt;
  uint8_t is_v6;        /* Non-zero when addr6 or rt6 carries the event payload. */
  lr_naddr6_t addr6;
  lr_nroute6_t rt6;
} lr_nev_t;
/* 地址 / 路由一份（dump 的次序：地址照网卡号、同一块照链表；路由 main 在 local 前、各自照目标从小到大）。回一共几条（可能比 cap 多） */
size_t lr_netcfg_addrs(const lr_nsobj_t *ns, lr_naddr_t *out, size_t cap);
size_t lr_netcfg_routes(const lr_nsobj_t *ns, lr_nroute_t *out, size_t cap);
int lr_netcfg_table_exists(const lr_nsobj_t *ns, int table); /* 表建过没有（放过路由才有：strict dump 按表要的） */
/* IPv6 address and route table queries for a child network namespace. */
size_t lr_netcfg_addrs6(const lr_nsobj_t *ns, lr_naddr6_t *out, size_t cap);
size_t lr_netcfg_routes6(const lr_nsobj_t *ns, lr_nroute6_t *out, size_t cap);
int lr_netcfg_table6_exists(const lr_nsobj_t *ns, int table);
/* 加 / 删地址（RTM_NEWADDR / DELADDR，权限调用方查过）。nlflags：NLM_F_EXCL / NLM_F_REPLACE。删：local 0 = 不看、label 空 = 不看、plen 照给的 */
long lr_netcfg_addr_add(lr_nsobj_t *ns, const lr_naddr_t *a, int nlflags, uint32_t seq, uint32_t pid);
long lr_netcfg_addr_del(lr_nsobj_t *ns, const lr_naddr_t *a, int has_local, int has_addr, uint32_t seq, uint32_t pid);
long lr_netcfg_addr6_add(lr_nsobj_t *ns, const lr_naddr6_t *a, int nlflags, uint32_t seq, uint32_t pid);
long lr_netcfg_addr6_del(lr_nsobj_t *ns, const lr_naddr6_t *a, uint32_t seq, uint32_t pid);
/* 加 / 删路由（RTM_NEWROUTE / DELROUTE）。删：type / proto / scope / oif / gw / prio / prefsrc 是 0（scope 是 255）的不看 */
long lr_netcfg_route_add(lr_nsobj_t *ns, const lr_nroute_t *r, int nlflags, uint32_t seq, uint32_t pid);
long lr_netcfg_route_del(lr_nsobj_t *ns, const lr_nroute_t *r, uint32_t seq, uint32_t pid);
long lr_netcfg_route6_add(lr_nsobj_t *ns, const lr_nroute6_t *r, int nlflags, uint32_t seq, uint32_t pid);
long lr_netcfg_route6_del(lr_nsobj_t *ns, const lr_nroute6_t *r, uint32_t seq, uint32_t pid);
/* 查路由（route get）：回 0 填 *out（type、table 照内核 route get 报 254、oif（本机的是 lo）、prefsrc 是挑出来的来源地址、gw）；-ENETUNREACH / -EHOSTUNREACH / -EACCES / -EINVAL */
long lr_netcfg_lookup(const lr_nsobj_t *ns, uint32_t dst, lr_nroute_t *out);
long lr_netcfg_lookup6(const lr_nsobj_t *ns, const uint8_t dst[16], lr_nroute6_t *out);
/* 网卡。建一对 veth（name / peer 空 = veth%d；peer_ns 是 NULL = 跟 ns 同一个；成了回 ns 里那一头的号）、改（起落、改名、MTU、硬件地址、挪进 to）、删 */
long lr_netcfg_veth_add(lr_nsobj_t *ns, const char *name, const char *peer, lr_nsobj_t *peer_ns, const uint8_t *hw, const uint8_t *peer_hw, int mtu, uint32_t seq, uint32_t pid);
long lr_netcfg_dummy_add(lr_nsobj_t *ns, const char *name, const uint8_t *hw, int mtu, uint32_t seq, uint32_t pid);
long lr_netcfg_bridge_add(lr_nsobj_t *ns, const char *name, const uint8_t *hw, int mtu, uint32_t seq, uint32_t pid);
typedef struct {
  int up;               /* -1 不动；0 / 1 */
  const char *name;     /* NULL 不动 */
  int mtu;              /* 0 不动 */
  const uint8_t *hw;    /* NULL 不动（6 个字节） */
  lr_nsobj_t *to;       /* 挪进这个（NULL 不挪） */
  int move;             /* 要挪（to 是 NULL = 最外面那一个：挪不了 EPERM） */
  int master;           /* Bridge ifindex when has_master is non-zero (0 detaches). */
  int has_master;       /* Non-zero to apply master field. */
} lr_nlinkset_t;
long lr_netcfg_link_set(lr_nsobj_t *ns, int index, const lr_nlinkset_t *how, uint32_t seq, uint32_t pid);
long lr_netcfg_link_del(lr_nsobj_t *ns, int index, uint32_t seq, uint32_t pid);
int lr_netcfg_index_of(const lr_nsobj_t *ns, const char *name); /* 0 = 没有 */
/* 事件取走（最多 cap 条；回几条）。有没有待发的（不拿锁看一眼） */
size_t lr_netcfg_take_events(lr_nev_t *out, size_t cap);
int lr_netcfg_events_pending(void);
void lr_netcfg_set_v6(int v6); /* 宿主有没有 IPv6（lo 起落的时候发不发 ::1 的那两个事件；平台开头设一次） */
/* 连出去 / 发数据报那一刻挑的来源地址记到那个 socket 上（fix：connect 的 —— 「任意」绑的从此就是这个地址；不然只当报给对面的来源）。src 0 不动 */
void lr_netns_port_src(uintptr_t key, uint32_t src, int fix);
void lr_netns_port_src6(uintptr_t key, int fam, const uint8_t src[16], int fix);
/* 同 lr_netns_dest，再报这一趟挑的来源地址（*src，主机序；本机 127.x 的报 0） */
long lr_netns_dest_src(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t *gport, uint32_t *src);
long lr_netns_dest_src6(const lr_nsobj_t *ns, int proto, uint8_t *sa, size_t len, uint16_t *gport, int *src_fam, uint8_t src[16]);

/* #! 行（内核的 binfmt_script）：纯逻辑解析（leanroot 的 syscalls.c 直接调用），规矩见 creds.c 那段。
   buf：文件开头 LR_BINPRM_BUF 个字节（不够的补 0）。返回 1 = 是脚本（*interp malloc；*arg malloc 或 NULL）；0 = 不是 #! 开头；
   负数 = 宿主的 -errno（ENOEXEC / EACCES / ENOMEM —— 非 Linux 宿主调用方自行换成 Linux 错误号） */
#define LR_BINPRM_BUF 256
#define LR_BINFMT_MAX_SCRIPTS 5 /* 一层 #! 套一层，最多 5 层脚本，第 6 层 ELOOP（内核 exec_binprm 的 depth > 5；6.18 上量的） */
int lr_binfmt_line(const unsigned char *buf, char **interp, char **arg);

#endif
