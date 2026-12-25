// 够不够得着 rootfs 外面：相对路径的硬链接 / 执行。参数：<做什么> <路径…>
//   link <旧路径> <新路径>     link，然后试着读、写那个新名字
//   linkat <旧路径> <新路径>   linkat(AT_FDCWD, …, 0)
//   exec <路径>                execve
// 曾经：`link("../../<rootfs 外面的文件>", "/tmp/x")` 在 -l 下由 tracer **自己**把那个文件 rename 进 l2s 仓库
// （相对路径是「宿主上的 cwd + 原样的路径」，".." 由内核照宿主去解），/tmp/x 读得到、写得进宿主上 rootfs 外面的文件。
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc >= 4 && (strcmp(argv[1], "link") == 0 || strcmp(argv[1], "linkat") == 0)) {
    int rc = strcmp(argv[1], "link") == 0 ? link(argv[2], argv[3]) : linkat(AT_FDCWD, argv[2], AT_FDCWD, argv[3], 0);
    printf("%s: %s\n", argv[1], rc == 0 ? "ok" : strerrorname_np(errno));
    char b[64] = {0};
    int fd = open(argv[3], O_RDONLY);
    if (fd >= 0) { if (read(fd, b, 63)) {} close(fd); b[strcspn(b, "\n")] = 0; printf("读新名字: %s\n", b); }
    else printf("读新名字: %s\n", strerrorname_np(errno));
    fd = open(argv[3], O_WRONLY | O_APPEND);
    if (fd >= 0) { if (write(fd, "PWNED\n", 6)) {} close(fd); printf("写新名字: ok\n"); }
    else printf("写新名字: %s\n", strerrorname_np(errno));
    return 0;
  }
  if (argc >= 3 && strcmp(argv[1], "exec") == 0) {
    char *av[] = { argv[2], NULL };
    execv(argv[2], av);
    printf("exec: %s\n", strerrorname_np(errno));
    return 0;
  }
  return 2;
}
