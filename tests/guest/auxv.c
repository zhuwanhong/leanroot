#include <stdio.h>
#include <sys/auxv.h>
#include <time.h>
#include <unistd.h>
int main(void) {
  printf("AT_PAGESZ=%lu sysconf=%ld\n", getauxval(AT_PAGESZ), sysconf(_SC_PAGESIZE));
  printf("AT_EXECFN=%s\n", (char *)getauxval(AT_EXECFN));
  printf("AT_UID=%lu AT_EUID=%lu AT_GID=%lu AT_EGID=%lu\n", getauxval(AT_UID), getauxval(AT_EUID), getauxval(AT_GID), getauxval(AT_EGID));
  printf("AT_SYSINFO_EHDR=%s AT_CLKTCK=%lu\n", getauxval(AT_SYSINFO_EHDR) ? "present" : "absent", getauxval(AT_CLKTCK));
  struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); printf("clock ok=%d\n", ts.tv_sec > 0);
  return 0;
}
