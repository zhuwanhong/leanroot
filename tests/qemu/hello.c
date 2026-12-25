#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
static void *th(void *a) { return a; }
int main(void) { pthread_t t; void *r = 0; pthread_create(&t, 0, th, (void *)42); pthread_join(t, &r); printf("hello pagesize=%ld thread=%ld\n", sysconf(_SC_PAGESIZE), (long)r); return 0; }
