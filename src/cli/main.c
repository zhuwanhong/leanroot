/* Thin CLI entry point for leanroot.
 *
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */
#include <stdio.h>
#include <string.h>

#include "cli_internal.h"
#include "cow.h"
#include "ipcd.h"
#include "leanroot/leanroot.h"
#include "tracer.h"

int main(int argc, char **argv) {
  /* Host-side copy-on-write maintenance subcommands (do not spawn a guest). */
  if (argc >= 2 && strncmp(argv[1], "--cow-", 6) == 0) {
    return lr_cow_main(argc, argv);
  }
  if (argc >= 2 && strcmp(argv[1], "--ipc-daemon") == 0) {
    return lr_ipcd_main(argc, argv);
  }

  char errbuf[512];
  lr_cli_t *cli = lr_cli_parse(argc, argv, errbuf, sizeof errbuf);
  if (!cli) {
    fprintf(stderr, "leanroot error: %s\n%s", errbuf, errbuf[0] ? "\n" : "");
    return 1;
  }
  if (cli->show_version) {
    printf("leanroot %s (Apache-2.0 OR MIT)\n", LEANROOT_VERSION_STRING);
    lr_cli_free(cli);
    return 0;
  }

  lr_tracer_t t;
  if (lr_tracer_init(&t, cli) != 0) {
    fprintf(stderr, "leanroot error: bad environment\n");
    lr_cli_free(cli);
    return 1;
  }
  int rc = lr_tracer_run(&t);
  lr_tracer_free(&t);
  lr_cli_free(cli);
  return rc;
}
