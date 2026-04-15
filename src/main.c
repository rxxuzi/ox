#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ui.h"

#ifndef OX_BUILD
#define OX_BUILD "ox/dev"
#endif

extern int cmd_serve(int argc, char **argv);
extern int cmd_connect(int argc, char **argv, const struct ox_ui *ui);

static int cmd_cert(void) {
	printf("generating self-signed cert ...\n");

	int r = system(
		"openssl req -x509 -newkey ec "
		"-pkeyopt ec_paramgen_curve:prime256v1 "
		"-keyout server.key -out server.crt "
		"-days 365 -nodes -subj '/CN=ox' 2>&1");

	if (r == 0)
		printf("wrote server.crt, server.key\n");
	return r;
}

static void usage(void) {
	fprintf(stderr,
		"ox — secure chat (%s)\n\n"
		"  ox serve   <pw> [cert key port]\n"
		"  ox connect <n> <pw> [host port ca] [-q]\n"
		"  ox cert\n"
		"  ox version\n", OX_BUILD);
}

static int has_flag(int argc, char **argv, const char *flag) {
	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], flag) == 0)
			return 1;
	}
	return 0;
}

static int strip_flag(int argc, char **argv, const char *flag) {
	int out = 0;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], flag) != 0)
			argv[out++] = argv[i];
	}
	return out;
}

int main(int argc, char **argv) {
	if (argc < 2) {
		usage();
		return 1;
	}

	const char *cmd = argv[1];

	if (strcmp(cmd, "serve") == 0 || strcmp(cmd, "s") == 0)
		return cmd_serve(argc - 2, argv + 2);

	if (strcmp(cmd, "connect") == 0 || strcmp(cmd, "c") == 0) {
		int nargs = argc - 2;
		char **args = argv + 2;

		const struct ox_ui *u = &tui_ui;

		if (has_flag(nargs, args, "-q")) {
			u = &plain_ui;
			nargs = strip_flag(nargs, args, "-q");
		}

		return cmd_connect(nargs, args, u);
	}

	if (strcmp(cmd, "cert") == 0)
		return cmd_cert();

	if (strcmp(cmd, "version") == 0 || strcmp(cmd, "v") == 0 ||
	    strcmp(cmd, "-v") == 0 || strcmp(cmd, "--version") == 0) {
		puts(OX_BUILD);
		return 0;
	}

	if (strcmp(cmd, "help") == 0 || strcmp(cmd, "-h") == 0 ||
	    strcmp(cmd, "--help") == 0) {
		usage();
		return 0;
	}

	fprintf(stderr, "ox: unknown command '%s'\n", cmd);
	usage();
	return 1;
}