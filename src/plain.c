#include <stdio.h>
#include <string.h>
#include <poll.h>

#include "ui.h"

static int plain_init(void) { return 0; }
static void plain_cleanup(void) {}

static void plain_message(enum ox_color clr, const char *text) {
	(void)clr;
	printf("%s\n", text);
}

static void plain_status(const char *text) {
	printf("ox: %s\n", text);
}

static void plain_users(const char *list) {
	printf("--- users ---\n%s-------------\n", list);
}

static int plain_input(char *buf, int size, int timeout_ms) {
	struct pollfd pfd = { .fd = 0, .events = POLLIN };

	int r = poll(&pfd, 1, timeout_ms);
	if (r <= 0)
		return 0;

	if (!fgets(buf, size, stdin))
		return -1;

	size_t n = strlen(buf);
	if (n > 0 && buf[n - 1] == '\n')
		buf[--n] = '\0';

	return n > 0 ? 1 : 0;
}

const struct ox_ui plain_ui = {
	.init    = plain_init,
	.cleanup = plain_cleanup,
	.message = plain_message,
	.status  = plain_status,
	.users   = plain_users,
	.input   = plain_input,
};