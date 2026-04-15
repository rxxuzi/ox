#ifndef OX_UI_H
#define OX_UI_H

#include <stdarg.h>

enum ox_color {
	OX_CLR_NONE,
	OX_CLR_SYSTEM,	/* joins, leaves, status */
	OX_CLR_CHAT,	/* normal messages */
	OX_CLR_DM,	/* direct messages */
	OX_CLR_E2EE,	/* encrypted messages */
	OX_CLR_ERR,	/* errors */
	OX_CLR_SELF,	/* own messages echoed back */
};

struct ox_ui {
	int  (*init)(void);
	void (*cleanup)(void);
	void (*message)(enum ox_color clr, const char *text);
	void (*status)(const char *text);
	void (*users)(const char *list);
	int  (*input)(char *buf, int size, int timeout_ms);
};

extern const struct ox_ui plain_ui;
extern const struct ox_ui tui_ui;

#endif