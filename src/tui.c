#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ncurses.h>

#include "ui.h"
#include "protocol.h"

static WINDOW *win_bar;
static WINDOW *win_chat;
static WINDOW *win_status;
static WINDOW *win_input;

static char input_buf[OX_MAX_MSG];
static int input_pos;
static int input_scroll;

static char users_text[256];
static char bar_text[256];

enum {
	PAIR_SYSTEM = 1,
	PAIR_CHAT,
	PAIR_DM,
	PAIR_E2EE,
	PAIR_ERR,
	PAIR_SELF,
	PAIR_BAR,
	PAIR_PROMPT,
	PAIR_HINT,
};

static void init_colors(void) {
	start_color();
	use_default_colors();

	init_pair(PAIR_SYSTEM, COLOR_CYAN,    -1);
	init_pair(PAIR_CHAT,   COLOR_WHITE,   -1);
	init_pair(PAIR_DM,     COLOR_MAGENTA, -1);
	init_pair(PAIR_E2EE,   COLOR_GREEN,   -1);
	init_pair(PAIR_ERR,    COLOR_RED,     -1);
	init_pair(PAIR_SELF,   COLOR_WHITE,   -1);
	init_pair(PAIR_BAR,    COLOR_WHITE,   COLOR_BLUE);
	init_pair(PAIR_PROMPT, COLOR_GREEN,   -1);
	init_pair(PAIR_HINT,   COLOR_CYAN,    -1);
}

static int color_for(enum ox_color clr) {
	switch (clr) {
	case OX_CLR_SYSTEM: return PAIR_SYSTEM;
	case OX_CLR_CHAT:   return PAIR_CHAT;
	case OX_CLR_DM:     return PAIR_DM;
	case OX_CLR_E2EE:   return PAIR_E2EE;
	case OX_CLR_ERR:    return PAIR_ERR;
	case OX_CLR_SELF:   return PAIR_SELF;
	default:            return PAIR_CHAT;
	}
}

/*
 * bar(1)  chat(h-3)  status(1)  input(1)
 * input is always the last line — cursor stays here
 */
static void create_windows(void) {
	int h = LINES;
	int w = COLS;

	win_bar    = newwin(1, w, 0, 0);
	win_chat   = newwin(h - 3, w, 1, 0);
	win_status = newwin(1, w, h - 2, 0);
	win_input  = newwin(1, w, h - 1, 0);

	scrollok(win_chat, TRUE);
	keypad(win_input, TRUE);
}

static void destroy_windows(void) {
	WINDOW **w[] = { &win_bar, &win_chat, &win_status, &win_input };

	for (int i = 0; i < 4; i++) {
		if (*w[i])
			delwin(*w[i]);
		*w[i] = NULL;
	}
}

static void draw_bar(void) {
	werase(win_bar);
	wbkgd(win_bar, COLOR_PAIR(PAIR_BAR) | A_BOLD);

	mvwprintw(win_bar, 0, 1, " ox ");

	if (bar_text[0]) {
		wattroff(win_bar, A_BOLD);
		wprintw(win_bar, " %s", bar_text);
	}

	wnoutrefresh(win_bar);
}

struct cmd_hint {
	const char *cmd;
	const char *desc;
};

static const struct cmd_hint hints[] = {
	{ "/msg",      "<user> <text>" },
	{ "/m",        "<user> <text>" },
	{ "/join",     "<#channel>" },
	{ "/j",        "<#channel>" },
	{ "/channels", "" },
	{ "/ch",       "" },
	{ "/list",     "" },
	{ "/l",        "" },
	{ "/quit",     "" },
	{ "/q",        "" },
	{ "/?",        "" },
};

static void draw_status(void) {
	werase(win_status);
	wbkgd(win_status, COLOR_PAIR(PAIR_BAR));

	/* when typing a command, show hints instead of users */
	if (input_buf[0] == '/') {
		int len = strlen(input_buf);
		int col = 1;

		for (int i = 0; i < (int)(sizeof(hints) / sizeof(hints[0])); i++) {
			if (strncmp(hints[i].cmd, input_buf, len) != 0)
				continue;

			wattron(win_status, A_BOLD);
			mvwprintw(win_status, 0, col, "%s", hints[i].cmd);
			wattroff(win_status, A_BOLD);
			col += strlen(hints[i].cmd);

			if (hints[i].desc[0]) {
				wprintw(win_status, " %s", hints[i].desc);
				col += 1 + strlen(hints[i].desc);
			}
			col += 2;
		}
	} else if (users_text[0]) {
		mvwprintw(win_status, 0, 1, " %s", users_text);
	}

	wnoutrefresh(win_status);
}

static void draw_input(void) {
	werase(win_input);

	wattron(win_input, COLOR_PAIR(PAIR_PROMPT) | A_BOLD);
	mvwaddstr(win_input, 0, 0, "> ");
	wattroff(win_input, COLOR_PAIR(PAIR_PROMPT) | A_BOLD);

	int maxw = COLS - 3;

	if (input_pos - input_scroll >= maxw)
		input_scroll = input_pos - maxw + 1;
	if (input_pos < input_scroll)
		input_scroll = input_pos;

	int show = strlen(input_buf + input_scroll);
	if (show > maxw)
		show = maxw;

	if (input_buf[0] == '/')
		wattron(win_input, COLOR_PAIR(PAIR_HINT));

	mvwaddnstr(win_input, 0, 2, input_buf + input_scroll, show);

	if (input_buf[0] == '/')
		wattroff(win_input, COLOR_PAIR(PAIR_HINT));

	wmove(win_input, 0, 2 + input_pos - input_scroll);

	/* status first, then input last → cursor stays on input */
	draw_status();
	wnoutrefresh(win_input);
	doupdate();
}

static void redraw_all(void) {
	clear();
	refresh();

	destroy_windows();
	create_windows();

	draw_bar();
	draw_input();
}

static int tui_init(void) {
	initscr();
	cbreak();
	noecho();
	nonl();
	curs_set(1);

	if (has_colors())
		init_colors();

	input_buf[0] = '\0';
	input_pos = 0;
	input_scroll = 0;

	create_windows();
	draw_bar();
	draw_input();

	return 0;
}

static void tui_cleanup(void) {
	destroy_windows();
	endwin();
}

static const char *prefix_for(enum ox_color clr) {
	switch (clr) {
	case OX_CLR_E2EE:   return "[*] ";
	case OX_CLR_ERR:    return " !  ";
	case OX_CLR_SYSTEM: return " -- ";
	default:            return "";
	}
}

static void tui_message(enum ox_color clr, const char *text) {
	int pair = color_for(clr);
	const char *pfx = prefix_for(clr);

	wattron(win_chat, COLOR_PAIR(pair));

	if (clr == OX_CLR_E2EE || clr == OX_CLR_ERR)
		wattron(win_chat, A_BOLD);

	if (pfx[0])
		waddstr(win_chat, pfx);

	waddstr(win_chat, text);
	waddch(win_chat, '\n');

	if (clr == OX_CLR_E2EE || clr == OX_CLR_ERR)
		wattroff(win_chat, A_BOLD);

	wattroff(win_chat, COLOR_PAIR(pair));
	wnoutrefresh(win_chat);

	draw_input();
}

static void tui_status(const char *text) {
	snprintf(bar_text, sizeof(bar_text), "%s", text);
	draw_bar();
	draw_input();
}

static void tui_users(const char *list) {
	snprintf(users_text, sizeof(users_text), "%s", list);

	for (char *p = users_text; *p; p++) {
		if (*p == '\n')
			*p = ' ';
	}

	int n = strlen(users_text);
	while (n > 0 && users_text[n - 1] == ' ')
		users_text[--n] = '\0';

	draw_input();
}

static void input_insert(int ch) {
	int len = strlen(input_buf);

	if (len >= OX_MAX_MSG - 1)
		return;

	memmove(input_buf + input_pos + 1,
		input_buf + input_pos,
		len - input_pos + 1);

	input_buf[input_pos++] = ch;
}

static void input_backspace(void) {
	if (input_pos == 0)
		return;

	int len = strlen(input_buf);

	memmove(input_buf + input_pos - 1,
		input_buf + input_pos,
		len - input_pos + 1);

	input_pos--;
}

static void input_delete(void) {
	int len = strlen(input_buf);

	if (input_pos >= len)
		return;

	memmove(input_buf + input_pos,
		input_buf + input_pos + 1,
		len - input_pos);
}

static void input_clear(void) {
	input_buf[0] = '\0';
	input_pos = 0;
	input_scroll = 0;
}

static void tab_complete(void) {
	if (input_buf[0] != '/')
		return;

	int len = strlen(input_buf);

	for (int i = 0; i < (int)(sizeof(hints) / sizeof(hints[0])); i++) {
		if (strncmp(hints[i].cmd, input_buf, len) != 0)
			continue;
		snprintf(input_buf, sizeof(input_buf), "%s ", hints[i].cmd);
		input_pos = strlen(input_buf);
		break;
	}
}

static int tui_input(char *buf, int size, int timeout_ms) {
	wtimeout(win_input, timeout_ms);

	int ch = wgetch(win_input);
	if (ch == ERR)
		return 0;

	switch (ch) {
	case '\r':
	case KEY_ENTER:
		if (input_buf[0] == '\0')
			return 0;
		snprintf(buf, size, "%s", input_buf);
		input_clear();
		draw_input();
		return 1;

	case KEY_BACKSPACE:
	case 127:
	case 8:
		input_backspace();
		break;

	case KEY_DC:
		input_delete();
		break;

	case KEY_LEFT:
		if (input_pos > 0) input_pos--;
		break;

	case KEY_RIGHT:
		if (input_pos < (int)strlen(input_buf)) input_pos++;
		break;

	case KEY_HOME:
	case 1:
		input_pos = 0;
		break;

	case KEY_END:
	case 5:
		input_pos = strlen(input_buf);
		break;

	case 21:
		input_clear();
		break;

	case 11:
		input_buf[input_pos] = '\0';
		break;

	case 23:
		while (input_pos > 0 && input_buf[input_pos - 1] == ' ')
			input_backspace();
		while (input_pos > 0 && input_buf[input_pos - 1] != ' ')
			input_backspace();
		break;

	case 9:
		tab_complete();
		break;

	case KEY_RESIZE:
		redraw_all();
		return 0;

	default:
		if (ch >= 32 && ch < 127)
			input_insert(ch);
		break;
	}

	draw_input();
	return 0;
}

const struct ox_ui tui_ui = {
	.init    = tui_init,
	.cleanup = tui_cleanup,
	.message = tui_message,
	.status  = tui_status,
	.users   = tui_users,
	.input   = tui_input,
};