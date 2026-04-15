#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <poll.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "protocol.h"
#include "net.h"
#include "crypto.h"
#include "ui.h"

static volatile sig_atomic_t running = 1;
static int quit_clean;
static struct ox_keypair my_keys;
static const struct ox_ui *ui;

static char my_chan[OX_MAX_CHAN];
static char my_conn[128];

struct peerkey {
	char	name[OX_MAX_NAME];
	uint8_t	pub[OX_KEY_LEN];
	int	up;
};

static struct peerkey keyring[OX_MAX_USERS];

static void on_signal(int sig) { (void)sig; running = 0; }

static int tcp_connect(const char *host, const char *port) {
	struct addrinfo hints = {0}, *res;

	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;

	if (getaddrinfo(host, port, &hints, &res) != 0)
		return -1;

	int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
	if (fd < 0) {
		freeaddrinfo(res);
		return -1;
	}

	if (connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
		close(fd);
		freeaddrinfo(res);
		return -1;
	}
	freeaddrinfo(res);

	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &(int){1}, sizeof(int));
	return fd;
}

static SSL_CTX *make_ctx(const char *ca) {
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());

	if (!ctx)
		return NULL;

	SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);

	if (SSL_CTX_load_verify_locations(ctx, ca, NULL) <= 0) {
		fprintf(stderr, "warning: can't load CA\n");
		SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	}
	return ctx;
}

static int do_hello(SSL *ssl) {
	if (ox_send(ssl, OX_HELLO, OX_VERSION, strlen(OX_VERSION)) < 0)
		return -1;

	uint8_t type;
	char buf[OX_MAX_MSG + 1];
	uint16_t len;

	if (ox_recv(ssl, &type, buf, &len) < 0)
		return -1;

	buf[len] = '\0';

	if (type == OX_ERR) {
		ui->message(OX_CLR_ERR, buf);
		return -1;
	}
	if (type != OX_HELLO)
		return -1;

	return 0;
}

static int do_auth(SSL *ssl, const char *pw) {
	if (ox_send(ssl, OX_AUTH, pw, strlen(pw)) < 0)
		return -1;

	uint8_t type;
	char buf[OX_MAX_MSG + 1];
	uint16_t len;

	if (ox_recv(ssl, &type, buf, &len) < 0)
		return -1;

	if (type == OX_AUTH_OK)
		return 0;

	buf[len] = '\0';
	ui->message(OX_CLR_ERR, buf);
	return -1;
}

static void store_key(const char *name, const uint8_t *pub) {
	int empty = -1;

	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (keyring[i].up && strcmp(keyring[i].name, name) == 0) {
			memcpy(keyring[i].pub, pub, OX_KEY_LEN);
			return;
		}
		if (!keyring[i].up && empty < 0)
			empty = i;
	}

	if (empty < 0)
		return;

	size_t n = strlen(name);
	if (n >= OX_MAX_NAME)
		n = OX_MAX_NAME - 1;

	memcpy(keyring[empty].name, name, n);
	keyring[empty].name[n] = '\0';
	memcpy(keyring[empty].pub, pub, OX_KEY_LEN);
	keyring[empty].up = 1;
}

static const uint8_t *find_key(const char *name) {
	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (keyring[i].up && strcmp(keyring[i].name, name) == 0)
			return keyring[i].pub;
	}
	return NULL;
}

static int parse_dm_args(const char *input, char *target,
			 size_t tsize, const char **text) {
	const char *p = input;

	while (*p && *p != ' ') p++;
	while (*p == ' ') p++;

	const char *name = p;
	while (*p && *p != ' ') p++;

	size_t nlen = p - name;
	if (nlen == 0 || nlen >= tsize) {
		ui->message(OX_CLR_ERR, "usage: /msg <user> <text>");
		return -1;
	}

	while (*p == ' ') p++;
	if (!*p) {
		ui->message(OX_CLR_ERR, "usage: /msg <user> <text>");
		return -1;
	}

	memcpy(target, name, nlen);
	target[nlen] = '\0';
	*text = p;
	return 0;
}

static void send_dm(SSL *ssl, const char *input) {
	char target[OX_MAX_NAME];
	const char *text;

	if (parse_dm_args(input, target, sizeof(target), &text) < 0)
		return;

	const uint8_t *pub = find_key(target);
	if (!pub) {
		char msg[64];
		snprintf(msg, sizeof(msg), "no e2ee key for %s", target);
		ui->message(OX_CLR_ERR, msg);
		return;
	}

	uint8_t sym[OX_KEY_LEN];

	if (ox_derive(my_keys.priv, pub, sym) < 0) {
		ui->message(OX_CLR_ERR, "key derivation failed");
		return;
	}

	size_t tlen = strlen(text);
	uint8_t ct[OX_NONCE_LEN + OX_MAX_MSG + OX_TAG_LEN];
	int ctlen = ox_seal(sym, text, tlen, ct);

	OPENSSL_cleanse(sym, sizeof(sym));

	if (ctlen < 0) {
		ui->message(OX_CLR_ERR, "encrypt failed");
		return;
	}

	size_t nlen = strlen(target);
	if (nlen + 1 + ctlen > OX_MAX_MSG)
		return;

	char payload[OX_MAX_MSG];

	memcpy(payload, target, nlen);
	payload[nlen] = '\0';
	memcpy(payload + nlen + 1, ct, ctlen);

	ox_send(ssl, OX_EDM, payload, nlen + 1 + ctlen);

	char echo[OX_MAX_MSG];
	snprintf(echo, sizeof(echo), "(e2ee -> %s) %s", target, text);
	ui->message(OX_CLR_E2EE, echo);
}

static void on_pubkey(const char *buf, uint16_t len) {
	const char *sep = memchr(buf, '\0', len);
	if (!sep)
		return;

	int koff = (int)(sep + 1 - buf);
	if (len - koff != OX_KEY_LEN)
		return;

	store_key(buf, (const uint8_t *)(sep + 1));

	char msg[64];
	snprintf(msg, sizeof(msg), "e2ee key: %s", buf);
	ui->message(OX_CLR_SYSTEM, msg);
}

static void on_edm(const char *buf, uint16_t len) {
	const char *sep = memchr(buf, '\0', len);
	if (!sep)
		return;

	const char *sender = buf;
	const uint8_t *blob = (const uint8_t *)(sep + 1);
	int bloblen = (int)(len - (uint16_t)(blob - (const uint8_t *)buf));

	if (bloblen < OX_SEAL_OVERHEAD)
		return;

	const uint8_t *pub = find_key(sender);
	if (!pub) {
		ui->message(OX_CLR_ERR, "no e2ee key for sender");
		return;
	}

	uint8_t sym[OX_KEY_LEN];

	if (ox_derive(my_keys.priv, pub, sym) < 0)
		return;

	char plain[OX_MAX_MSG + 1];
	int plen = ox_open(sym, blob, bloblen, plain);

	OPENSSL_cleanse(sym, sizeof(sym));

	if (plen < 0) {
		ui->message(OX_CLR_ERR, "e2ee decrypt failed");
		return;
	}

	plain[plen] = '\0';

	char display[OX_MAX_MSG * 2 + OX_MAX_NAME];
	snprintf(display, sizeof(display), "[%s] %s", sender, plain);
	ui->message(OX_CLR_E2EE, display);
}

static void handle_recv(SSL *ssl) {
	uint8_t type;
	char buf[OX_MAX_MSG + 1];
	uint16_t len;

	if (ox_recv(ssl, &type, buf, &len) < 0) {
		ui->message(OX_CLR_ERR, "lost connection");
		running = 0;
		return;
	}
	buf[len] = '\0';

	switch (type) {
	case OX_PING:	ox_send_ping(ssl, OX_PONG); break;
	case OX_MSG:	ui->message(OX_CLR_CHAT, buf); break;
	case OX_DM:	ui->message(OX_CLR_DM, buf); break;
	case OX_LIST:	ui->users(buf); break;
	case OX_PUBKEY:	on_pubkey(buf, len); break;
	case OX_EDM:	on_edm(buf, len); break;
	case OX_CHAN: {
		/* list response has newlines, switch confirmation doesn't */
		if (memchr(buf, '\n', len)) {
			ui->message(OX_CLR_SYSTEM, "channels:");
			ui->message(OX_CLR_SYSTEM, buf);
		} else {
			size_t clen = len < OX_MAX_CHAN - 1 ? len : OX_MAX_CHAN - 1;
			memcpy(my_chan, buf, clen);
			my_chan[clen] = '\0';
			char st[256];
			snprintf(st, sizeof(st), "%s  %s", my_chan, my_conn);
			ui->status(st);
			char note[64];
			snprintf(note, sizeof(note), "switched to %s", my_chan);
			ui->message(OX_CLR_SYSTEM, note);
			ox_send(ssl, OX_LIST, NULL, 0);
		}
		break;
	}
	case OX_ERR:	ui->message(OX_CLR_ERR, buf); break;
	}
}

struct cmd {
	const char *name;
	const char *alias;
	int pfx;
};

static const struct cmd cmds[] = {
	{ "/quit",     "/q",  0 },
	{ "/list",     "/l",  0 },
	{ "/help",     "/?",  0 },
	{ "/channels", "/ch", 0 },
	{ "/msg ",     "/m ", 1 },
	{ "/join ",    "/j ", 1 },
};

enum { CMD_QUIT, CMD_LIST, CMD_HELP, CMD_CHANS, CMD_MSG, CMD_JOIN, CMD_NONE };

static int match_cmd(const char *line) {
	for (int i = 0; i < (int)(sizeof(cmds) / sizeof(cmds[0])); i++) {
		if (cmds[i].pfx) {
			if (strncmp(line, cmds[i].name, strlen(cmds[i].name)) == 0 ||
			    strncmp(line, cmds[i].alias, strlen(cmds[i].alias)) == 0)
				return i;
		} else {
			if (strcmp(line, cmds[i].name) == 0 ||
			    strcmp(line, cmds[i].alias) == 0)
				return i;
		}
	}
	return CMD_NONE;
}

static int handle_input(SSL *ssl, const char *line, size_t n) {
	switch (match_cmd(line)) {
	case CMD_QUIT:
		ox_send(ssl, OX_LEAVE, NULL, 0);
		quit_clean = 1;
		return 1;

	case CMD_LIST:
		ox_send(ssl, OX_LIST, NULL, 0);
		break;

	case CMD_HELP:
		ui->message(OX_CLR_SYSTEM,
			"/msg      (/m)  <user> <text>  e2ee dm");
		ui->message(OX_CLR_SYSTEM,
			"/join     (/j)  <#channel>     switch channel");
		ui->message(OX_CLR_SYSTEM,
			"/channels (/ch)                list channels");
		ui->message(OX_CLR_SYSTEM,
			"/list     (/l)                 users in channel");
		ui->message(OX_CLR_SYSTEM,
			"/quit     (/q)                 disconnect");
		ui->message(OX_CLR_SYSTEM,
			"/?                             this help");
		break;

	case CMD_CHANS:
		ox_send(ssl, OX_CHAN, NULL, 0);
		break;

	case CMD_MSG:
		send_dm(ssl, line);
		break;

	case CMD_JOIN: {
		const char *p = line;
		while (*p && *p != ' ') p++;
		while (*p == ' ') p++;
		if (*p)
			ox_send(ssl, OX_CHAN, p, strlen(p));
		else
			ui->message(OX_CLR_ERR, "usage: /join #channel");
		break;
	}

	default:
		ox_send(ssl, OX_MSG, line, n);
		break;
	}
	return 0;
}

static int chat_loop(SSL *ssl, int fd) {
	struct pollfd pfd = { .fd = fd, .events = POLLIN };

	while (running) {
		char line[OX_MAX_MSG];
		int r = ui->input(line, sizeof(line), 100);

		if (r < 0)
			break;

		if (r > 0) {
			size_t n = strlen(line);
			if (n > 0 && handle_input(ssl, line, n))
				return 1;
		}

		int pr = poll(&pfd, 1, 0);
		if (pr > 0 && (pfd.revents & POLLIN))
			handle_recv(ssl);
	}
	return 1;
}

static SSL *tls_connect(SSL_CTX *ctx, int fd) {
	SSL *ssl = SSL_new(ctx);

	SSL_set_fd(ssl, fd);

	if (SSL_connect(ssl) <= 0) {
		ERR_print_errors_fp(stderr);
		SSL_free(ssl);
		return NULL;
	}
	return ssl;
}

static int session(SSL_CTX *ctx, const char *name, const char *pw,
		   const char *host, const char *port) {
	ui->status("connecting...");

	int fd = tcp_connect(host, port);
	if (fd < 0)
		return -1;

	SSL *ssl = tls_connect(ctx, fd);
	if (!ssl) {
		close(fd);
		return -1;
	}

	char st[256];

	snprintf(st, sizeof(st), "TLS ok [%s]", SSL_get_cipher(ssl));
	ui->message(OX_CLR_SYSTEM, st);

	if (do_hello(ssl) < 0 || do_auth(ssl, pw) < 0) {
		SSL_shutdown(ssl);
		SSL_free(ssl);
		close(fd);
		return 1;
	}

	ox_send(ssl, OX_JOIN, name, strlen(name));

	snprintf(my_conn, sizeof(my_conn), "%s@%s:%s  %s",
		 name, host, port, SSL_get_cipher(ssl));
	snprintf(my_chan, sizeof(my_chan), "%s", OX_DEFAULT_CHAN);
	snprintf(st, sizeof(st), "%s  %s", my_chan, my_conn);
	ui->status(st);

	if (ox_keygen(&my_keys) == 0) {
		ox_send(ssl, OX_PUBKEY, my_keys.pub, OX_KEY_LEN);
		ui->message(OX_CLR_SYSTEM, "e2ee enabled");
	}
	memset(keyring, 0, sizeof(keyring));

	int quit = chat_loop(ssl, fd);

	SSL_shutdown(ssl);
	SSL_free(ssl);
	close(fd);
	return quit;
}

int cmd_connect(int argc, char **argv, const struct ox_ui *u) {
	if (argc < 2) {
		fprintf(stderr, "usage: ox connect <n> <pw> [host port ca]\n");
		return 1;
	}

	ui = u;

	const char *name = argv[0];
	const char *pw   = argv[1];
	const char *host = argc >= 3 ? argv[2] : "127.0.0.1";
	const char *port = argc >= 4 ? argv[3] : OX_PORT;
	const char *ca   = argc >= 5 ? argv[4] : "server.crt";

	signal(SIGINT, on_signal);
	signal(SIGPIPE, SIG_IGN);

	if (ui->init() < 0)
		return 1;

	SSL_CTX *ctx = make_ctx(ca);
	if (!ctx) {
		ui->cleanup();
		return 1;
	}

	int backoff = 1;

	while (running && !quit_clean) {
		int r = session(ctx, name, pw, host, port);
		if (r >= 0)
			break;

		char msg[64];
		snprintf(msg, sizeof(msg), "retry in %ds...", backoff);
		ui->message(OX_CLR_SYSTEM, msg);
		sleep(backoff);

		if (backoff < 30)
			backoff *= 2;
	}

	SSL_CTX_free(ctx);
	ui->cleanup();
	return 0;
}