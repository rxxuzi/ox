#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <poll.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include "protocol.h"
#include "net.h"
#include "crypto.h"

enum state { S_HELLO, S_AUTH, S_READY };

struct peer {
	SSL		*ssl;
	char		name[OX_MAX_NAME];
	char		chan[OX_MAX_CHAN];
	uint8_t		pubkey[OX_KEY_LEN];
	int		up;
	int		has_key;
	enum state	st;
	time_t		pong_at;
	time_t		auth_at;
};

static struct peer	peers[OX_MAX_USERS];
static struct pollfd	fds[OX_MAX_USERS + 1];
static int		fd_map[OX_MAX_FD];
static int		nfds = 1;

static volatile sig_atomic_t running = 1;
static char		pw_hash[OX_HASH_LEN + 1];
static int		auth_fails;
static time_t		lockout_until;

static void on_signal(int sig) { (void)sig; running = 0; }

static void bcast_raw(const uint8_t *frame, int n, int skip,
		      const char *chan) {
	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (!peers[i].up || peers[i].st != S_READY || i == skip)
			continue;
		if (chan && strcmp(peers[i].chan, chan) != 0)
			continue;
		SSL_write(peers[i].ssl, frame, n);
	}
}

static void bcast(uint8_t type, const void *data, uint16_t len,
		  int skip, const char *chan) {
	uint8_t frame[OX_FRAME_HDR + OX_MAX_MSG];
	int n = ox_frame(frame, type, data, len);

	bcast_raw(frame, n, skip, chan);
}

static void drop(int s) {
	if (!peers[s].up)
		return;

	if (peers[s].st == S_READY && peers[s].name[0]) {
		char ts[8], buf[160];

		ox_fmttime(time(NULL), ts, sizeof(ts));
		int n = snprintf(buf, sizeof(buf), "%s * %s left",
				 ts, peers[s].name);
		if (n > (int)sizeof(buf))
			n = sizeof(buf);

		printf("%s\n", buf);
		bcast(OX_MSG, buf, n, s, peers[s].chan);
	}

	SSL_shutdown(peers[s].ssl);
	int fd = SSL_get_fd(peers[s].ssl);
	SSL_free(peers[s].ssl);
	close(fd);

	if (fd < OX_MAX_FD)
		fd_map[fd] = -1;

	peers[s].up = 0;
	peers[s].st = S_HELLO;

	for (int j = 1; j < nfds; j++) {
		if (fds[j].fd == fd) {
			fds[j] = fds[--nfds];
			break;
		}
	}
}

static int slot_by_name(const char *name) {
	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (peers[i].up && peers[i].st == S_READY &&
		    strcmp(peers[i].name, name) == 0)
			return i;
	}
	return -1;
}

static int name_taken(const char *name, int skip) {
	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (i == skip || !peers[i].up || peers[i].st != S_READY)
			continue;
		if (strcmp(peers[i].name, name) == 0)
			return 1;
	}
	return 0;
}

static SSL_CTX *make_ctx(const char *cert, const char *key) {
	SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());

	if (!ctx)
		return NULL;

	SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);

	if (SSL_CTX_use_certificate_file(ctx, cert, SSL_FILETYPE_PEM) <= 0 ||
	    SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) <= 0) {
		SSL_CTX_free(ctx);
		return NULL;
	}
	return ctx;
}

static int make_listener(const char *port) {
	struct sockaddr_in6 addr = {0};

	addr.sin6_family = AF_INET6;
	addr.sin6_addr = in6addr_any;
	addr.sin6_port = htons(atoi(port));

	int fd = socket(AF_INET6, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;

	int yes = 1, no = 0;
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
	setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &no, sizeof(no));

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
	    listen(fd, 16) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void on_hello(int s, const char *buf, uint16_t len) {
	char ver[32];

	if (len >= sizeof(ver))
		len = sizeof(ver) - 1;

	memcpy(ver, buf, len);
	ver[len] = '\0';

	if (strcmp(ver, OX_VERSION) != 0) {
		ox_send(peers[s].ssl, OX_ERR, "bad version", 11);
		drop(s);
		return;
	}

	ox_send(peers[s].ssl, OX_HELLO, OX_VERSION, strlen(OX_VERSION));
	peers[s].st = S_AUTH;
}

static void on_auth(int s, const char *buf, uint16_t len) {
	time_t now = time(NULL);

	if (auth_fails >= OX_AUTH_MAX_FAIL && now < lockout_until) {
		ox_send(peers[s].ssl, OX_AUTH_FAIL, "locked", 6);
		drop(s);
		return;
	}
	if (now >= lockout_until)
		auth_fails = 0;

	if (now - peers[s].auth_at < OX_AUTH_COOLDOWN) {
		ox_send(peers[s].ssl, OX_AUTH_FAIL, "too fast", 8);
		drop(s);
		return;
	}
	peers[s].auth_at = now;

	char hash[OX_HASH_LEN + 1], pw[OX_MAX_MSG + 1];

	memcpy(pw, buf, len);
	pw[len] = '\0';

	if (ox_hash(pw, hash, sizeof(hash)) < 0 ||
	    strcmp(hash, pw_hash) != 0) {
		auth_fails++;
		if (auth_fails >= OX_AUTH_MAX_FAIL)
			lockout_until = now + OX_AUTH_LOCKOUT;
		ox_send(peers[s].ssl, OX_AUTH_FAIL, "bad password", 12);
		drop(s);
		return;
	}

	auth_fails = 0;
	ox_send(peers[s].ssl, OX_AUTH_OK, NULL, 0);
}

static void on_join(int s, const char *buf, uint16_t len) {
	if (len >= OX_MAX_NAME)
		len = OX_MAX_NAME - 1;

	char name[OX_MAX_NAME];

	memcpy(name, buf, len);
	name[len] = '\0';

	if (name_taken(name, s)) {
		ox_send(peers[s].ssl, OX_ERR, "name taken", 10);
		drop(s);
		return;
	}

	memcpy(peers[s].name, name, len + 1);
	snprintf(peers[s].chan, OX_MAX_CHAN, "%s", OX_DEFAULT_CHAN);
	peers[s].st = S_READY;
	peers[s].pong_at = time(NULL);

	char ts[8], note[160];

	ox_fmttime(time(NULL), ts, sizeof(ts));
	int n = snprintf(note, sizeof(note), "%s * %s joined", ts, name);
	if (n > (int)sizeof(note))
		n = sizeof(note);

	printf("%s\n", note);
	bcast(OX_MSG, note, n, s, peers[s].chan);

	/* confirm channel to client */
	ox_send(peers[s].ssl, OX_CHAN, OX_DEFAULT_CHAN, strlen(OX_DEFAULT_CHAN));
}

static void on_msg(int s, const char *buf, uint16_t len) {
	char ts[8], out[OX_MAX_MSG + OX_MAX_NAME + 16];
	char tmp[OX_MAX_MSG + 1];

	memcpy(tmp, buf, len);
	tmp[len] = '\0';

	ox_fmttime(time(NULL), ts, sizeof(ts));
	int n = snprintf(out, sizeof(out), "%s [%s] %s",
			 ts, peers[s].name, tmp);
	if (n > (int)sizeof(out))
		n = sizeof(out);

	printf("%s\n", out);

	uint8_t frame[OX_FRAME_HDR + sizeof(out)];
	int total = ox_frame(frame, OX_MSG, out, n);

	bcast_raw(frame, total, s, peers[s].chan);
}

static void on_dm(int s, const char *buf, uint16_t len) {
	const char *sep = memchr(buf, '\0', len);
	if (!sep) {
		ox_send(peers[s].ssl, OX_ERR, "bad dm", 6);
		return;
	}

	const char *target = buf;
	const char *text = sep + 1;
	int textlen = (int)(len - (uint16_t)(text - buf));
	if (textlen < 0)
		return;

	int t = slot_by_name(target);
	if (t < 0) {
		ox_send(peers[s].ssl, OX_ERR, "no such user", 12);
		return;
	}

	char ts[8], out[OX_MAX_MSG + OX_MAX_NAME * 2 + 32];
	char tmp[OX_MAX_MSG + 1];

	memcpy(tmp, text, textlen);
	tmp[textlen] = '\0';
	ox_fmttime(time(NULL), ts, sizeof(ts));

	int n = snprintf(out, sizeof(out), "%s (dm) [%s] %s",
			 ts, peers[s].name, tmp);
	if (n > (int)sizeof(out))
		n = sizeof(out);
	ox_send(peers[t].ssl, OX_DM, out, n);

	n = snprintf(out, sizeof(out), "%s (dm -> %s) %s", ts, target, tmp);
	if (n > (int)sizeof(out))
		n = sizeof(out);
	ox_send(peers[s].ssl, OX_DM, out, n);
}

static void on_list(int s, const char *buf, uint16_t len) {
	(void)buf; (void)len;

	char list[OX_MAX_MSG];
	int off = 0;

	for (int j = 0; j < OX_MAX_USERS && off < (int)sizeof(list) - OX_MAX_NAME; j++) {
		if (!peers[j].up || peers[j].st != S_READY)
			continue;
		if (strcmp(peers[j].chan, peers[s].chan) != 0)
			continue;
		off += snprintf(list + off, sizeof(list) - off,
				"%s\n", peers[j].name);
	}

	ox_send(peers[s].ssl, OX_LIST, list, off);
}

static void on_leave(int s, const char *buf, uint16_t len) {
	(void)buf; (void)len;
	drop(s);
}

static void on_chan(int s, const char *buf, uint16_t len) {
	/* empty = list all channels */
	if (len == 0) {
		char list[OX_MAX_MSG];
		int off = 0;
		char seen[OX_MAX_USERS][OX_MAX_CHAN];
		int nseen = 0;

		for (int j = 0; j < OX_MAX_USERS; j++) {
			if (!peers[j].up || peers[j].st != S_READY)
				continue;

			int dup = 0;
			for (int k = 0; k < nseen; k++) {
				if (strcmp(seen[k], peers[j].chan) == 0)
					{ dup = 1; break; }
			}
			if (dup)
				continue;

			if (nseen < OX_MAX_USERS)
				snprintf(seen[nseen++], OX_MAX_CHAN,
					 "%s", peers[j].chan);

			/* count users in this channel */
			int cnt = 0;
			for (int k = 0; k < OX_MAX_USERS; k++) {
				if (peers[k].up && peers[k].st == S_READY &&
				    strcmp(peers[k].chan, peers[j].chan) == 0)
					cnt++;
			}

			off += snprintf(list + off, sizeof(list) - off,
					"%s (%d)\n", peers[j].chan, cnt);
		}
		ox_send(peers[s].ssl, OX_CHAN, list, off);
		return;
	}

	char name[OX_MAX_CHAN];

	if (len >= OX_MAX_CHAN)
		len = OX_MAX_CHAN - 1;

	memcpy(name, buf, len);
	name[len] = '\0';

	if (name[0] != '#') {
		ox_send(peers[s].ssl, OX_ERR, "channel must start with #", 25);
		return;
	}

	char ts[8], note[160];

	ox_fmttime(time(NULL), ts, sizeof(ts));

	int n = snprintf(note, sizeof(note), "%s * %s -> %s",
			 ts, peers[s].name, name);
	if (n > (int)sizeof(note))
		n = sizeof(note);
	bcast(OX_MSG, note, n, s, peers[s].chan);

	snprintf(peers[s].chan, OX_MAX_CHAN, "%s", name);

	n = snprintf(note, sizeof(note), "%s * %s joined %s",
		     ts, peers[s].name, name);
	if (n > (int)sizeof(note))
		n = sizeof(note);
	bcast(OX_MSG, note, n, s, peers[s].chan);

	ox_send(peers[s].ssl, OX_CHAN, name, strlen(name));
}

static void on_pubkey(int s, const char *buf, uint16_t len) {
	if (len != OX_KEY_LEN)
		return;

	memcpy(peers[s].pubkey, buf, OX_KEY_LEN);
	peers[s].has_key = 1;

	/* announce to all others */
	char ann[OX_MAX_NAME + 1 + OX_KEY_LEN];
	int nlen = strlen(peers[s].name);

	memcpy(ann, peers[s].name, nlen);
	ann[nlen] = '\0';
	memcpy(ann + nlen + 1, peers[s].pubkey, OX_KEY_LEN);
	bcast(OX_PUBKEY, ann, nlen + 1 + OX_KEY_LEN, s, NULL);

	/* send existing keys to this peer */
	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (i == s || !peers[i].up || peers[i].st != S_READY)
			continue;
		if (!peers[i].has_key)
			continue;

		int plen = strlen(peers[i].name);

		memcpy(ann, peers[i].name, plen);
		ann[plen] = '\0';
		memcpy(ann + plen + 1, peers[i].pubkey, OX_KEY_LEN);
		ox_send(peers[s].ssl, OX_PUBKEY, ann, plen + 1 + OX_KEY_LEN);
	}
}

static void on_edm(int s, const char *buf, uint16_t len) {
	const char *sep = memchr(buf, '\0', len);
	if (!sep)
		return;

	const char *target = buf;
	const char *blob = sep + 1;
	int bloblen = (int)(len - (uint16_t)(blob - buf));

	if (bloblen < OX_SEAL_OVERHEAD)
		return;

	int t = slot_by_name(target);
	if (t < 0) {
		ox_send(peers[s].ssl, OX_ERR, "no such user", 12);
		return;
	}

	/* repack: sender\0 + blob */
	char fwd[OX_MAX_MSG];
	int slen = strlen(peers[s].name);

	if (slen + 1 + bloblen > OX_MAX_MSG)
		return;

	memcpy(fwd, peers[s].name, slen);
	fwd[slen] = '\0';
	memcpy(fwd + slen + 1, blob, bloblen);
	ox_send(peers[t].ssl, OX_EDM, fwd, slen + 1 + bloblen);
}

typedef void (*handler)(int, const char *, uint16_t);

static const handler hello_tab[256] = {
	[OX_HELLO] = on_hello,
};

static const handler auth_tab[256] = {
	[OX_AUTH] = on_auth,
	[OX_JOIN] = on_join,
};

static const handler ready_tab[256] = {
	[OX_MSG]    = on_msg,
	[OX_DM]     = on_dm,
	[OX_LIST]   = on_list,
	[OX_LEAVE]  = on_leave,
	[OX_PUBKEY] = on_pubkey,
	[OX_EDM]    = on_edm,
	[OX_CHAN]    = on_chan,
};

static const handler *dispatch[3] = {
	[S_HELLO] = hello_tab,
	[S_AUTH]  = auth_tab,
	[S_READY] = ready_tab,
};

static void heartbeat(void) {
	time_t now = time(NULL);

	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (!peers[i].up || peers[i].st != S_READY)
			continue;

		if (now - peers[i].pong_at > OX_PING_TMO) {
			printf("ping timeout: %s\n", peers[i].name);
			drop(i);
			continue;
		}

		if (now - peers[i].pong_at > OX_PING_IV)
			ox_send_ping(peers[i].ssl, OX_PING);
	}
}

static void do_accept(int lfd, SSL_CTX *ctx) {
	int cfd = accept(lfd, NULL, NULL);

	if (cfd < 0 || cfd >= OX_MAX_FD) {
		if (cfd >= 0)
			close(cfd);
		return;
	}

	int s = -1;
	for (int i = 0; i < OX_MAX_USERS; i++) {
		if (!peers[i].up) { s = i; break; }
	}
	if (s < 0) {
		close(cfd);
		return;
	}

	setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &(int){1}, sizeof(int));

	SSL *ssl = SSL_new(ctx);
	SSL_set_fd(ssl, cfd);

	if (SSL_accept(ssl) <= 0) {
		SSL_free(ssl);
		close(cfd);
		return;
	}

	peers[s] = (struct peer){
		.ssl = ssl, .up = 1, .st = S_HELLO,
		.pong_at = time(NULL),
	};
	fd_map[cfd] = s;
	fds[nfds].fd = cfd;
	fds[nfds].events = POLLIN;
	nfds++;
}

static void on_read(int fd) {
	int s = (fd < OX_MAX_FD) ? fd_map[fd] : -1;
	if (s < 0)
		return;

	uint8_t type;
	char buf[OX_MAX_MSG + 1];
	uint16_t len;

	if (ox_recv(peers[s].ssl, &type, buf, &len) < 0) {
		drop(s);
		return;
	}
	buf[len] = '\0';

	if (type == OX_PONG) {
		peers[s].pong_at = time(NULL);
		return;
	}

	const handler *tab = dispatch[peers[s].st];
	handler h = tab ? tab[type] : NULL;

	if (h)
		h(s, buf, len);
	else
		drop(s);
}

int cmd_serve(int argc, char **argv) {
	if (argc < 1) {
		fprintf(stderr, "usage: ox serve <pw> [cert key port]\n");
		return 1;
	}

	const char *pw   = argv[0];
	const char *cert = argc >= 3 ? argv[1] : "server.crt";
	const char *key  = argc >= 3 ? argv[2] : "server.key";
	const char *port = argc >= 4 ? argv[3] : OX_PORT;

	if (ox_hash(pw, pw_hash, sizeof(pw_hash)) < 0)
		return 1;

	signal(SIGINT, on_signal);
	signal(SIGPIPE, SIG_IGN);
	memset(fd_map, -1, sizeof(fd_map));

	SSL_CTX *ctx = make_ctx(cert, key);
	if (!ctx) {
		ERR_print_errors_fp(stderr);
		return 1;
	}

	int lfd = make_listener(port);
	if (lfd < 0) {
		perror("listen");
		return 1;
	}

	printf("ox serve :%s (%s)\n", port, OX_VERSION);
	fds[0].fd = lfd;
	fds[0].events = POLLIN;
	time_t last_hb = time(NULL);

	while (running) {
		int r = poll(fds, nfds, 1000);
		if (r < 0 && errno != EINTR)
			break;

		time_t now = time(NULL);
		if (now - last_hb >= OX_PING_IV) {
			heartbeat();
			last_hb = now;
		}

		if (r <= 0)
			continue;

		if (fds[0].revents & POLLIN)
			do_accept(lfd, ctx);

		for (int i = 1; i < nfds; i++) {
			if (fds[i].revents & POLLIN)
				on_read(fds[i].fd);
		}
	}

	for (int i = 0; i < OX_MAX_USERS; i++)
		drop(i);
	close(lfd);
	SSL_CTX_free(ctx);
	return 0;
}