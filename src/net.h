#ifndef OX_NET_H
#define OX_NET_H

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/ssl.h>

#include "protocol.h"

int ox_hash(const char *pw, char *out, size_t outlen);

static inline int ssl_read_full(SSL *ssl, void *buf, int need) {
	char *p = buf;

	while (need > 0) {
		int r = SSL_read(ssl, p, need);
		if (r <= 0)
			return -1;
		p += r;
		need -= r;
	}
	return 0;
}

static inline int ox_send(SSL *ssl, uint8_t type,
			   const void *data, uint16_t len) {
	uint8_t hdr[OX_FRAME_HDR];

	put16(hdr, len);
	hdr[2] = type;

	if (SSL_write(ssl, hdr, OX_FRAME_HDR) != OX_FRAME_HDR)
		return -1;
	if (len > 0 && SSL_write(ssl, data, len) != (int)len)
		return -1;
	return 0;
}

static inline int ox_recv(SSL *ssl, uint8_t *type,
			   void *buf, uint16_t *len) {
	uint8_t hdr[OX_FRAME_HDR];

	if (ssl_read_full(ssl, hdr, OX_FRAME_HDR) < 0)
		return -1;

	*len = get16(hdr);
	*type = hdr[2];

	if (*len > OX_MAX_MSG)
		return -1;
	if (*len == 0)
		return 0;

	return ssl_read_full(ssl, buf, *len);
}

static inline int ox_send_ping(SSL *ssl, uint8_t type) {
	uint8_t ts[8];

	put64(ts, (uint64_t)time(NULL));
	return ox_send(ssl, type, ts, 8);
}

static inline void ox_fmttime(time_t t, char *buf, size_t len) {
	struct tm tm;

	localtime_r(&t, &tm);
	snprintf(buf, len, "%02d:%02d", tm.tm_hour, tm.tm_min);
}

static inline int ox_frame(uint8_t *dst, uint8_t type,
			    const void *data, uint16_t len) {
	put16(dst, len);
	dst[2] = type;

	if (len > 0)
		memcpy(dst + OX_FRAME_HDR, data, len);
	return OX_FRAME_HDR + len;
}

#endif