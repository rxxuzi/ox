#ifndef OX_PROTOCOL_H
#define OX_PROTOCOL_H

#include <stdint.h>

#define OX_VERSION		"ox/1"
#define OX_PORT			"4443"
#define OX_MAX_NAME		32
#define OX_MAX_MSG		4095
#define OX_FRAME_HDR		3
#define OX_MAX_USERS		64
#define OX_HASH_LEN		64
#define OX_MAX_FD		4096
#define OX_MAX_CHAN		32
#define OX_DEFAULT_CHAN		"#general"

#define OX_PING_IV		15
#define OX_PING_TMO		45
#define OX_AUTH_MAX_FAIL	3
#define OX_AUTH_LOCKOUT		60
#define OX_AUTH_COOLDOWN	1

enum ox_type {
	OX_HELLO	= 0x00,
	OX_AUTH		= 0x01,
	OX_AUTH_OK	= 0x02,
	OX_AUTH_FAIL	= 0x03,
	OX_PING		= 0x04,
	OX_PONG		= 0x05,

	OX_JOIN		= 0x10,
	OX_MSG		= 0x11,
	OX_LIST		= 0x12,
	OX_LEAVE	= 0x13,
	OX_DM		= 0x14,

	OX_PUBKEY	= 0x20,
	OX_EDM		= 0x21,

	OX_CHAN		= 0x30,

	OX_ERR		= 0xFF,
};

static inline void put16(uint8_t *p, uint16_t v) {
	p[0] = v >> 8;
	p[1] = v;
}

static inline uint16_t get16(const uint8_t *p) {
	return (uint16_t)p[0] << 8 | p[1];
}

static inline void put64(uint8_t *p, uint64_t v) {
	for (int i = 7; i >= 0; i--, v >>= 8)
		p[i] = v & 0xFF;
}

static inline uint64_t get64(const uint8_t *p) {
	uint64_t v = 0;

	for (int i = 0; i < 8; i++)
		v = v << 8 | p[i];
	return v;
}

#endif