#ifndef OX_CRYPTO_H
#define OX_CRYPTO_H

#include <stdint.h>

#define OX_KEY_LEN	32
#define OX_NONCE_LEN	12
#define OX_TAG_LEN	16
#define OX_SEAL_OVERHEAD (OX_NONCE_LEN + OX_TAG_LEN)

struct ox_keypair {
	uint8_t pub[OX_KEY_LEN];
	uint8_t priv[OX_KEY_LEN];
};

int ox_keygen(struct ox_keypair *kp);
int ox_derive(const uint8_t *priv, const uint8_t *pub, uint8_t *out);
int ox_seal(const uint8_t *key, const void *pt, int ptlen, uint8_t *out);
int ox_open(const uint8_t *key, const uint8_t *in, int inlen, void *pt);

#endif