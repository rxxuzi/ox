#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>

#include "crypto.h"

int ox_keygen(struct ox_keypair *kp) {
	EVP_PKEY *pk = NULL;
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);

	if (!ctx)
		return -1;

	if (EVP_PKEY_keygen_init(ctx) <= 0 ||
	    EVP_PKEY_keygen(ctx, &pk) <= 0) {
		EVP_PKEY_CTX_free(ctx);
		return -1;
	}
	EVP_PKEY_CTX_free(ctx);

	size_t n = OX_KEY_LEN;
	int ok = EVP_PKEY_get_raw_public_key(pk, kp->pub, &n) > 0 &&
		 EVP_PKEY_get_raw_private_key(pk, kp->priv, &n) > 0;

	EVP_PKEY_free(pk);
	return ok ? 0 : -1;
}

static int hkdf(const uint8_t *ikm, size_t ikmlen, uint8_t *out) {
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);

	if (!ctx)
		return -1;

	size_t keylen = OX_KEY_LEN;
	int ok = EVP_PKEY_derive_init(ctx) > 0 &&
		 EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) > 0 &&
		 EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, ikmlen) > 0 &&
		 EVP_PKEY_CTX_set1_hkdf_salt(ctx, (const uint8_t *)"ox", 2) > 0 &&
		 EVP_PKEY_CTX_add1_hkdf_info(ctx, (const uint8_t *)"ox/1 e2ee", 9) > 0 &&
		 EVP_PKEY_derive(ctx, out, &keylen) > 0;

	EVP_PKEY_CTX_free(ctx);
	return ok ? 0 : -1;
}

int ox_derive(const uint8_t *priv, const uint8_t *pub, uint8_t *out) {
	EVP_PKEY *sk = EVP_PKEY_new_raw_private_key(
		EVP_PKEY_X25519, NULL, priv, OX_KEY_LEN);
	EVP_PKEY *pk = EVP_PKEY_new_raw_public_key(
		EVP_PKEY_X25519, NULL, pub, OX_KEY_LEN);

	if (!sk || !pk) {
		EVP_PKEY_free(sk);
		EVP_PKEY_free(pk);
		return -1;
	}

	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(sk, NULL);
	uint8_t shared[OX_KEY_LEN];
	size_t slen = sizeof(shared);

	int ok = ctx &&
		 EVP_PKEY_derive_init(ctx) > 0 &&
		 EVP_PKEY_derive_set_peer(ctx, pk) > 0 &&
		 EVP_PKEY_derive(ctx, shared, &slen) > 0;

	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(sk);
	EVP_PKEY_free(pk);

	if (!ok)
		return -1;

	int r = hkdf(shared, slen, out);
	OPENSSL_cleanse(shared, sizeof(shared));
	return r;
}

int ox_seal(const uint8_t *key, const void *pt, int ptlen, uint8_t *out) {
	uint8_t *nonce = out;
	uint8_t *ct = out + OX_NONCE_LEN;

	if (RAND_bytes(nonce, OX_NONCE_LEN) <= 0)
		return -1;

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -1;

	int n = 0, tmp = 0, ok = 0;

	if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) <= 0 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, OX_NONCE_LEN, NULL) <= 0 ||
	    EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) <= 0 ||
	    EVP_EncryptUpdate(ctx, ct, &n, pt, ptlen) <= 0 ||
	    EVP_EncryptFinal_ex(ctx, ct + n, &tmp) <= 0)
		goto out;

	n += tmp;

	if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, OX_TAG_LEN, ct + n) <= 0)
		goto out;

	n += OX_TAG_LEN;
	ok = 1;
out:
	EVP_CIPHER_CTX_free(ctx);
	return ok ? OX_NONCE_LEN + n : -1;
}

int ox_open(const uint8_t *key, const uint8_t *in, int inlen, void *pt) {
	if (inlen < OX_SEAL_OVERHEAD)
		return -1;

	const uint8_t *nonce = in;
	const uint8_t *ct = in + OX_NONCE_LEN;
	int ctlen = inlen - OX_NONCE_LEN - OX_TAG_LEN;
	const uint8_t *tag = ct + ctlen;

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx)
		return -1;

	int n = 0, tmp = 0, ok = 0;

	if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) <= 0 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, OX_NONCE_LEN, NULL) <= 0 ||
	    EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) <= 0 ||
	    EVP_DecryptUpdate(ctx, pt, &n, ct, ctlen) <= 0 ||
	    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, OX_TAG_LEN, (void *)tag) <= 0 ||
	    EVP_DecryptFinal_ex(ctx, (uint8_t *)pt + n, &tmp) <= 0)
		goto out;

	n += tmp;
	ok = 1;
out:
	EVP_CIPHER_CTX_free(ctx);
	return ok ? n : -1;
}