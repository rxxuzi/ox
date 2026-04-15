#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>

#include "net.h"

int ox_hash(const char *pw, char *out, size_t outlen) {
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int mdlen;

	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	if (!ctx)
		return -1;

	if (!EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) ||
	    !EVP_DigestUpdate(ctx, pw, strlen(pw)) ||
	    !EVP_DigestFinal_ex(ctx, md, &mdlen)) {
		EVP_MD_CTX_free(ctx);
		return -1;
	}
	EVP_MD_CTX_free(ctx);

	if (outlen < mdlen * 2 + 1)
		return -1;

	for (unsigned i = 0; i < mdlen; i++)
		snprintf(out + i * 2, 3, "%02x", md[i]);
	return 0;
}
