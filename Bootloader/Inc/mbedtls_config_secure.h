#ifndef MBEDTLS_CONFIG_SECURE_H
#define MBEDTLS_CONFIG_SECURE_H

/* minimal mbedtls config: sha-256 + ecdsa p-256 verify only
 * everything not listed here is OFF (least privilege: less code = less attack surface) */

/* no entropy source on this board, and verifying a signature does not need random numbers */
#define MBEDTLS_NO_PLATFORM_ENTROPY

/* memory allocation (calloc / free) and the platform_* helpers */
#define MBEDTLS_PLATFORM_C

/* the hash */
#define MBEDTLS_SHA256_C

/* big numbers: a p-256 key is 256 bits, a register is 32 bits */
#define MBEDTLS_BIGNUM_C

/* elliptic curve points, then the signature algorithm on top */
#define MBEDTLS_ECP_C
#define MBEDTLS_ECDSA_C

/* the signature is encoded in asn.1 (der) */
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C

/* the curve: secp256r1 = nist p-256 */
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED

/* faster reduction modulo p-256 */
#define MBEDTLS_ECP_NIST_OPTIM

/* smaller precomputed table: less ram, a bit slower */
#define MBEDTLS_ECP_WINDOW_SIZE        2
#define MBEDTLS_ECP_FIXED_POINT_OPTIM  0

#endif /* MBEDTLS_CONFIG_SECURE_H */
