
#ifndef SLPS_H
#define SLPS_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "polyvec.h"
#include "poly.h"

#ifndef SLPS_NAMESPACE
#define SLPS_NAMESPACE(s) slps_##s
#endif

#define SLPS_PARAMSBYTES SEEDBYTES
#define SLPS_TRBYTES TRBYTES
/* The scheme's H3 has a fixed 256-bit output, including modes 3 and 5. */
#define SLPS_CIDBYTES 32
#define SLPS_PKIDBYTES (K * SCLLS_POLYT_PACKEDBYTES)
#define SLPS_SKIDBYTES (SEEDBYTES + TRBYTES + L * POLYETA_PACKEDBYTES + K * POLYETA_PACKEDBYTES)
#define SLPS_TIDP_IDBYTES SEEDBYTES
#define SLPS_TIDP_IDABYTES SEEDBYTES
#define SLPS_WARRANT_LENGTHBYTES 8
#define SLPS_ZIDP_PACKEDBYTES (L * POLYZ_PACKEDBYTES)
/* Zero-warrant credential size. Allocate slps_credential_bytes(mwlen). */
#define SLPS_TIDPBYTES (2 * SEEDBYTES + SLPS_WARRANT_LENGTHBYTES + SLPS_CIDBYTES + SLPS_ZIDP_PACKEDBYTES)
#define SLPS_ZA_PACKEDBYTES (L * SCLLS_POLYZ0_PACKEDBYTES)
#define SLPS_HW_PACKEDBYTES (K * SCLLS_HWBYTES_PERPOLY)
#define SLPS_SIGBYTES (2 * SLPS_CIDBYTES + SLPS_ZA_PACKEDBYTES + SLPS_HW_PACKEDBYTES)

/* T = IDp || IDa || uint64_le(mwlen) || mw || cidp || zp.
 * Returns zero if the length cannot be represented without overflow. */
size_t slps_credential_bytes(size_t mwlen);

int slps_setup(uint8_t *params, const uint8_t *seed);
int slps_user_key_gen(uint8_t *pk, uint8_t *sk, const uint8_t *params,
                      const uint8_t *id, const uint8_t *seed);

/* Deterministic algorithms: seed is a retained, ignored legacy argument.
 * Messages and warrants are raw byte strings of the specified size. */
int slps_user_sign(uint8_t *sigma, const uint8_t *m, size_t mlen,
                   const uint8_t *params, const uint8_t *sk, const uint8_t *seed);
int slps_user_verify(const uint8_t *m, size_t mlen, const uint8_t *sigma,
                     const uint8_t *params, const uint8_t *pk);

/* Algorithm 6: caller owns t[capacity]; success writes *tlen.
 * mu_P = H2(0x01 || tr_P || tr_A || IDp || IDa || mw). */
int slps_principal_authorize_agent(uint8_t *t, size_t capacity, size_t *tlen,
                                   const uint8_t *params, const uint8_t *sk,
                                   const uint8_t *idp, const uint8_t *ida,
                                   const uint8_t *pka, const uint8_t *mw,
                                   size_t mwlen, const uint8_t *seed);

/* idp/ida are optional expected-identity checks retained from the old API.
 * Pass NULL to obtain Algorithm 7's credential-contained identity behavior. */
int slps_credential_verify(const uint8_t *t, size_t tlen, const uint8_t *params,
                           const uint8_t *pkp, const uint8_t *pka,
                           const uint8_t *idp, const uint8_t *ida);

/* Algorithm 8: mu_A = H2(0x02 || tr_A || cidp || M). */
int slps_agent_sign(uint8_t *sig, const uint8_t *m, size_t mlen,
                    const uint8_t *params, const uint8_t *t, size_t tlen,
                    const uint8_t *pkp, const uint8_t *sk, const uint8_t *seed);

/* Algorithm 9 does not consume identities. These two legacy arguments are
 * ignored; NULL is allowed. */
int slps_agent_verify(const uint8_t *m, size_t mlen, const uint8_t *sig,
                      const uint8_t *params, const uint8_t *pkp,
                      const uint8_t *pka, const uint8_t *ida, const uint8_t *idp);

#endif
