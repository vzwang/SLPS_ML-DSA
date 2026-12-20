/* Include the core here to independently exercise its private encodings too.
 * Do not additionally link slps.c when building this test. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../slps.c"

static unsigned int checks;
#define CHECK(x) do { ++checks; if (!(x)) { \
  fprintf(stderr, "FAIL mode=%d line=%d: %s\n", DILITHIUM_MODE, __LINE__, #x); \
  exit(1); } } while (0)

static void reference_tr(uint8_t tr[TRBYTES], const uint8_t *params, const uint8_t *pk)
{
  uint8_t input[SEEDBYTES + SLPS_PKIDBYTES];
  memcpy(input, params, SEEDBYTES);
  memcpy(input + SEEDBYTES, pk, SLPS_PKIDBYTES);
  shake256(tr, TRBYTES, input, sizeof(input));
}

static void test_primitives(void)
{
  uint8_t key[SEEDBYTES], mu[CRHBYTES], actual[CRHBYTES], expected[CRHBYTES];
  uint8_t input[1 + SEEDBYTES + CRHBYTES];
  uint8_t serialized[1 + CRHBYTES + 4 * K * N];
  uint8_t seed[32] = {0}, digest[32];
  char hex[65];
  poly cp;
  polyveck high;
  polyveck hint, decoded_hint, near_q_a, near_q_b;
  polyvecl zero_z = {0}, decoded_z;
  uint8_t signature[SLPS_SIGBYTES], cid1[32], cid2[32];
  int32_t modulus = (Q-1)/(2*GAMMA2);
  int32_t hint_values[7] = {-modulus-1, -modulus, -modulus+1, -1, 0, 1, modulus-1};
  polyvecl a, b;
  unsigned int i, j, d, weight = 0;
  size_t offset;
  memset(key, 0x35, sizeof(key));
  memset(mu, 0x9b, sizeof(mu));
  CHECK(SLPS_CIDBYTES == 32);
  for (d = 0; d < 3; ++d) {
    input[0] = (uint8_t)d;
    memcpy(input + 1, key, sizeof(key));
    memcpy(input + 1 + sizeof(key), mu, sizeof(mu));
    shake256(expected, sizeof(expected), input, sizeof(input));
    slps_mask_seed(actual, (uint8_t)d, key, mu);
    CHECK(memcmp(actual, expected, CRHBYTES) == 0);
  }
  /* Include values exceeding both old packed coefficient widths. */
  for (i = 0; i < K; ++i)
    for (j = 0; j < N; ++j)
      high.vec[i].coeffs[j] = (int32_t)((i * N + j) % 87);
  for (d = 0; d < 3; ++d) {
    serialized[0] = (uint8_t)d;
    memcpy(serialized + 1, mu, CRHBYTES);
    offset = 1 + CRHBYTES;
    for (i = 0; i < K; ++i)
      for (j = 0; j < N; ++j) {
        uint32_t v = (uint32_t)high.vec[i].coeffs[j];
        serialized[offset++] = (uint8_t)v;
        serialized[offset++] = (uint8_t)(v >> 8);
        serialized[offset++] = (uint8_t)(v >> 16);
        serialized[offset++] = (uint8_t)(v >> 24);
      }
    shake256(expected, SLPS_CIDBYTES, serialized, offset);
    slps_hash_challenge(actual, (uint8_t)d, mu, &high);
    CHECK(memcmp(actual, expected, SLPS_CIDBYTES) == 0);
  }
  CHECK(slps_expand_mask(&a, mu, L) == 0);
  for (i = 0; i < L; ++i)
    poly_uniform_gamma1(&b.vec[i], mu, (uint16_t)(L + i));
  CHECK(memcmp(&a, &b, sizeof(a)) == 0);
  CHECK(slps_expand_mask(&a, mu, UINT16_MAX - (L - 1)) == 0);
  CHECK(slps_expand_mask(&a, mu, UINT16_MAX - (L - 1) + 1) == -1);
  slps_sample_in_ball(&cp, seed);
  offset = 0;
  for (i = 0; i < N; ++i) {
    uint32_t v = (uint32_t)cp.coeffs[i];
    CHECK(cp.coeffs[i] >= -1 && cp.coeffs[i] <= 1);
    weight += cp.coeffs[i] != 0;
    for (j = 0; j < 4; ++j) serialized[offset++] = (uint8_t)(v >> (8 * j));
  }
  CHECK(weight == TAU);
  shake256(digest, sizeof(digest), serialized, offset);
  for (i = 0; i < 32; ++i) sprintf(hex + 2 * i, "%02x", digest[i]);
  /* Independent hashlib.shake_256 SampleInBall known-answer vectors. */
#if DILITHIUM_MODE == 2
  CHECK(strcmp(hex, "1953e9a5a0d3c66fae1d23c619a8b458d7f2f2c39276032690f4609027105d17") == 0);
#elif DILITHIUM_MODE == 3
  CHECK(strcmp(hex, "d2b83c8c3650eeaf67f2fb0234380bfc12b6f3ef7510f8a50e57c61f1adb9430") == 0);
#else
  CHECK(strcmp(hex, "f5e6e742fa8748a8a938f887e1c208f446004af949d0e8fb346523879d281188") == 0);
#endif
  CHECK(slps_credential_bytes(SIZE_MAX) == 0);
  CHECK(slps_credential_bytes(0) == SLPS_TIDPBYTES);
  for (i = 0; i < K; ++i)
    for (j = 0; j < N; ++j) {
      hint.vec[i].coeffs[j] = hint_values[(i * N + j) % 7];
      near_q_a.vec[i].coeffs[j] = Q - 3 * GAMMA2 / 4;
      near_q_b.vec[i].coeffs[j] = Q - 3 * GAMMA2 / 4;
    }
  slps_pack_sigma(signature, seed, seed, &zero_z, &hint);
  slps_unpack_sigma(cid1, cid2, &decoded_z, &decoded_hint, signature);
  CHECK(memcmp(&hint, &decoded_hint, sizeof(hint)) == 0);
  CHECK(memcmp(&zero_z, &decoded_z, sizeof(zero_z)) == 0);
  sclls_polyveck_make_hw(&hint, &near_q_a, &near_q_b);
  CHECK(hint.vec[0].coeffs[0] == modulus - 1);
  slps_pack_sigma(signature, seed, seed, &zero_z, &hint);
  slps_unpack_sigma(cid1, cid2, &decoded_z, &decoded_hint, signature);
  CHECK(memcmp(&hint, &decoded_hint, sizeof(hint)) == 0);
}

static void test_protocol(unsigned int index, size_t warrant_len, size_t msg_len)
{
  uint8_t master[32], seedp[32], seeda[32], idp[32], ida[32];
  uint8_t params[SLPS_PARAMSBYTES], pkp[SLPS_PKIDBYTES], pka[SLPS_PKIDBYTES];
  uint8_t skp[SLPS_SKIDBYTES], ska[SLPS_SKIDBYTES];
  uint8_t warrant[700], message[700], altered[700], trp[TRBYTES], tra[TRBYTES];
  uint8_t cidp[32], cida[32], usig[SLPS_USERSIGBYTES], sig[SLPS_SIGBYTES], sig2[SLPS_SIGBYTES];
  uint8_t credential[SLPS_TIDPBYTES + 700], broken[SLPS_TIDPBYTES + 700];
  uint8_t idp_out[32], ida_out[32], reference[CRHBYTES], actual[CRHBYTES];
  uint8_t input[1 + 2 * TRBYTES + 2 * SEEDBYTES + 700];
  const uint8_t *mw;
  size_t mwlen, tlen = 0, offset;
  polyvecl zp, za;
  polyveck hw;
  unsigned int i;
  CHECK(warrant_len <= sizeof(warrant) && msg_len <= sizeof(message));
  memset(master, (uint8_t)index, sizeof(master));
  shake256(seedp, sizeof(seedp), master, sizeof(master));
  master[0] ^= 0xa5;
  shake256(seeda, sizeof(seeda), master, sizeof(master));
  memset(idp, 1, sizeof(idp)); memset(ida, 2, sizeof(ida));
  for (i = 0; i < sizeof(warrant); ++i) warrant[i] = (uint8_t)(i * 31 + index);
  for (i = 0; i < sizeof(message); ++i) message[i] = (uint8_t)(i * 17 + index);
  CHECK(slps_setup(params, master) == 0);
  CHECK(slps_user_key_gen(pkp, skp, params, idp, seedp) == 0);
  CHECK(slps_user_key_gen(pka, ska, params, ida, seeda) == 0);
  CHECK(slps_user_sign(usig, message, msg_len, params, skp, master) == 0);
  CHECK(slps_user_verify(message, msg_len, usig, params, pkp) == 0);
  if (msg_len) {
    memcpy(altered, message, msg_len); altered[msg_len / 2] ^= 1;
    CHECK(slps_user_verify(altered, msg_len, usig, params, pkp) != 0);
  }
  CHECK(slps_principal_authorize_agent(credential, sizeof(credential), &tlen,
        params, skp, idp, ida, pka, warrant_len ? warrant : NULL, warrant_len, master) == 0);
  CHECK(tlen == slps_credential_bytes(warrant_len));
  CHECK(slps_unpack_tidp(idp_out, ida_out, &mw, &mwlen, cidp, &zp, credential, tlen) == 0);
  CHECK(mwlen == warrant_len && (!mwlen || memcmp(mw, warrant, mwlen) == 0));
  CHECK(memcmp(idp_out, idp, 32) == 0 && memcmp(ida_out, ida, 32) == 0);
  CHECK(slps_credential_verify(credential, tlen, params, pkp, pka, idp, ida) == 0);
  CHECK(slps_credential_verify(credential, tlen, params, pkp, pka, NULL, NULL) == 0);
  CHECK(slps_credential_verify(credential, tlen, params, pkp, pka, ida, idp) != 0);
  reference_tr(trp, params, pkp); reference_tr(tra, params, pka);
  input[0] = 1; offset = 1;
  memcpy(input + offset, trp, TRBYTES); offset += TRBYTES;
  memcpy(input + offset, tra, TRBYTES); offset += TRBYTES;
  memcpy(input + offset, idp, SEEDBYTES); offset += SEEDBYTES;
  memcpy(input + offset, ida, SEEDBYTES); offset += SEEDBYTES;
  memcpy(input + offset, warrant, warrant_len); offset += warrant_len;
  shake256(reference, CRHBYTES, input, offset);
  slps_mu_authorize(actual, trp, tra, idp, ida, warrant, warrant_len);
  CHECK(memcmp(reference, actual, CRHBYTES) == 0);
  /* Credential cid,z cannot be reinterpreted as a UserSign signature. */
  memcpy(input, tra, TRBYTES); offset = TRBYTES;
  memcpy(input + offset, idp, SEEDBYTES); offset += SEEDBYTES;
  memcpy(input + offset, ida, SEEDBYTES); offset += SEEDBYTES;
  memcpy(input + offset, warrant, warrant_len); offset += warrant_len;
  slps_pack_user_sig(sig2, cidp, &zp);
  CHECK(slps_user_verify(input, offset, sig2, params, pkp) != 0);
  CHECK(slps_agent_sign(sig, message, msg_len, params, credential, tlen, pkp, ska, master) == 0);
  CHECK(slps_agent_verify(message, msg_len, sig, params, pkp, pka, ida, idp) == 0);
  CHECK(slps_agent_verify(message, msg_len, sig, params, pkp, pka, NULL, NULL) == 0);
  CHECK(slps_agent_sign(sig2, message, msg_len, params, credential, tlen, pkp, ska, NULL) == 0);
  CHECK(memcmp(sig, sig2, sizeof(sig)) == 0);
  input[0] = 2;
  memcpy(input + 1, tra, TRBYTES);
  memcpy(input + 1 + TRBYTES, cidp, SLPS_CIDBYTES);
  memcpy(input + 1 + TRBYTES + SLPS_CIDBYTES, message, msg_len);
  shake256(reference, CRHBYTES, input, 1 + TRBYTES + SLPS_CIDBYTES + msg_len);
  slps_mu_agent(actual, tra, cidp, message, msg_len);
  CHECK(memcmp(reference, actual, CRHBYTES) == 0);
  if (msg_len) CHECK(slps_agent_verify(altered, msg_len, sig, params, pkp, pka, NULL, NULL) != 0);
  memcpy(sig2, sig, sizeof(sig)); sig2[0] ^= 1;
  CHECK(slps_agent_verify(message, msg_len, sig2, params, pkp, pka, NULL, NULL) != 0);
  memcpy(sig2, sig, sizeof(sig)); sig2[SLPS_CIDBYTES] ^= 1;
  CHECK(slps_agent_verify(message, msg_len, sig2, params, pkp, pka, NULL, NULL) != 0);
  slps_unpack_sigma(cidp, cida, &za, &hw, sig);
  za.vec[0].coeffs[0] = 2 * (GAMMA1 - BETA);
  slps_pack_sigma(sig2, cidp, cida, &za, &hw);
  CHECK(slps_agent_verify(message, msg_len, sig2, params, pkp, pka, NULL, NULL) != 0);
  if (warrant_len) {
    memcpy(broken, credential, tlen); broken[2 * SEEDBYTES + 8] ^= 1;
    CHECK(slps_credential_verify(broken, tlen, params, pkp, pka, idp, ida) != 0);
  }
  memcpy(broken, credential, tlen);
  memset(broken + 2 * SEEDBYTES, 0xff, 8);
  CHECK(slps_credential_verify(broken, tlen, params, pkp, pka, idp, ida) != 0);
  CHECK(slps_agent_sign(sig2, message, msg_len, params, broken, tlen, pkp, ska, master) != 0);
  CHECK(slps_credential_verify(credential, tlen - 1, params, pkp, pka, idp, ida) != 0);
  CHECK(slps_agent_sign(sig2, message, msg_len, params, credential, tlen - 1, pkp, ska, master) != 0);
  CHECK(slps_unpack_tidp(idp_out, ida_out, &mw, &mwlen, cidp, &zp, credential, 0) != 0);
  mwlen = 123;
  memset(broken, 0xa7, sizeof(broken));
  CHECK(slps_principal_authorize_agent(broken, SLPS_TIDPBYTES - 1, &mwlen,
        params, skp, idp, ida, pka, warrant, warrant_len, master) != 0);
  CHECK(mwlen == 0 && broken[0] == 0xa7);
  CHECK(slps_principal_authorize_agent(broken, sizeof(broken), &mwlen,
        params, skp, idp, ida, pka, NULL, 1, master) != 0);
}

int main(void)
{
  unsigned int i;
  test_primitives();
  for (i = 0; i < 12; ++i) test_protocol(i, 17 + i, 32 + i);
  test_protocol(71, 0, 0);
  test_protocol(72, 600, 600);
  printf("PASS mode=%d checks=%u fixed_challenge_bytes=%d\n", DILITHIUM_MODE, checks, SLPS_CIDBYTES);
  return 0;
}
