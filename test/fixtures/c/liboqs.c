#include <oqs/oqs.h>

void kem(void) {
  OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768); /* expect: ML-KEM-768 observed-resistant */
  OQS_KEM *named = OQS_KEM_new("ML-KEM-1024"); /* expect: ML-KEM-1024 observed-resistant */
  OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65); /* expect: ML-DSA-65 observed-resistant */
  OQS_SIG *slh = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s); /* expect: SLH-DSA-SHA2-128s observed-resistant */
  OQS_KEM *old = OQS_KEM_new(OQS_KEM_alg_kyber_768); /* expect: Kyber needs-review */
  OQS_KEM_ml_kem_768_keypair(pk, sk); /* expect: ML-KEM-768 observed-resistant */
  OQS_SIG_ml_dsa_44_sign(sig_out, &len, msg, msg_len, sk); /* expect: ML-DSA-44 observed-resistant */
  OQS_KEM_keypair(kem, pk, sk);
}
