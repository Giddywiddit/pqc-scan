import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import * as falcon from '@noble/post-quantum/falcon.js';

const keys = ml_kem768.keygen(); // expect: ML-KEM-768 observed-resistant
ml_kem768.encapsulate(keys.publicKey); // expect: ML-KEM-768 observed-resistant
ml_dsa65.sign(message, secretKey); // expect: ML-DSA-65 observed-resistant
slh_dsa_sha2_128s.keygen(); // expect: SLH-DSA-SHA2-128s observed-resistant
ml_kem768_x25519.keygen(); // expect: X-Wing observed-resistant
falcon.falcon512.keygen(); // expect: Falcon-512 observed-resistant
ml_kem768.lengths;
