from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
import oqs
import nacl.signing
from nacl.public import Box, PublicKey

kem = mlkem.MLKEM768PrivateKey.generate()  # expect: ML-KEM-768 observed-resistant
peer = mlkem.MLKEM768PublicKey.from_public_bytes(data)  # expect: ML-KEM-768 observed-resistant
big = MLKEM1024PrivateKey.from_seed_bytes(seed)  # expect: ML-KEM-1024 observed-resistant
signer = mldsa.MLDSA65PrivateKey.generate()  # expect: ML-DSA-65 observed-resistant
kem.decapsulate(ciphertext)
oqs.KeyEncapsulation("ML-KEM-768")  # expect: ML-KEM-768 observed-resistant
oqs.Signature("ML-DSA-87")  # expect: ML-DSA-87 observed-resistant
oqs.KeyEncapsulation("Kyber768")  # expect: Kyber needs-review
oqs.KeyEncapsulation(name)  # expect: - unresolved
nacl.signing.SigningKey(seed)  # expect: Ed25519 vulnerable
nacl.signing.VerifyKey(public)  # expect: Ed25519 vulnerable
Box(private, PublicKey(public))  # expect: X25519 vulnerable, X25519 vulnerable
import cryptography.hazmat.primitives.hashes
cryptography.hazmat.primitives.hashes.SHA256()  # expect: SHA-256 observed-resistant
