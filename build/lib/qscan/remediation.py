"""Deterministic fix playbooks: concrete, per-ecosystem migration guidance with no AI involved.

Keyed by rule-id prefix (longest match wins). Each entry: a short action plan,
the library/runtime that ships the PQC algorithm, and whether a human decision
is needed (protocol/interop constraints a code change alone can't solve).
Library versions reflect what was available as of late 2026; verify before pinning.
"""
from __future__ import annotations

PLAYBOOKS: dict[str, dict] = {
    "py.": {
        "plan": "Key establishment: replace RSA/ECDH/DH with ML-KEM-768 (hybrid with X25519 for interop). "
                "Signatures: ML-DSA-65. Wrap algorithm choice behind a config value so it can change again.",
        "library": "liboqs-python (oqs.KeyEncapsulation('ML-KEM-768'), oqs.Signature('ML-DSA-65')) or OpenSSL 3.5+ via pyca/cryptography when your build exposes it",
        "snippet": "import oqs\nwith oqs.KeyEncapsulation('ML-KEM-768') as kem:\n    pk = kem.generate_keypair()\n    ct, ss_sender = kem.encap_secret(pk)\n    ss_receiver = kem.decap_secret(ct)",
    },
    "py.hash.weak": {"plan": "Replace MD5/SHA-1 with hashlib.sha256 (or sha384 for long-term integrity).", "library": "hashlib (stdlib)"},
    "py.paramiko": {"plan": "SSH host/user key signatures have no standardized PQ replacement yet; prioritise PQ *key exchange* (mlkem768x25519-sha256, OpenSSH 9.9+/10 default) on servers and clients.", "library": "OpenSSH 10+", "human": True},
    "js.": {
        "plan": "Replace RSA/ECDH key agreement with ML-KEM-768 (hybrid with X25519). Use ML-DSA-65 for signatures.",
        "library": "@noble/post-quantum (ml_kem768, ml_dsa65), or Node.js built-in crypto where your Node version supports ML-KEM/ML-DSA",
        "snippet": "import { ml_kem768 } from '@noble/post-quantum/ml-kem';\nconst { publicKey, secretKey } = ml_kem768.keygen();\nconst { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);\nconst ss2 = ml_kem768.decapsulate(cipherText, secretKey);",
    },
    "js.hash.weak": {"plan": "Use createHash('sha256').", "library": "node:crypto"},
    "js.webcrypto": {"plan": "Browser WebCrypto has no standard ML-KEM/ML-DSA yet; use a vetted JS/WASM library and keep the classical algorithm in a hybrid.", "library": "@noble/post-quantum", "human": True},
    "java.": {
        "plan": "JDK 24+ ships ML-KEM (JEP 496) and ML-DSA (JEP 497). Swap the algorithm string and move to the KEM API for key establishment.",
        "library": "JDK 24+ (or Bouncy Castle 1.79+ on older JDKs)",
        "snippet": "KeyPairGenerator g = KeyPairGenerator.getInstance(\"ML-KEM-768\");\nKeyPair kp = g.generateKeyPair();\nKEM kem = KEM.getInstance(\"ML-KEM\");\nKEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();\nSecretKey ss = kem.newDecapsulator(kp.getPrivate()).decapsulate(enc.encapsulation());\n\nSignature s = Signature.getInstance(\"ML-DSA\");",
    },
    "go.": {
        "plan": "Go 1.24+ has crypto/mlkem in the standard library. Use ML-KEM-768 for key establishment; for signatures use an ML-DSA implementation such as cloudflare/circl.",
        "library": "crypto/mlkem (Go 1.24+), github.com/cloudflare/circl for ML-DSA",
        "snippet": "dk, _ := mlkem.GenerateKey768()\nek := dk.EncapsulationKey()\nsharedKey, ciphertext := ek.Encapsulate()\nsharedKey2, _ := dk.Decapsulate(ciphertext)",
    },
    "go.tls.curves": {"plan": "Add tls.X25519MLKEM768 first in CurvePreferences (or leave it nil: Go 1.24+ enables the hybrid by default).", "library": "crypto/tls (Go 1.24+)",
                      "snippet": "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},"},
    "c.": {"plan": "OpenSSL 3.5+ includes ML-KEM, ML-DSA and SLH-DSA natively; use the EVP_PKEY APIs with algorithm names (e.g. EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL)) and EVP_PKEY_encapsulate/decapsulate.",
           "library": "OpenSSL 3.5+ (or AWS-LC / BoringSSL, or liboqs + oqs-provider on OpenSSL 3.0-3.4)"},
    "cs.": {"plan": ".NET 10 adds System.Security.Cryptography.MLKem and MLDsa (platform crypto library must support them).", "library": ".NET 10+",
            "snippet": "using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);"},
    "conf.nginx.curve": {"plan": "Build nginx against OpenSSL 3.5+ (or BoringSSL/AWS-LC) and put the hybrid group first.", "library": "OpenSSL 3.5+",
                         "snippet": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"},
    "conf.ssl.protocols.old": {"plan": "Disable TLS 1.0/1.1 (hybrid PQ key exchange requires TLS 1.3).", "snippet": "ssl_protocols TLSv1.2 TLSv1.3;"},
    "conf.openssl.groups": {"plan": "Prepend X25519MLKEM768 to Groups (OpenSSL 3.5+ provider or oqs-provider).", "snippet": "Groups = X25519MLKEM768:X25519:P-256"},
    "jose.alg": {"plan": "JOSE/COSE registrations for ML-DSA are still being finalised at the IETF; make the JWT alg configurable, inventory every verifier, and plan dual-signing.", "human": True},
    "tf.tls_private_key": {"plan": "The hashicorp/tls provider has no PQ algorithms; generate PQ/hybrid keys in your PKI/KMS instead and reference them.", "human": True},
    "aws.kms.spec": {"plan": "For signing keys, AWS KMS supports ML_DSA_44/65/87 key specs; create a new key and rotate verifiers. For encryption, use symmetric KMS keys (AES-256) with envelope encryption.",
                     "library": "AWS KMS", "snippet": "KeySpec=ML_DSA_65, KeyUsage=SIGN_VERIFY"},
    "k8s.certmanager": {"plan": "Public WebPKI doesn't issue ML-DSA certs yet; for internal mTLS, plan a private CA with ML-DSA or hybrid certs. Ensure TLS endpoints already use hybrid key exchange (this protects confidentiality today).", "human": True},
    "cli.openssl": {"plan": "With OpenSSL 3.5+: generate PQ keys with genpkey.", "library": "OpenSSL 3.5+",
                    "snippet": "openssl genpkey -algorithm ML-DSA-65 -out key.pem\nopenssl genpkey -algorithm ML-KEM-768 -out kem.pem"},
    "cli.sshkeygen": {"plan": "No standardized PQ SSH signature keys yet; prioritise PQ key exchange (mlkem768x25519-sha256, OpenSSH 9.9+/10 default). Ed25519 is the best classical choice meanwhile.", "library": "OpenSSH 10+", "human": True},
    "ssh.pubkey": {"plan": "Same as SSH keys: enforce mlkem768x25519-sha256 KexAlgorithms on servers; track PQ host-key support.", "human": True,
                   "snippet": "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"},
    "sym.aes128": {"plan": "Move to AES-256 (Grover halves effective strength). Low urgency compared with public-key crypto.", "library": "existing crypto library"},
    "pem.": {"plan": "Inventory owner, purpose and expiry. Re-issue as ML-DSA or hybrid at the next rotation. Private keys in source control must be rotated now and removed from history.", "human": True},
}


def playbook_for(rule_id: str) -> dict:
    best = ""
    for key in PLAYBOOKS:
        if rule_id.startswith(key) and len(key) > len(best):
            best = key
    return PLAYBOOKS.get(best, {"plan": "Replace with the NIST PQC equivalent.", "human": True})
