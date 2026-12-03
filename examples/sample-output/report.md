# Post-quantum crypto inventory: `sample-repo`

- **25** quantum-vulnerable usages in **10** files
- **13** exposed to *harvest-now, decrypt-later* (key exchange / encryption / TLS)
- **2** post-quantum usages already present
- By priority: P1: 12, P2: 12, P3: 1

Migration targets: **ML-KEM** (FIPS 203) for key establishment, **ML-DSA** (FIPS 204) / **SLH-DSA** (FIPS 205) for signatures, hybrid X25519MLKEM768 for TLS.

| Pri | Algorithm | Role | Location | Migrate to | Triage |
|---|---|---|---|---|---|
| P1 | TLS 1.0/1.1 | tls-config | `deploy/nginx.conf:3` | Enable hybrid X25519MLKEM768 key exchange; TLS 1.3 only | - |
| P1 | TLS groups (nginx) | tls-config | `deploy/nginx.conf:4` | Enable hybrid X25519MLKEM768 key exchange; TLS 1.3 only | - |
| P1 | TLS curves (classical only) | tls-config | `src/gateway/server.go:13` | Enable hybrid X25519MLKEM768 key exchange; TLS 1.3 only | - |
| P1 | RSA | public-key-encryption | `src/api/auth.py:6` | ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption | - |
| P1 | ECDH | key-exchange | `src/api/auth.py:13` | ML-KEM-768 (FIPS 203); for TLS use hybrid X25519MLKEM768 | - |
| P1 | RSA/EC/DH | public-key-encryption | `src/gateway/client.ts:2` | ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption | - |
| P1 | ECDH | key-exchange | `src/gateway/client.ts:3` | ML-KEM-768 (FIPS 203); for TLS use hybrid X25519MLKEM768 | - |
| P1 | RSA/ECDSA/ECDH (WebCrypto) | public-key-encryption | `src/gateway/client.ts:5` | ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption | - |
| P1 | RSA | public-key-encryption | `src/gateway/server.go:18` | ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption | - |
| P1 | ECDH | key-exchange | `src/gateway/server.go:19` | ML-KEM-768 (FIPS 203); for TLS use hybrid X25519MLKEM768 | - |
| P1 | RSA/EC/DSA/DH | public-key-encryption | `src/payments/Vault.java:7` | ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption | - |
| P1 | RSA encryption | public-key-encryption | `src/payments/Vault.java:10` | ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption | - |
| P2 | X.509 certificate (rsaEncryption 2048-bit, expires Dec  3 20:40:44 2027 GMT) | key-material | `certs/server.crt:1` | Re-issue as ML-DSA / ML-KEM keys (or hybrid) and plan rotation | - |
| P2 | Private Key (algorithm not in header) | key-material | `certs/server.key:1` | Re-issue as ML-DSA / ML-KEM keys (or hybrid) and plan rotation | - |
| P2 | RSA/EC (openssl CLI) | key-material | `deploy/bootstrap.sh:2` | Re-issue as ML-DSA / ML-KEM keys (or hybrid) and plan rotation | - |
| P2 | RSA/ECC (AWS KMS key spec) | key-material | `deploy/kms.tf:2` | Re-issue as ML-DSA / ML-KEM keys (or hybrid) and plan rotation | - |
| P2 | RSA/ECDSA (Terraform tls_private_key) | key-material | `deploy/kms.tf:6` | Re-issue as ML-DSA / ML-KEM keys (or hybrid) and plan rotation | - |
| P2 | SSH keys | signature | `deploy/bootstrap.sh:3` | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots/firmware; hybrid/composite certs during transition | - |
| P2 | RSA/ECDSA JWT | signature | `src/api/auth.py:9` | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots/firmware; hybrid/composite certs during transition | - |
| P2 | ECC | signature | `src/api/auth.py:12` | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots/firmware; hybrid/composite certs during transition | - |
| P2 | ECC | signature | `src/api/auth.py:12` | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots/firmware; hybrid/composite certs during transition | - |
| P2 | RSA/ECDSA signature | signature | `src/payments/Vault.java:15` | ML-DSA-65 (FIPS 204); SLH-DSA (FIPS 205) for long-lived roots/firmware; hybrid/composite certs during transition | - |
| P2 | MD5/SHA-1 | hash | `src/api/auth.py:16` | SHA-256 or stronger (SHA-384 / SHA3-384 for long-term integrity) | - |
| P2 | MD5/SHA-1 | hash | `src/gateway/client.ts:4` | SHA-256 or stronger (SHA-384 / SHA3-384 for long-term integrity) | - |
| P3 | RSA | public-key-encryption | `tests/test_auth.py:2` | ML-KEM-768 KEM + AES-256-GCM (KEM/DEM) instead of RSA encryption | - |

## Fix playbooks

### conf.ssl.protocols.old

Disable TLS 1.0/1.1 (hybrid PQ key exchange requires TLS 1.3).

```
ssl_protocols TLSv1.2 TLSv1.3;
```

Locations: `deploy/nginx.conf:3`

### conf.nginx.curve

Build nginx against OpenSSL 3.5+ (or BoringSSL/AWS-LC) and put the hybrid group first.

**Use:** OpenSSL 3.5+

```
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

Locations: `deploy/nginx.conf:4`

### go.tls.curves

Add tls.X25519MLKEM768 first in CurvePreferences (or leave it nil: Go 1.24+ enables the hybrid by default).

**Use:** crypto/tls (Go 1.24+)

```
CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
```

Locations: `src/gateway/server.go:13`

### py.rsa.generate

Key establishment: replace RSA/ECDH/DH with ML-KEM-768 (hybrid with X25519 for interop). Signatures: ML-DSA-65. Wrap algorithm choice behind a config value so it can change again.

**Use:** liboqs-python (oqs.KeyEncapsulation('ML-KEM-768'), oqs.Signature('ML-DSA-65')) or OpenSSL 3.5+ via pyca/cryptography when your build exposes it

```
import oqs
with oqs.KeyEncapsulation('ML-KEM-768') as kem:
    pk = kem.generate_keypair()
    ct, ss_sender = kem.encap_secret(pk)
    ss_receiver = kem.decap_secret(ct)
```

Locations: `src/api/auth.py:6`, `tests/test_auth.py:2`

### py.ecdh

Key establishment: replace RSA/ECDH/DH with ML-KEM-768 (hybrid with X25519 for interop). Signatures: ML-DSA-65. Wrap algorithm choice behind a config value so it can change again.

**Use:** liboqs-python (oqs.KeyEncapsulation('ML-KEM-768'), oqs.Signature('ML-DSA-65')) or OpenSSL 3.5+ via pyca/cryptography when your build exposes it

```
import oqs
with oqs.KeyEncapsulation('ML-KEM-768') as kem:
    pk = kem.generate_keypair()
    ct, ss_sender = kem.encap_secret(pk)
    ss_receiver = kem.decap_secret(ct)
```

Locations: `src/api/auth.py:13`

### js.generateKeyPair

Replace RSA/ECDH key agreement with ML-KEM-768 (hybrid with X25519). Use ML-DSA-65 for signatures.

**Use:** @noble/post-quantum (ml_kem768, ml_dsa65), or Node.js built-in crypto where your Node version supports ML-KEM/ML-DSA

```
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
const { publicKey, secretKey } = ml_kem768.keygen();
const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
const ss2 = ml_kem768.decapsulate(cipherText, secretKey);
```

Locations: `src/gateway/client.ts:2`

### js.ecdh

Replace RSA/ECDH key agreement with ML-KEM-768 (hybrid with X25519). Use ML-DSA-65 for signatures.

**Use:** @noble/post-quantum (ml_kem768, ml_dsa65), or Node.js built-in crypto where your Node version supports ML-KEM/ML-DSA

```
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
const { publicKey, secretKey } = ml_kem768.keygen();
const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
const ss2 = ml_kem768.decapsulate(cipherText, secretKey);
```

Locations: `src/gateway/client.ts:3`

### js.webcrypto  (needs a human decision)

Browser WebCrypto has no standard ML-KEM/ML-DSA yet; use a vetted JS/WASM library and keep the classical algorithm in a hybrid.

**Use:** @noble/post-quantum

Locations: `src/gateway/client.ts:5`

### go.rsa

Go 1.24+ has crypto/mlkem in the standard library. Use ML-KEM-768 for key establishment; for signatures use an ML-DSA implementation such as cloudflare/circl.

**Use:** crypto/mlkem (Go 1.24+), github.com/cloudflare/circl for ML-DSA

```
dk, _ := mlkem.GenerateKey768()
ek := dk.EncapsulationKey()
sharedKey, ciphertext := ek.Encapsulate()
sharedKey2, _ := dk.Decapsulate(ciphertext)
```

Locations: `src/gateway/server.go:18`

### go.ecdh

Go 1.24+ has crypto/mlkem in the standard library. Use ML-KEM-768 for key establishment; for signatures use an ML-DSA implementation such as cloudflare/circl.

**Use:** crypto/mlkem (Go 1.24+), github.com/cloudflare/circl for ML-DSA

```
dk, _ := mlkem.GenerateKey768()
ek := dk.EncapsulationKey()
sharedKey, ciphertext := ek.Encapsulate()
sharedKey2, _ := dk.Decapsulate(ciphertext)
```

Locations: `src/gateway/server.go:19`

### java.kpg

JDK 24+ ships ML-KEM (JEP 496) and ML-DSA (JEP 497). Swap the algorithm string and move to the KEM API for key establishment.

**Use:** JDK 24+ (or Bouncy Castle 1.79+ on older JDKs)

```
KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-768");
KeyPair kp = g.generateKeyPair();
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey ss = kem.newDecapsulator(kp.getPrivate()).decapsulate(enc.encapsulation());

Signature s = Signature.getInstance("ML-DSA");
```

Locations: `src/payments/Vault.java:7`

### java.cipher.rsa

JDK 24+ ships ML-KEM (JEP 496) and ML-DSA (JEP 497). Swap the algorithm string and move to the KEM API for key establishment.

**Use:** JDK 24+ (or Bouncy Castle 1.79+ on older JDKs)

```
KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-768");
KeyPair kp = g.generateKeyPair();
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey ss = kem.newDecapsulator(kp.getPrivate()).decapsulate(enc.encapsulation());

Signature s = Signature.getInstance("ML-DSA");
```

Locations: `src/payments/Vault.java:10`

### pem.certificate  (needs a human decision)

Inventory owner, purpose and expiry. Re-issue as ML-DSA or hybrid at the next rotation. Private keys in source control must be rotated now and removed from history.

Locations: `certs/server.crt:1`

### pem.private  (needs a human decision)

Inventory owner, purpose and expiry. Re-issue as ML-DSA or hybrid at the next rotation. Private keys in source control must be rotated now and removed from history.

Locations: `certs/server.key:1`

### cli.openssl

With OpenSSL 3.5+: generate PQ keys with genpkey.

**Use:** OpenSSL 3.5+

```
openssl genpkey -algorithm ML-DSA-65 -out key.pem
openssl genpkey -algorithm ML-KEM-768 -out kem.pem
```

Locations: `deploy/bootstrap.sh:2`

### aws.kms.spec

For signing keys, AWS KMS supports ML_DSA_44/65/87 key specs; create a new key and rotate verifiers. For encryption, use symmetric KMS keys (AES-256) with envelope encryption.

**Use:** AWS KMS

```
KeySpec=ML_DSA_65, KeyUsage=SIGN_VERIFY
```

Locations: `deploy/kms.tf:2`

### tf.tls_private_key  (needs a human decision)

The hashicorp/tls provider has no PQ algorithms; generate PQ/hybrid keys in your PKI/KMS instead and reference them.

Locations: `deploy/kms.tf:6`

### cli.sshkeygen  (needs a human decision)

No standardized PQ SSH signature keys yet; prioritise PQ key exchange (mlkem768x25519-sha256, OpenSSH 9.9+/10 default). Ed25519 is the best classical choice meanwhile.

**Use:** OpenSSH 10+

Locations: `deploy/bootstrap.sh:3`

### jose.alg  (needs a human decision)

JOSE/COSE registrations for ML-DSA are still being finalised at the IETF; make the JWT alg configurable, inventory every verifier, and plan dual-signing.

Locations: `src/api/auth.py:9`

### py.ec.generate

Key establishment: replace RSA/ECDH/DH with ML-KEM-768 (hybrid with X25519 for interop). Signatures: ML-DSA-65. Wrap algorithm choice behind a config value so it can change again.

**Use:** liboqs-python (oqs.KeyEncapsulation('ML-KEM-768'), oqs.Signature('ML-DSA-65')) or OpenSSL 3.5+ via pyca/cryptography when your build exposes it

```
import oqs
with oqs.KeyEncapsulation('ML-KEM-768') as kem:
    pk = kem.generate_keypair()
    ct, ss_sender = kem.encap_secret(pk)
    ss_receiver = kem.decap_secret(ct)
```

Locations: `src/api/auth.py:12`

### py.ec.curve

Key establishment: replace RSA/ECDH/DH with ML-KEM-768 (hybrid with X25519 for interop). Signatures: ML-DSA-65. Wrap algorithm choice behind a config value so it can change again.

**Use:** liboqs-python (oqs.KeyEncapsulation('ML-KEM-768'), oqs.Signature('ML-DSA-65')) or OpenSSL 3.5+ via pyca/cryptography when your build exposes it

```
import oqs
with oqs.KeyEncapsulation('ML-KEM-768') as kem:
    pk = kem.generate_keypair()
    ct, ss_sender = kem.encap_secret(pk)
    ss_receiver = kem.decap_secret(ct)
```

Locations: `src/api/auth.py:12`

### java.sig

JDK 24+ ships ML-KEM (JEP 496) and ML-DSA (JEP 497). Swap the algorithm string and move to the KEM API for key establishment.

**Use:** JDK 24+ (or Bouncy Castle 1.79+ on older JDKs)

```
KeyPairGenerator g = KeyPairGenerator.getInstance("ML-KEM-768");
KeyPair kp = g.generateKeyPair();
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey ss = kem.newDecapsulator(kp.getPrivate()).decapsulate(enc.encapsulation());

Signature s = Signature.getInstance("ML-DSA");
```

Locations: `src/payments/Vault.java:15`

### py.hash.weak

Replace MD5/SHA-1 with hashlib.sha256 (or sha384 for long-term integrity).

**Use:** hashlib (stdlib)

Locations: `src/api/auth.py:16`

### js.hash.weak

Use createHash('sha256').

**Use:** node:crypto

Locations: `src/gateway/client.ts:4`


## Already post-quantum

- ML-KEM / Kyber at `src/gateway/pq.go:5`
- ML-KEM (Go crypto/mlkem) at `src/gateway/pq.go:6`
