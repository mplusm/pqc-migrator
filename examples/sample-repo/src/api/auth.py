import hashlib
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding

# Session token signing key
signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

def issue_token(claims):
    return jwt.encode(claims, signing_key, algorithm="RS256")

def ecdh_shared(peer_public):
    priv = ec.generate_private_key(ec.SECP256R1())
    return priv.exchange(ec.ECDH(), peer_public)

def legacy_fingerprint(data):
    return hashlib.md5(data).hexdigest()
