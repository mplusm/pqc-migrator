"""Check a live TLS endpoint for post-quantum readiness.

    python3 -m qscan.tls example.com [host:port ...] [--json]

Standard library only. The key-exchange and protocol-version probes send hand-built
ClientHello messages and read only the server's first reply (ServerHello,
HelloRetryRequest or alert), so they don't depend on the local OpenSSL having
ML-KEM. No handshake is completed and no application data is sent.

What it reports:
  * key exchange: does the server negotiate the hybrid X25519MLKEM768 group
    (by default, or only when it's the client's only choice), only the
    pre-standard X25519Kyber768Draft00, or classical groups only;
  * protocol versions accepted (TLS 1.3 / 1.2 / 1.1 / 1.0);
  * the certificate's key and signature algorithms (from a normal handshake).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time

TIMEOUT = 6.0

GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
          0x6399: "X25519Kyber768Draft00", 0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1",
          0x0019: "secp521r1", 0x001E: "X448", 0x0100: "ffdhe2048", 0x0101: "ffdhe3072"}
PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED}
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
ALERTS = {40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error", 70: "protocol_version",
          71: "insufficient_security", 80: "internal_error", 109: "missing_extension", 112: "unrecognized_name"}
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x009D, 0xC013, 0xC014, 0x002F, 0x0035]
LEGACY_SUITES = [0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035, 0x000A]
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808, 0x0201, 0x0203]


# ---------- ClientHello construction ----------
def _u8(b: bytes) -> bytes: return struct.pack("!B", len(b)) + b
def _u16(b: bytes) -> bytes: return struct.pack("!H", len(b)) + b
def _ext(t: int, body: bytes) -> bytes: return struct.pack("!H", t) + _u16(body)


def _mlkem768_ek() -> bytes:
    """A well-formed ML-KEM-768 encapsulation key (every coefficient < q), so it
    passes the FIPS 203 input check. The matching secret key is never needed:
    the probe stops at the server's first reply."""
    q, out = 3329, bytearray()
    rnd = os.urandom(768 * 2)
    coeffs = [int.from_bytes(rnd[i:i + 2], "little") % q for i in range(0, len(rnd), 2)]
    for a, b in zip(coeffs[0::2], coeffs[1::2]):
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + os.urandom(32)  # 1152-byte t-hat + 32-byte rho = 1184


def _key_share(group: int) -> bytes:
    if group == 0x11EC: return _mlkem768_ek() + os.urandom(32)        # ML-KEM first, then X25519
    if group == 0x6399: return os.urandom(32) + _mlkem768_ek()        # draft: X25519 first
    if group == 0x001D: return os.urandom(32)
    raise ValueError(group)


def client_hello(host: str | None, version: int, groups: list[int], share: int | None) -> bytes:
    """version 0x0304 = offer TLS 1.3 (and 1.2); otherwise a plain hello at that legacy version."""
    tls13 = version == 0x0304
    suites = (TLS13_SUITES + TLS12_SUITES) if tls13 else (TLS12_SUITES if version == 0x0303 else LEGACY_SUITES)
    exts = b""
    if host:
        name = host.encode("idna")
        exts += _ext(0x0000, _u16(b"\x00" + _u16(name)))
    exts += _ext(0x000A, _u16(b"".join(struct.pack("!H", g) for g in groups)))
    exts += _ext(0x000B, _u8(b"\x00"))
    if version >= 0x0303:
        exts += _ext(0x000D, _u16(b"".join(struct.pack("!H", s) for s in SIG_ALGS)))
    exts += _ext(0x0010, _u16(_u8(b"http/1.1")))
    exts += _ext(0xFF01, b"\x00")
    if tls13:
        exts += _ext(0x002B, _u8(b"\x03\x04\x03\x03"))
        exts += _ext(0x002D, _u8(b"\x01"))
        shares = b""
        if share is not None:
            ks = _key_share(share)
            shares = struct.pack("!H", share) + _u16(ks)
        exts += _ext(0x0033, _u16(shares))
    body = (struct.pack("!H", min(version, 0x0303)) + os.urandom(32) + _u8(os.urandom(32))
            + _u16(b"".join(struct.pack("!H", s) for s in suites)) + _u8(b"\x00") + _u16(exts))
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + _u16(hs)


# ---------- Reading the first reply ----------
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf


def _first_reply(sock: socket.socket) -> dict:
    hs = b""
    while True:
        hdr = _recv_exact(sock, 5)
        ctype, _, length = hdr[0], hdr[1:3], struct.unpack("!H", hdr[3:5])[0]
        payload = _recv_exact(sock, length)
        if ctype == 21:
            desc = payload[1] if len(payload) > 1 else 0
            return {"kind": "alert", "alert": ALERTS.get(desc, str(desc))}
        if ctype != 22:
            return {"kind": "other", "detail": f"record type {ctype}"}
        hs += payload
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            break
    if hs[0] != 2:
        return {"kind": "other", "detail": f"handshake type {hs[0]}"}
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    version = struct.unpack("!H", body[0:2])[0]
    random = body[2:34]
    p = 34
    sid_len = body[p]; p += 1 + sid_len
    suite = struct.unpack("!H", body[p:p + 2])[0]; p += 3
    group = None
    if p + 2 <= len(body):
        end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]; p += 2
        while p + 4 <= end:
            et, el = struct.unpack("!HH", body[p:p + 4]); data = body[p + 4:p + 4 + el]; p += 4 + el
            if et == 0x002B and len(data) >= 2:
                version = struct.unpack("!H", data[:2])[0]
            elif et == 0x0033 and len(data) >= 2:
                group = struct.unpack("!H", data[:2])[0]
    kind = "hrr" if random == HRR_RANDOM else "server_hello"
    return {"kind": kind, "version": version, "suite": suite, "group": group}


def probe(ip: str, port: int, host: str | None, version: int, groups: list[int], share: int | None) -> dict:
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT) as s:
            s.settimeout(TIMEOUT)
            s.sendall(client_hello(host, version, groups, share))
            return _first_reply(s)
    except (socket.timeout, TimeoutError):
        return {"kind": "error", "detail": "timed out"}
    except (ConnectionError, OSError) as e:
        return {"kind": "error", "detail": str(e) or e.__class__.__name__}
    except Exception as e:  # malformed reply
        return {"kind": "error", "detail": f"unreadable reply ({e.__class__.__name__})"}


# ---------- Certificate ----------
_OIDS = {  # DER-encoded OID bodies, for when openssl isn't installed
    "2a864886f70d010101": "RSA", "2a8648ce3d0201": "EC", "2b6570": "Ed25519", "2b6571": "Ed448",
    "608648016503040311": "ML-DSA-44", "608648016503040312": "ML-DSA-65", "608648016503040313": "ML-DSA-87",
}


def describe_cert(der: bytes) -> dict:
    info: dict = {}
    if shutil.which("openssl"):
        with tempfile.NamedTemporaryFile(suffix=".der") as f:
            f.write(der); f.flush()
            out = subprocess.run(["openssl", "x509", "-inform", "DER", "-in", f.name, "-noout", "-text"],
                                 capture_output=True, text=True, timeout=10).stdout
        alg = re.search(r"Public Key Algorithm:\s*(\S+)", out)
        bits = re.search(r"Public-Key:\s*\((\d+) bit\)", out)
        curve = re.search(r"(?:ASN1 OID|NIST CURVE):\s*(\S+)", out)
        sig = re.search(r"Signature Algorithm:\s*(\S+)", out)
        subj = re.search(r"Subject:.*?CN\s*=\s*([^,\n]+)", out)
        issuer = re.search(r"Issuer:.*?(?:O\s*=\s*([^,\n]+))", out)
        after = re.search(r"Not After\s*:\s*(.+)", out)
        a = (alg.group(1) if alg else "").lower()
        info["key_type"] = ("RSA" if "rsa" in a else "EC" if "ec" in a and "ed" not in a else
                            "Ed25519" if "ed25519" in a else "ML-DSA" if "ml-dsa" in a or "mldsa" in a else alg.group(1) if alg else "unknown")
        info["key_bits"] = int(bits.group(1)) if bits else None
        info["curve"] = curve.group(1) if curve else None
        info["signature"] = sig.group(1) if sig else None
        info["subject"] = subj.group(1).strip() if subj else None
        info["issuer"] = issuer.group(1).strip() if issuer else None
        info["not_after"] = after.group(1).strip() if after else None
    else:
        hexd = der.hex()
        info["key_type"] = next((v for k, v in _OIDS.items() if k in hexd), "unknown")
    kt = info["key_type"]
    info["pq"] = kt.startswith("ML-DSA") or kt.startswith("SLH-DSA")
    label = kt
    if kt == "RSA" and info.get("key_bits"): label = f"RSA {info['key_bits']}"
    elif kt == "EC" and info.get("curve"): label = f"ECDSA {info['curve']}"
    info["label"] = label
    return info


def cert_check(ip: str, port: int, host: str) -> dict:
    def connect(verify: bool):
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection((ip, port), timeout=TIMEOUT)
        s = ctx.wrap_socket(raw, server_hostname=host)
        try:
            der = s.getpeercert(binary_form=True)
            chain = []
            if hasattr(s, "get_unverified_chain"):
                try: chain = [c if isinstance(c, bytes) else c.public_bytes(ssl._ssl.ENCODING_DER) for c in s.get_unverified_chain()]
                except Exception: chain = []
            return der, s.version(), s.cipher()[0] if s.cipher() else None, chain
        finally:
            s.close()
    out: dict = {}
    try:
        der, ver, cipher, chain = connect(True)
        out["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        out["trusted"] = False
        out["trust_error"] = e.verify_message or str(e)
        try:
            der, ver, cipher, chain = connect(False)
        except Exception as e2:
            return {"error": f"TLS handshake failed: {e2}"}
    except Exception as e:
        return {"error": f"TLS handshake failed: {e}"}
    out.update(describe_cert(der))
    out["negotiated"] = {"version": ver, "cipher": cipher}
    if len(chain) > 1:
        out["chain"] = [describe_cert(c)["label"] for c in chain[1:4]]
    return out


# ---------- The check ----------
def check(host: str, port: int = 443, ip: str | None = None) -> dict:
    """Run every probe against host:port. Pass ip to pin the address (the web service does,
    after its own resolution and allow-list check)."""
    t0 = time.time()
    ip = ip or socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
    sni = None if re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", host) else host
    r: dict = {"host": host, "port": port, "ip": ip}

    main = probe(ip, port, sni, 0x0304, [0x11EC, 0x001D, 0x0017, 0x0018], 0x11EC)
    kex = {"probe": main}
    if main["kind"] == "error":
        return {**r, "error": f"Could not connect: {main['detail']}", "elapsed_s": round(time.time() - t0, 1)}
    tls13 = main.get("version") == 0x0304
    if main["kind"] == "server_hello" and tls13 and main.get("group") in PQ_GROUPS:
        kex.update(status="pq_default", group=GROUPS.get(main["group"]))
    else:
        if tls13:
            kex["classical_group"] = GROUPS.get(main.get("group"), hex(main["group"])) if main.get("group") else None
            only = probe(ip, port, sni, 0x0304, [0x11EC], 0x11EC)
            if only.get("kind") in ("server_hello", "hrr") and only.get("group") == 0x11EC:
                kex.update(status="pq_supported", group="X25519MLKEM768")
            else:
                draft = probe(ip, port, sni, 0x0304, [0x6399], 0x6399)
                if draft.get("kind") in ("server_hello", "hrr") and draft.get("group") == 0x6399:
                    kex.update(status="kyber_draft", group="X25519Kyber768Draft00")
                else:
                    kex.update(status="classical", group=kex["classical_group"])
        elif main["kind"] == "server_hello":
            kex.update(status="no_tls13", group=None)
        else:
            kex.update(status="unknown", group=None, detail=main.get("alert") or main.get("detail"))
    r["kex"] = kex

    versions = {"TLS 1.3": tls13}
    for name, v in (("TLS 1.2", 0x0303), ("TLS 1.1", 0x0302), ("TLS 1.0", 0x0301)):
        p = probe(ip, port, sni, v, [0x001D, 0x0017, 0x0018], None)
        versions[name] = p.get("kind") == "server_hello" and p.get("version") == v
    r["versions"] = versions
    r["cert"] = cert_check(ip, port, host) if sni else {"error": "certificate check needs a host name"}
    r["findings"] = findings(r)
    r["elapsed_s"] = round(time.time() - t0, 1)
    return r


KEX_FIX = ("Enable the hybrid group X25519MLKEM768 and list it first. It needs OpenSSL 3.5+ (or BoringSSL / AWS-LC); "
           "on nginx: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1; Go 1.24+ servers do this by default. "
           "On a CDN or cloud load balancer, turn on its post-quantum TLS option or pick a TLS policy that includes it. "
           "It's a hybrid, so it is never weaker than today's X25519.")


def findings(r: dict) -> list[dict]:
    f = []
    k = r["kex"]["status"]
    if k == "pq_default":
        f.append({"priority": "INFO", "title": "Post-quantum key exchange in use",
                  "detail": f"The server picked {r['kex']['group']} when a post-quantum-capable client offered it. Recorded traffic is protected against a future quantum computer.", "fix": ""})
    elif k == "pq_supported":
        f.append({"priority": "P2", "title": "Post-quantum key exchange supported, but not preferred",
                  "detail": f"The server accepts X25519MLKEM768 only when it is the client's only choice. With a normal browser it chose {r['kex'].get('classical_group') or 'a classical group'}, so most traffic is still classical.",
                  "fix": "Put X25519MLKEM768 first in the server's group list."})
    elif k == "kyber_draft":
        f.append({"priority": "P1", "title": "Only the pre-standard Kyber draft is supported",
                  "detail": "X25519Kyber768Draft00 was a draft that browsers have dropped. Clients now offer the standard X25519MLKEM768, which this server doesn't accept, so connections fall back to classical key exchange.",
                  "fix": KEX_FIX})
    elif k == "classical":
        f.append({"priority": "P1", "title": "Key exchange is not post-quantum",
                  "detail": f"The server only negotiates classical key exchange ({r['kex'].get('group') or 'classical'}). Traffic recorded today can be decrypted once a large quantum computer exists (harvest now, decrypt later).",
                  "fix": KEX_FIX})
    elif k == "no_tls13":
        f.append({"priority": "P1", "title": "TLS 1.3 is not supported",
                  "detail": "Post-quantum key exchange needs TLS 1.3. This server only speaks older versions, so key exchange is classical.",
                  "fix": "Enable TLS 1.3 (OpenSSL 1.1.1+), then the hybrid group X25519MLKEM768. " + KEX_FIX})
    else:
        f.append({"priority": "P2", "title": "Key exchange could not be determined",
                  "detail": f"The server rejected the test handshake ({r['kex'].get('detail') or 'no reply'}).", "fix": ""})
    old = [v for v in ("TLS 1.0", "TLS 1.1") if r["versions"].get(v)]
    if old:
        f.append({"priority": "P1", "title": f"{' and '.join(old)} accepted",
                  "detail": "These versions are deprecated and weak even against classical attackers.",
                  "fix": "Allow TLS 1.2 and 1.3 only (nginx: ssl_protocols TLSv1.2 TLSv1.3;)."})
    c = r.get("cert") or {}
    if c.get("error"):
        f.append({"priority": "P2", "title": "Certificate could not be read", "detail": c["error"], "fix": ""})
    elif c.get("pq"):
        f.append({"priority": "INFO", "title": "Post-quantum certificate", "detail": f"The certificate uses {c['label']}.", "fix": ""})
    else:
        weak = c.get("key_type") == "RSA" and (c.get("key_bits") or 0) < 2048
        f.append({"priority": "P1" if weak else "P2",
                  "title": f"Certificate key is quantum-vulnerable ({c.get('label', 'unknown')})",
                  "detail": ("The certificate's key is under 2048 bits, weak even today. " if weak else "")
                  + "Certificates are signatures, so they can't be harvested and broken later the way key exchange can; they matter once a quantum computer exists. "
                    "Public certificate authorities don't issue post-quantum certificates yet, so this is expected today.",
                  "fix": "Keep certificate issuance automated (ACME) and short-lived so the switch to ML-DSA or composite certificates is a configuration change when CAs and browsers support it."})
    if c and not c.get("error") and c.get("trusted") is False:
        f.append({"priority": "P3", "title": "Certificate is not trusted", "detail": c.get("trust_error", ""), "fix": ""})
    return f


def _fmt(r: dict) -> str:
    if r.get("error"):
        return f"{r['host']}:{r['port']}  ERROR  {r['error']}"
    lines = [f"{r['host']}:{r['port']} ({r['ip']})  {r['elapsed_s']}s",
             f"  key exchange: {r['kex']['status']}" + (f" ({r['kex']['group']})" if r['kex'].get('group') else ""),
             "  versions: " + ", ".join(f"{k} {'yes' if v else 'no'}" for k, v in r["versions"].items()),
             f"  certificate: {r['cert'].get('label', r['cert'].get('error'))}" + (f", signed {r['cert']['signature']}" if r['cert'].get('signature') else "")]
    for f in r["findings"]:
        lines.append(f"  [{f['priority']}] {f['title']}")
    return "\n".join(lines)


def _target(arg: str) -> tuple[str, int]:
    arg = re.sub(r"^[a-z]+://", "", arg.strip()).split("/")[0]
    if arg.count(":") == 1:
        h, p = arg.split(":"); return h, int(p)
    return arg, 443


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="qscan-tls", description="Check TLS endpoints for post-quantum key exchange and certificates.")
    ap.add_argument("targets", nargs="+", help="host, host:port or https:// URL")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--fail-on", choices=["P1", "P2"], help="exit 1 if any finding at or above this priority")
    a = ap.parse_args(argv)
    results = []
    for t in a.targets:
        h, p = _target(t)
        try:
            results.append(check(h, p))
        except Exception as e:
            results.append({"host": h, "port": p, "error": str(e)})
    print(json.dumps(results, indent=2) if a.json else "\n\n".join(_fmt(r) for r in results))
    rank = {"P1": 1, "P2": 2}
    if a.fail_on and any(f["priority"] in rank and rank[f["priority"]] <= rank[a.fail_on]
                         for r in results for f in r.get("findings", [])):
        return 1
    return 0 if all(not r.get("error") for r in results) else 2


if __name__ == "__main__":
    sys.exit(main())
