import csv
import os
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, PublicFormat)

from common import measure, summarize

OUT = sys.argv[1] if len(sys.argv) > 1 else 'results/classical.csv'
MSG = bytes(range(256)) * 4  # le même message de 1 Kio que pour SLH-DSA
SLOW_KEYGEN = {'RSA-7680': 3, 'RSA-15360': 1}  # nombre d'essais de keygen très lents

# nom, famille, bits de sécurité classiques, fabrique de clé, hachage du message
CASES = [
    ('ECDSA-P224', 'ECDSA', 112, lambda: ec.generate_private_key(ec.SECP224R1()), hashes.SHA256()),
    ('ECDSA-P256', 'ECDSA', 128, lambda: ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()),
    ('ECDSA-P384', 'ECDSA', 192, lambda: ec.generate_private_key(ec.SECP384R1()), hashes.SHA384()),
    ('ECDSA-P521', 'ECDSA', 256, lambda: ec.generate_private_key(ec.SECP521R1()), hashes.SHA512()),
    ('RSA-2048', 'RSA', 112, lambda: rsa.generate_private_key(65537, 2048), hashes.SHA256()),
    ('RSA-3072', 'RSA', 128, lambda: rsa.generate_private_key(65537, 3072), hashes.SHA256()),
    ('RSA-7680', 'RSA', 192, lambda: rsa.generate_private_key(65537, 7680), hashes.SHA384()),
    # RSA-15360 : très long, à lancer à part ou à exclure (voir 4.4)
    # ('RSA-15360', 'RSA', 256, lambda: rsa.generate_private_key(65537, 15360), hashes.SHA512()),
]


def sizes(family, key, sig):
    pub = key.public_key()
    if family == 'ECDSA':
        coord = (key.curve.key_size + 7) // 8
        pk = pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return {'pk_bytes': len(pk), 'sk_bytes': coord, 'sig_bytes': 2 * coord}
    pk = pub.public_bytes(Encoding.DER, PublicFormat.PKCS1)
    sk = key.private_bytes(Encoding.DER, PrivateFormat.TraditionalOpenSSL, NoEncryption())
    return {'pk_bytes': len(pk), 'sk_bytes': len(sk), 'sig_bytes': len(sig)}


def bench_case(name, family, bits, make, h, raw_rows):
    keys = []

    def gen():
        keys.append(make())

    if name in SLOW_KEYGEN:
        n = SLOW_KEYGEN[name]
        keygen_samples = measure(gen, min_n=n, max_n=n, warmup=0)
    else:
        keygen_samples = measure(gen)
    key = keys[-1]
    pub = key.public_key()

    if family == 'ECDSA':
        scheme = ec.ECDSA(h)
        sign = lambda: key.sign(MSG, scheme)
        verify = lambda: pub.verify(sig, MSG, scheme)
    else:
        scheme = padding.PSS(mgf=padding.MGF1(h), salt_length=padding.PSS.DIGEST_LENGTH)
        sign = lambda: key.sign(MSG, scheme, h)
        verify = lambda: pub.verify(sig, MSG, scheme, h)
    sig = sign()

    base = {'algorithm': name, 'family': family, 'security_bits': bits,
            'nist_level': '', 'hash': h.name, 'variant': ''}
    rows = []
    for op, samples in (('keygen', keygen_samples), ('sign', measure(sign)),
                        ('verify', measure(verify))):
        raw_rows.extend({'algorithm': name, 'op': op, 'ms': x} for x in samples)
        row = {**base, **sizes(family, key, sig), 'op': op, **summarize(samples)}
        rows.append(row)
        print(f'{name:12s} {op:7s} n={row["n"]:4d} median={row["median_ms"]:10.3f} ms')
    return rows


def main():
    os.makedirs(os.path.dirname(OUT) or '.', exist_ok=True)
    rows, raw_rows = [], []
    for case in CASES:
        rows.extend(bench_case(*case, raw_rows))
    with open(OUT, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    with open(OUT.replace('.csv', '_raw.csv'), 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['algorithm', 'op', 'ms'])
        writer.writeheader()
        writer.writerows(raw_rows)


if __name__ == '__main__':
    main()
