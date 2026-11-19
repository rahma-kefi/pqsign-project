import hashlib

import oqs

DOMAIN = b'pqsign-v1|'
DEFAULT_ALG = 'SLH_DSA_PURE_SHA2_128S'
CHUNK = 1024 * 1024  # lecture par blocs de 1 Mio


class PqsignError(Exception):
    pass


def available_algs():
    return sorted(a for a in oqs.get_enabled_sig_mechanisms()
                  if 'SLH_DSA_PURE' in a.upper())


def require_alg(alg):
    if alg not in oqs.get_enabled_sig_mechanisms():
        raise PqsignError(f'algorithme inconnu ou désactivé : {alg}')


def file_digest(path):
    h = hashlib.sha512()
    with open(path, 'rb') as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.digest()


def payload(alg, digest):
    # Séparation de domaine : version du format, algorithme, puis empreinte de longueur fixe
    return DOMAIN + alg.encode() + b'|' + digest


def keygen(alg):
    require_alg(alg)
    with oqs.Signature(alg) as signer:
        public_key = signer.generate_keypair()
        return public_key, signer.export_secret_key()


def sign_file(alg, secret_key, path):
    require_alg(alg)
    with oqs.Signature(alg, secret_key) as signer:
        return signer.sign(payload(alg, file_digest(path)))


def verify_file(alg, public_key, path, signature):
    require_alg(alg)
    with oqs.Signature(alg) as verifier:
        return verifier.verify(payload(alg, file_digest(path)), signature, public_key)
