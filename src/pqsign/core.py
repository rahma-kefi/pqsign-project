import hashlib
import os

import oqs

DOMAIN = b'pqsign-v1|'
DEFAULT_ALG = 'SLH_DSA_PURE_SHA2_128S'
CHUNK = 1024 * 1024  # lecture par blocs de 1 Mio
MODES = ('pure', 'digest')
DEFAULT_MODE = 'pure'
MAX_PURE_BYTES = 256 * 1024 * 1024  # le mode pur charge tout le fichier en mémoire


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
    # Mode « digest » : séparation de domaine, version du format, algorithme, empreinte fixe
    return DOMAIN + alg.encode() + b'|' + digest


def read_message(path):
    # Mode « pure » : le message est le contenu du fichier lui-même (FIPS 205, contexte vide)
    if os.path.getsize(path) > MAX_PURE_BYTES:
        raise PqsignError("fichier trop gros pour le mode 'pure' (chargé en mémoire) : "
                          "utiliser --mode digest")
    with open(path, 'rb') as f:
        return f.read()


def message_for(mode, alg, path):
    if mode == 'pure':
        return read_message(path)
    if mode == 'digest':
        return payload(alg, file_digest(path))
    raise PqsignError(f'mode inconnu : {mode}')


def keygen(alg):
    require_alg(alg)
    with oqs.Signature(alg) as signer:
        public_key = signer.generate_keypair()
        return public_key, signer.export_secret_key()


def sign_file(alg, secret_key, path, mode=DEFAULT_MODE):
    require_alg(alg)
    message = message_for(mode, alg, path)
    with oqs.Signature(alg, secret_key) as signer:
        return signer.sign(message)


def verify_file(alg, public_key, path, signature, mode=DEFAULT_MODE):
    require_alg(alg)
    message = message_for(mode, alg, path)
    with oqs.Signature(alg) as verifier:
        return verifier.verify(message, signature, public_key)