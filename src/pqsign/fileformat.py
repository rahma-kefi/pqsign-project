import base64
import json
import os

from .core import PqsignError

KEY_FORMAT = 'pqsign-key-v1'
SIG_FORMAT = 'pqsign-sig-v2'
SIG_FORMAT_V1 = 'pqsign-sig-v1'  # anciennes signatures : toujours mode 'digest'

# Identifiants d'objet (OID) NIST des 12 jeux SLH-DSA : 2.16.840.1.101.3.4.3.<n>
_OID_LAST = {'SHA2': {'128S': 20, '128F': 21, '192S': 22, '192F': 23, '256S': 24, '256F': 25},
             'SHAKE': {'128S': 26, '128F': 27, '192S': 28, '192F': 29, '256S': 30, '256F': 31}}
_OID_PREFIX = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03])


def b64(data):
    return base64.b64encode(data).decode('ascii')


def unb64(text):
    return base64.b64decode(text, validate=True)


def write_json(path, obj, secret=False):
    # O_EXCL et le mode 'x' refusent d'écraser un fichier existant
    if secret:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        f = os.fdopen(fd, 'w')
    else:
        f = open(path, 'x')
    with f:
        json.dump(obj, f, indent=2)
        f.write('\n')


def read_json(path):
    with open(path) as f:
        return json.load(f)


def load_key(path, kind):
    obj = read_json(path)
    if obj.get('format') != KEY_FORMAT or obj.get('type') != kind:
        raise PqsignError(f'fichier de clé {kind} invalide : {path}')
    if kind == 'secret' and os.name == 'posix' and os.stat(path).st_mode & 0o077:
        raise PqsignError(f'permissions trop ouvertes sur {path} (attendu : chmod 600)')
    return obj['alg'], unb64(obj['key'])


def load_sig(path):
    """Renvoie (algorithme, mode, signature)."""
    obj = read_json(path)
    fmt = obj.get('format')
    if fmt == SIG_FORMAT_V1:
        return obj['alg'], 'digest', unb64(obj['signature'])
    if fmt != SIG_FORMAT or obj.get('mode') not in ('pure', 'digest'):
        raise PqsignError(f'fichier de signature invalide : {path}')
    return obj['alg'], obj['mode'], unb64(obj['signature'])


def _der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    else:
        raw = n.to_bytes((n.bit_length() + 7) // 8, 'big')
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def public_key_pem(alg, public_key):
    """Clé publique au format PEM (SubjectPublicKeyInfo), lisible par OpenSSL 3.5 ou plus."""
    parts = alg.split('_')  # ex. SLH_DSA_PURE_SHA2_128S
    try:
        last = _OID_LAST[parts[3]][parts[4]]
    except (IndexError, KeyError):
        raise PqsignError(f'algorithme sans OID connu : {alg}')
    algid = _der(0x30, _der(0x06, _OID_PREFIX + bytes([last])))
    spki = _der(0x30, algid + _der(0x03, b'\x00' + public_key))
    body = base64.b64encode(spki).decode('ascii')
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return '-----BEGIN PUBLIC KEY-----\n' + '\n'.join(lines) + '\n-----END PUBLIC KEY-----\n'