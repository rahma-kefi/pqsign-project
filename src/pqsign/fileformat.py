import base64
import json
import os

from .core import PqsignError

KEY_FORMAT = 'pqsign-key-v1'
SIG_FORMAT = 'pqsign-sig-v1'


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
    obj = read_json(path)
    if obj.get('format') != SIG_FORMAT:
        raise PqsignError(f'fichier de signature invalide : {path}')
    return obj['alg'], unb64(obj['signature'])
