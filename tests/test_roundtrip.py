import json
import os

import oqs
import pytest

from pqsign import cli
from pqsign.fileformat import load_key

ALG = 'SLH_DSA_PURE_SHA2_128F'
ALG_OTHER = 'SLH_DSA_PURE_SHA2_192F'


def run(*args):
    return cli.main([str(a) for a in args])


@pytest.fixture
def keys(tmp_path):
    prefix = tmp_path / 'k'
    assert run('keygen', '--alg', ALG, '--out', prefix) == 0
    return prefix


def test_roundtrip(tmp_path, keys):
    f = tmp_path / 'doc.bin'
    f.write_bytes(os.urandom(5 * 1024 * 1024))
    assert run('sign', '--key', f'{keys}.sk', f) == 0
    assert run('verify', '--pub', f'{keys}.pub', f) == 0


def test_digest_mode_roundtrip_and_streaming(tmp_path, keys):
    f = tmp_path / 'doc.bin'
    f.write_bytes(os.urandom(5 * 1024 * 1024))  # lecture par blocs de 1 Mio
    assert run('sign', '--mode', 'digest', '--key', f'{keys}.sk', f) == 0
    assert run('verify', '--pub', f'{keys}.pub', f) == 0


def test_pure_is_default_and_is_standard_slh_dsa(tmp_path, keys, capsys):
    f = tmp_path / 'doc.txt'
    f.write_bytes(b'contrat v1')
    assert run('sign', '--key', f'{keys}.sk', f) == 0
    obj = json.loads((tmp_path / 'doc.txt.sig').read_text())
    assert obj['mode'] == 'pure'
    # La signature est une signature SLH-DSA FIPS 205 du contenu du fichier :
    # liboqs la vérifie directement, sans aucune enveloppe pqsign.
    from pqsign.fileformat import unb64
    pk = unb64(json.loads((tmp_path / 'k.pub').read_text())['key'])
    with oqs.Signature(ALG) as v:
        assert v.verify(b'contrat v1', unb64(obj['signature']), pk)


def test_modified_file_is_rejected(tmp_path, keys):
    f = tmp_path / 'doc.txt'
    f.write_bytes(b'version 1')
    assert run('sign', '--key', f'{keys}.sk', f) == 0
    f.write_bytes(b'version 2')
    assert run('verify', '--pub', f'{keys}.pub', f) == 1


def test_corrupted_signature_is_rejected(tmp_path, keys):
    f = tmp_path / 'doc.txt'
    f.write_bytes(b'contenu')
    assert run('sign', '--key', f'{keys}.sk', f) == 0
    sig_path = tmp_path / 'doc.txt.sig'
    obj = json.loads(sig_path.read_text())
    obj['signature'] = 'AAAA' + obj['signature'][4:]
    sig_path.write_text(json.dumps(obj))
    assert run('verify', '--pub', f'{keys}.pub', f) == 1


def test_missing_file_gives_exit_2(tmp_path, keys):
    assert run('verify', '--pub', f'{keys}.pub', tmp_path / 'absent.txt') == 2


def test_wrong_algorithm_key_gives_exit_2(tmp_path, keys):
    other = tmp_path / 'o'
    assert run('keygen', '--alg', ALG_OTHER, '--out', other) == 0
    f = tmp_path / 'doc.txt'
    f.write_bytes(b'contenu')
    assert run('sign', '--key', f'{keys}.sk', f) == 0
    assert run('verify', '--pub', f'{other}.pub', f) == 2


def test_keygen_refuses_existing_files_and_writes_nothing(tmp_path):
    prefix = tmp_path / 'k'
    (tmp_path / 'k.pub').write_text('deja la')
    assert run('keygen', '--alg', ALG, '--out', prefix) == 2
    assert not (tmp_path / 'k.sk').exists()  # pas de clé secrète orpheline


def test_export_key_pem(tmp_path, keys, capsys):
    assert run('export-key', '--pub', f'{keys}.pub') == 0
    out = capsys.readouterr().out
    assert out.startswith('-----BEGIN PUBLIC KEY-----')
    assert out.strip().endswith('-----END PUBLIC KEY-----')


def test_export_sig_refuses_digest_mode(tmp_path, keys):
    f = tmp_path / 'doc.txt'
    f.write_bytes(b'contenu')
    assert run('sign', '--mode', 'digest', '--key', f'{keys}.sk', f) == 0
    assert run('export-sig', tmp_path / 'doc.txt.sig', '--out', tmp_path / 'raw') == 2


@pytest.mark.skipif(os.name != 'posix', reason='permissions POSIX')
def test_secret_key_mode(keys):
    assert os.stat(f'{keys}.sk').st_mode & 0o077 == 0


@pytest.mark.skipif(os.name != 'posix', reason='permissions POSIX')
def test_open_permissions_are_refused(tmp_path, keys):
    os.chmod(f'{keys}.sk', 0o644)
    f = tmp_path / 'doc.txt'
    f.write_bytes(b'contenu')
    assert run('sign', '--key', f'{keys}.sk', f) == 2