import json
import os

import pytest

from pqsign import cli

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
    f.write_bytes(os.urandom(5 * 1024 * 1024))  # 5 Mio : teste la lecture par blocs
    assert run('sign', '--key', f'{keys}.sk', f) == 0
    assert run('verify', '--pub', f'{keys}.pub', f) == 0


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


@pytest.mark.skipif(os.name != 'posix', reason='permissions POSIX')
def test_secret_key_mode(keys):
    assert os.stat(f'{keys}.sk').st_mode & 0o077 == 0


@pytest.mark.skipif(os.name != 'posix', reason='permissions POSIX')
def test_open_permissions_are_refused(tmp_path, keys):
    os.chmod(f'{keys}.sk', 0o644)
    f = tmp_path / 'doc.txt'
    f.write_bytes(b'contenu')
    assert run('sign', '--key', f'{keys}.sk', f) == 2
