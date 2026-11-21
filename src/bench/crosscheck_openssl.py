"""Vérification croisée de SLH-DSA entre liboqs et OpenSSL 3.5 ou plus.

Pour chaque jeu SLH_DSA_PURE_* on vérifie, dans les deux sens, qu'une signature
produite par une implémentation est acceptée par l'autre, et qu'un message
modifié est rejeté :
  A. clés et signature de pqsign (liboqs) -> vérifiées par OpenSSL ;
  B. clés et signature d'OpenSSL          -> vérifiées par liboqs ;
  C. clé d'OpenSSL importée dans liboqs, signature liboqs -> vérifiée par OpenSSL.

Usage : OPENSSL=$HOME/openssl35/bin/openssl python src/bench/crosscheck_openssl.py [filtre]
        (filtre facultatif, par exemple 128F pour aller vite)
"""
import os
import subprocess
import sys
import tempfile

import oqs

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))
from pqsign import core  # noqa: E402
from pqsign.fileformat import public_key_pem  # noqa: E402

OPENSSL = os.environ.get('OPENSSL', os.path.expanduser('~/openssl35/bin/openssl'))
N = {'128': 16, '192': 24, '256': 32}
MSG = b'Bonjour, message de test pour la verification croisee.\n' * 20


def openssl(*args, check=True):
    return subprocess.run([OPENSSL, *args], capture_output=True, check=check)


def ossl_name(alg):  # SLH_DSA_PURE_SHA2_128S -> SLH-DSA-SHA2-128s
    p = alg.split('_')
    return f'SLH-DSA-{p[3]}-{p[4][:3]}{p[4][3].lower()}'


def ossl_verify(pem, msg_path, sig_path):
    r = openssl('pkeyutl', '-verify', '-pubin', '-inkey', pem, '-rawin',
                '-in', msg_path, '-sigfile', sig_path, check=False)
    return r.returncode == 0


def main():
    flt = sys.argv[1].upper() if len(sys.argv) > 1 else ''
    print(openssl('version').stdout.decode().strip(), '|', 'liboqs', oqs.oqs_version())
    failures = 0
    for alg in core.available_algs():
        if flt not in alg:
            continue
        n = N[alg.split('_')[4][:3]]
        with tempfile.TemporaryDirectory() as d:
            p = lambda name: os.path.join(d, name)  # noqa: E731
            with open(p('msg'), 'wb') as f:
                f.write(MSG)
            with open(p('bad'), 'wb') as f:
                f.write(MSG + b'!')
            res = {}

            # A. liboqs -> OpenSSL
            pk, sk = core.keygen(alg)
            with open(p('a.pem'), 'w') as f:
                f.write(public_key_pem(alg, pk))
            with oqs.Signature(alg, sk) as s:
                with open(p('a.sig'), 'wb') as f:
                    f.write(s.sign(MSG))
            res['A liboqs->OpenSSL'] = (ossl_verify(p('a.pem'), p('msg'), p('a.sig'))
                                        and not ossl_verify(p('a.pem'), p('bad'), p('a.sig')))

            # B. OpenSSL -> liboqs
            name = ossl_name(alg)
            openssl('genpkey', '-algorithm', name, '-out', p('b.key'))
            openssl('pkey', '-in', p('b.key'), '-pubout', '-out', p('b.pem'))
            openssl('pkeyutl', '-sign', '-inkey', p('b.key'), '-rawin',
                    '-in', p('msg'), '-out', p('b.sig'))
            raw_pk = openssl('pkey', '-pubin', '-in', p('b.pem'), '-outform', 'DER').stdout[-2 * n:]
            raw_sk = openssl('pkey', '-in', p('b.key'), '-outform', 'DER').stdout[-4 * n:]
            with open(p('b.sig'), 'rb') as f:
                sig_b = f.read()
            with oqs.Signature(alg) as v:
                res['B OpenSSL->liboqs'] = (v.verify(MSG, sig_b, raw_pk)
                                            and not v.verify(MSG + b'!', sig_b, raw_pk))

            # C. clé OpenSSL importée dans liboqs, signature liboqs vérifiée par OpenSSL
            with oqs.Signature(alg, raw_sk) as s:
                with open(p('c.sig'), 'wb') as f:
                    f.write(s.sign(MSG))
            res['C clé OpenSSL dans liboqs'] = ossl_verify(p('b.pem'), p('msg'), p('c.sig'))

        ok = all(res.values())
        failures += not ok
        print(f'{alg:28s}', ' '.join(f"{k.split()[0]}={'OK' if v else 'ÉCHEC'}" for k, v in res.items()))
    print('RÉSULTAT :', 'tout concorde' if not failures else f'{failures} jeu(x) en échec')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())