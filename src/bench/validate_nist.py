"""Valide liboqs contre les vecteurs de test officiels du NIST (ACVP, FIPS 205).

- sigVer : le NIST fournit des signatures valides ET invalides ; liboqs doit
  rendre exactement le verdict attendu (testPassed).
- sigGen : le NIST fournit des signatures produites par une implémentation de
  référence ; liboqs doit les accepter.

On teste l'interface « external / pure » (FIPS 205, algorithmes 22 et 24),
avec contexte, car c'est celle de SLH_DSA_PURE_* dans liboqs.
Usage : python src/bench/validate_nist.py
"""
import json
import os
import sys
import urllib.request
from collections import defaultdict

import oqs

BASE = ('https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/'
        'gen-val/json-files/')
CACHE = 'results/nist'
N = {'128': 16, '192': 24, '256': 32}


def fetch(mode, kind):
    name = f'SLH-DSA-{mode}-FIPS205'
    path = os.path.join(CACHE, f'{name}-{kind}.json')
    if not os.path.exists(path):
        os.makedirs(CACHE, exist_ok=True)
        print('Téléchargement', name, kind)
        urllib.request.urlretrieve(f'{BASE}{name}/{kind}.json', path)
    with open(path) as f:
        return json.load(f)


def oqs_name(param_set):
    # 'SLH-DSA-SHA2-128f' -> 'SLH_DSA_PURE_SHA2_128F'
    return 'SLH_DSA_PURE_' + param_set[len('SLH-DSA-'):].replace('-', '_').upper()


def h(x):
    return bytes.fromhex(x)


def verify(alg, pk, msg, sig, ctx):
    try:
        with oqs.Signature(alg) as v:
            return v.verify_with_ctx_str(msg, sig, ctx, pk)
    except Exception:
        return False  # longueur invalide, etc. : rejet


def main():
    stats = defaultdict(lambda: [0, 0])  # (jeu, test) -> [réussis, total]
    errors = []

    prompt, expected = fetch('sigVer', 'prompt'), fetch('sigVer', 'expectedResults')
    exp = {g['tgId']: {t['tcId']: t['testPassed'] for t in g['tests']}
           for g in expected['testGroups']}
    for g in prompt['testGroups']:
        if g['signatureInterface'] != 'external' or g.get('preHash') != 'pure':
            continue
        alg = oqs_name(g['parameterSet'])
        for t in g['tests']:
            got = verify(alg, h(t['pk']), h(t['message']), h(t['signature']), h(t['context']))
            want = exp[g['tgId']][int(t['tcId'])]
            stats[(g['parameterSet'], 'sigVer')][1] += 1
            if got == want:
                stats[(g['parameterSet'], 'sigVer')][0] += 1
            else:
                errors.append((alg, 'sigVer', t['tcId'], want, got))

    prompt, expected = fetch('sigGen', 'prompt'), fetch('sigGen', 'expectedResults')
    exp = {g['tgId']: {t['tcId']: t['signature'] for t in g['tests']}
           for g in expected['testGroups']}
    for g in prompt['testGroups']:
        if g['signatureInterface'] != 'external' or g.get('preHash') != 'pure':
            continue
        alg = oqs_name(g['parameterSet'])
        n = N[g['parameterSet'].split('-')[-1][:3]]
        for t in g['tests']:
            sk = h(t['sk'])
            pk = sk[2 * n:]  # clé publique = les 2n derniers octets de la clé secrète
            sig = h(exp[g['tgId']][int(t['tcId'])])
            ok = verify(alg, pk, h(t['message']), sig, h(t['context']))
            stats[(g['parameterSet'], 'sigGen')][1] += 1
            if ok:
                stats[(g['parameterSet'], 'sigGen')][0] += 1
            else:
                errors.append((alg, 'sigGen', t['tcId'], True, ok))

    ok_total = tot = 0
    for (ps, test), (ok, n) in sorted(stats.items()):
        print(f'{ps:22s} {test:7s} {ok}/{n}')
        ok_total += ok
        tot += n
    print(f'TOTAL : {ok_total}/{tot} vecteurs NIST conformes')
    for e in errors:
        print('ÉCART', e)
    return 0 if not errors else 1


if __name__ == '__main__':
    sys.exit(main())