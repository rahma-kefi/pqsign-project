import argparse
import os
import sys

from . import core
from .core import PqsignError
from .fileformat import (KEY_FORMAT, SIG_FORMAT, b64, load_key, load_sig,
                         public_key_pem, write_json)


def cmd_algs(args):
    for name in core.available_algs():
        print(name)
    return 0


def cmd_keygen(args):
    for ext in ('.sk', '.pub'):  # ne rien écrire si l'un des deux existe déjà
        if os.path.exists(args.out + ext):
            raise PqsignError(f'fichier existant : {args.out}{ext}')
    public_key, secret_key = core.keygen(args.alg)
    write_json(args.out + '.sk',
               {'format': KEY_FORMAT, 'type': 'secret', 'alg': args.alg, 'key': b64(secret_key)},
               secret=True)
    write_json(args.out + '.pub',
               {'format': KEY_FORMAT, 'type': 'public', 'alg': args.alg, 'key': b64(public_key)})
    print(f'Clés écrites : {args.out}.pub et {args.out}.sk ({args.alg})')
    return 0


def cmd_sign(args):
    alg, secret_key = load_key(args.key, 'secret')
    signature = core.sign_file(alg, secret_key, args.file, args.mode)
    out = args.sig or args.file + '.sig'
    obj = {'format': SIG_FORMAT, 'alg': alg, 'mode': args.mode,
           'size': os.path.getsize(args.file), 'signature': b64(signature)}
    if args.mode == 'digest':
        obj['hash'] = 'sha512'
    write_json(out, obj)
    print(f'Signature écrite : {out} (mode {args.mode})')
    return 0


def cmd_verify(args):
    alg, public_key = load_key(args.pub, 'public')
    sig_alg, mode, signature = load_sig(args.sig or args.file + '.sig')
    if sig_alg != alg:
        raise PqsignError(f'la signature utilise {sig_alg} mais la clé publique est {alg}')
    if core.verify_file(alg, public_key, args.file, signature, mode):
        print(f'Signature VALIDE (mode {mode})')
        return 0
    print('Signature INVALIDE', file=sys.stderr)
    return 1


def cmd_export_key(args):
    alg, public_key = load_key(args.pub, 'public')
    pem = public_key_pem(alg, public_key)
    if args.out:
        with open(args.out, 'x') as f:
            f.write(pem)
        print('Clé publique PEM écrite :', args.out)
    else:
        print(pem, end='')
    return 0


def cmd_export_sig(args):
    _, mode, signature = load_sig(args.sigfile)
    if mode != 'pure':
        raise PqsignError("seules les signatures en mode 'pure' sont interopérables")
    with open(args.out, 'xb') as f:
        f.write(signature)
    print('Signature brute écrite :', args.out)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog='pqsign', description='Signature de fichiers avec SLH-DSA')
    sub = parser.add_subparsers(dest='command', required=True)

    p = sub.add_parser('algs', help='liste les algorithmes disponibles')
    p.set_defaults(func=cmd_algs)

    p = sub.add_parser('keygen', help='génère une paire de clés')
    p.add_argument('--alg', default=core.DEFAULT_ALG)
    p.add_argument('--out', required=True, help='préfixe des fichiers de clé')
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser('sign', help='signe un fichier (signature détachée)')
    p.add_argument('--key', required=True, help='fichier de clé secrète (.sk)')
    p.add_argument('--sig', help='fichier de signature à écrire (défaut : FICHIER.sig)')
    p.add_argument('--mode', choices=core.MODES, default=core.DEFAULT_MODE,
                   help="pure : SLH-DSA FIPS 205 sur le fichier (interopérable, fichier chargé en "
                        "mémoire) ; digest : empreinte SHA-512 en flux (gros fichiers, non interopérable)")
    p.add_argument('file')
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser('verify', help='vérifie la signature de FICHIER')
    p.add_argument('--pub', required=True, help='fichier de clé publique (.pub)')
    p.add_argument('--sig', help='fichier de signature (défaut : FICHIER.sig)')
    p.add_argument('file')
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser('export-key', help='exporte la clé publique en PEM (pour OpenSSL 3.5+)')
    p.add_argument('--pub', required=True, help='fichier de clé publique (.pub)')
    p.add_argument('--out', help='fichier PEM à écrire (défaut : affichage)')
    p.set_defaults(func=cmd_export_key)

    p = sub.add_parser('export-sig', help='exporte une signature pure en octets bruts (pour OpenSSL)')
    p.add_argument('sigfile', help='fichier .sig de pqsign')
    p.add_argument('--out', required=True, help='fichier de signature brute à écrire')
    p.set_defaults(func=cmd_export_sig)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (PqsignError, OSError, ValueError, KeyError, AttributeError) as e:
        print('Erreur :', e, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())