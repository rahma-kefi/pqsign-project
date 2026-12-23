"""Complete toy SLH-DSA on tiny parameters, with REAL computed values.

Same algorithm as SLH-DSA, scaled down so every value fits on screen:
  - toy hash H: first byte of SHA-256 (1 byte = 2 hex digits)
  - WOTS+ : w = 4 (base-4 digits), chains of 3 steps, 4 value digits + 2 checksum digits
  - XMSS  : trees with 4 one-time keys (height 2)
  - Hypertree: d = 2 layers (1 top tree, 4 bottom trees) -> 16 bottom keys
  - FORS  : k = 2 trees of 4 leaves (a = 2)
WARNING: toy only, no security (1-byte hash!). Real sets use 16 to 32 bytes.

Usage:  python src/bench/toy_slhdsa.py                       (asks you for the message)
        python src/bench/toy_slhdsa.py "pay 10" "pay 99"     (message and altered message)
        python src/bench/toy_slhdsa.py --step                (press Enter between phases)
"""
import hashlib
import sys

SEED = b'toy-seed'


def H(*p):
    return hashlib.sha256(b''.join(p)).digest()[:1]


def hx(b):
    return b.hex().upper()


def chain(x, steps):
    for _ in range(steps):
        x = H(x)
    return x


def digits(v):
    d = [(v >> 6) & 3, (v >> 4) & 3, (v >> 2) & 3, v & 3]
    c = sum(3 - x for x in d)
    return d + [c // 4, c % 4], c


# ---- WOTS+ one-time keys -------------------------------------------------
def wsk(layer, tree, leaf, i):
    return H(SEED, b'W', bytes([layer, tree, leaf, i]))


def wpk(layer, tree, leaf):
    return [chain(wsk(layer, tree, leaf, i), 3) for i in range(6)]


def wleaf(layer, tree, leaf):
    return H(*wpk(layer, tree, leaf))


def wsign(layer, tree, leaf, v):
    dd, _ = digits(v)
    return [chain(wsk(layer, tree, leaf, i), dd[i]) for i in range(6)]


def wrecover(sig, v):
    dd, _ = digits(v)
    pk = [chain(sig[i], 3 - dd[i]) for i in range(6)]
    return pk, H(*pk)


# ---- XMSS (Merkle) trees -------------------------------------------------
def xmss(layer, tree):
    L = [wleaf(layer, tree, j) for j in range(4)]
    n01, n23 = H(L[0], L[1]), H(L[2], L[3])
    return L, n01, n23, H(n01, n23)


def path(layer, tree, leaf):
    L, n01, n23, _ = xmss(layer, tree)
    return L[leaf ^ 1], (n23 if leaf < 2 else n01)


def climb(v, leaf, p):
    node = H(v, p[0]) if leaf % 2 == 0 else H(p[0], v)
    return H(node, p[1]) if leaf < 2 else H(p[1], node)


# ---- FORS ----------------------------------------------------------------
def ftree(tree, leaf, t):
    lv = [H(SEED, b'F', bytes([tree, leaf, t, l])) for l in range(4)]
    n01, n23 = H(lv[0], lv[1]), H(lv[2], lv[3])
    return lv, n01, n23, H(n01, n23)


def public_key():
    return xmss(1, 0)[3]


def split(D):
    return (D >> 6) & 3, (D >> 4) & 3, [(D >> 2) & 3, D & 3]


def run(msg):
    PK = public_key()
    R = H(SEED, b'R', msg)
    D = H(R, PK, msg)[0]
    ti, li, fi = split(D)
    fors = []
    for t in range(2):
        lv, n01, n23, root = ftree(ti, li, t)
        i = fi[t]
        fors.append(dict(i=i, secret=lv[i], sib=lv[i ^ 1], node=(n23 if i < 2 else n01), root=root))
    fpk = H(fors[0]['root'], fors[1]['root'])
    s0 = wsign(0, ti, li, fpk[0])
    p0 = path(0, ti, li)
    r0 = xmss(0, ti)[3]
    s1 = wsign(1, 0, ti, r0[0])
    p1 = path(1, 0, ti)
    return dict(PK=PK, R=R, D=D, ti=ti, li=li, fi=fi, fors=fors, fpk=fpk, s0=s0, p0=p0, r0=r0, s1=s1, p1=p1)


def verify(msg, sig):
    PK = public_key()
    D = H(sig['R'], PK, msg)[0]
    ti, li, fi = split(D)
    roots = []
    for t in range(2):
        f = sig['fors'][t]
        i = fi[t]
        a = H(f['secret'], f['sib']) if i % 2 == 0 else H(f['sib'], f['secret'])
        r = H(a, f['node']) if i < 2 else H(f['node'], a)
        roots.append(r)
    fpk = H(*roots)
    _, leaf0 = wrecover(sig['s0'], fpk[0])
    r0 = climb(leaf0, li, sig['p0'])
    _, leaf1 = wrecover(sig['s1'], r0[0])
    root = climb(leaf1, ti, sig['p1'])
    return root == PK, dict(D=D, ti=ti, li=li, fi=fi, roots=roots, fpk=fpk, leaf0=leaf0, r0=r0, leaf1=leaf1, root=root)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    step = '--step' in sys.argv
    if args:
        text = args[0]
    else:  # no message on the command line: ask for it
        text = input('Message to sign (press Enter for "pay 10"): ').strip() or 'pay 10'
    default_bad = 'pay 99' if text == 'pay 10' else text + '!'
    if len(args) > 1:
        bad_text = args[1]
    elif args:
        bad_text = default_bad
    else:
        bad_text = input(f'Altered message to test (press Enter for "{default_bad}"): ').strip() or default_bad
    msg, bad = text.encode(), bad_text.encode()

    def pause():
        if step:
            input('   [Enter] ')

    print('=== 0. Parameters ===')
    print('toy hash = first byte of SHA-256 | WOTS+: w=4, 6 chains | XMSS trees: 4 leaves | hypertree: d=2 layers | FORS: k=2 trees of 4 leaves')
    pause()
    print('=== 1. A hash chain ===')
    s = wsk(1, 0, 0, 0)
    print('sk =', hx(s), '-> H', hx(H(s)), '-> H', hx(chain(s, 2)), '-> H', hx(chain(s, 3)), '= public value')
    pause()
    print('=== 2. Key generation: the public key is the root of the top tree ===')
    L, n01, n23, root = xmss(1, 0)
    print('top-tree leaves :', [hx(x) for x in L])
    print(f'top-tree nodes  : {hx(n01)} {hx(n23)}  ->  PUBLIC KEY (root) = {hx(root)}')
    pause()
    print(f'=== 3. Sign {msg.decode()!r} ===')
    S = run(msg)
    print(f'random value R = {hx(S["R"])} ; digest D = H(R, PK, message) = {hx(bytes([S["D"]]))} = {S["D"]:08b}')
    print(f'  bits 7-6 -> bottom tree {S["ti"]} | bits 5-4 -> leaf {S["li"]} | bits 3-0 -> FORS indices {S["fi"]}   (stateless: no counter)')
    pause()
    print('--- 3a. FORS signs the message ---')
    for t, f in enumerate(S['fors']):
        print(f'  tree {t}: leaf {f["i"]} secret {hx(f["secret"])}, sibling {hx(f["sib"])}, node {hx(f["node"])} -> root {hx(f["root"])}')
    print(f'  FORS public key = H(roots) = {hx(S["fpk"])}')
    pause()
    print(f'--- 3b. Layer 0: WOTS+ signs the FORS public key {hx(S["fpk"])} ---')
    dd, c = digits(S['fpk'][0])
    print(f'  digits {dd[:4]} + checksum {c} -> {dd}')
    print('  revealed chain values :', [hx(x) for x in S['s0']])
    print(f'  authentication path in bottom tree {S["ti"]}: {hx(S["p0"][0])}, {hx(S["p0"][1])} -> bottom root {hx(S["r0"])}')
    pause()
    print(f'--- 3c. Layer 1: WOTS+ signs the bottom root {hx(S["r0"])} ---')
    dd, c = digits(S['r0'][0])
    print(f'  digits {dd[:4]} + checksum {c} -> {dd}')
    print('  revealed chain values :', [hx(x) for x in S['s1']])
    print(f'  authentication path in top tree (leaf {S["ti"]}): {hx(S["p1"][0])}, {hx(S["p1"][1])}')
    size = 1 + 2 * 3 + 2 * (6 + 2)
    print(f'  TOTAL signature = R(1) + FORS(6) + layer 0 (8) + layer 1 (8) = {size} bytes  (real 128s: 7,856 bytes)')
    pause()
    print('=== 4. Verify ===')
    ok, v = verify(msg, S)
    print(f'  D recomputed = {hx(bytes([v["D"]]))} -> same indices. FORS roots {hx(v["roots"][0])}, {hx(v["roots"][1])} -> FORS pk {hx(v["fpk"])}')
    print(f'  WOTS+ layer 0 recovers leaf {hx(v["leaf0"])} -> climbs to bottom root {hx(v["r0"])}')
    print(f'  WOTS+ layer 1 recovers leaf {hx(v["leaf1"])} -> climbs to top root {hx(v["root"])}  vs public key {hx(S["PK"])} -> {"VALID" if ok else "INVALID"}')
    pause()
    print(f'=== 5. Tamper: same signature, message changed to {bad.decode()!r} ===')
    ok2, v2 = verify(bad, S)
    print(f'  D = {hx(bytes([v2["D"]]))} -> other indices -> recomputed top root {hx(v2["root"])} vs public key {hx(S["PK"])} -> {"VALID" if ok2 else "INVALID"}')


if __name__ == '__main__':
    main()
