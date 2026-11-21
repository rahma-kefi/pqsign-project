# pqsign : signature post-quantique SLH-DSA

Banc de mesures comparant SLH-DSA (FIPS 205) à ECDSA et RSA, et outil en ligne de commande `pqsign` qui signe et vérifie des fichiers avec SLH-DSA. Les signatures `pqsign` sont des signatures SLH-DSA standard, vérifiables par OpenSSL 3.5 ou plus. Projet réalisé à l'ENICarthage (Département Génie Informatique).

## Installation

Prérequis : Linux ou WSL2 (Ubuntu), Python 3.9 ou plus, git, cmake, ninja, un compilateur C.

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build git python3 python3-venv python3-pip libssl-dev

git clone <URL-DU-DEPOT> pqsign-project
cd pqsign-project
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install cryptography numpy pandas matplotlib pytest
pip install git+https://github.com/open-quantum-safe/liboqs-python
pip install -e .
```

`liboqs-python` compile liboqs automatiquement au premier `import oqs` si la bibliothèque est absente. Sinon, compiler liboqs à la main en mode Release (un binaire sans optimisations fausse les mesures) :

```bash
git clone --depth=1 https://github.com/open-quantum-safe/liboqs
cmake -S liboqs -B liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=$HOME/.local
cmake --build liboqs/build --parallel 4
cmake --build liboqs/build --target install
export LD_LIBRARY_PATH=$HOME/.local/lib:$LD_LIBRARY_PATH
```

Vérification : `python src/bench/00_check_env.py` doit afficher la version de liboqs et les noms `SLH_DSA_PURE_*` (FIPS 205).

Versions utilisées : liboqs 0.16.0, liboqs-python 0.16.1-dev, cryptography 50.0.2 (OpenSSL 4.0.3 embarquée), OpenSSL 3.5.9 (vérification croisée), Python [À COMPLÉTER].

## Utilisation de la CLI

```bash
pqsign algs                                              # liste les 12 jeux SLH_DSA_PURE_*
pqsign keygen --alg SLH_DSA_PURE_SHA2_128S --out alice   # crée alice.pub et alice.sk
pqsign sign --key alice.sk contrat.txt                   # crée contrat.txt.sig (mode pure)
pqsign verify --pub alice.pub contrat.txt                # VALIDE ou INVALIDE
pqsign export-key --pub alice.pub --out alice.pem        # clé publique PEM pour OpenSSL
pqsign export-sig contrat.txt.sig --out contrat.raw      # signature brute pour OpenSSL
```

Deux modes de signature (`--mode`) :

| Mode | Ce qui est signé | Interopérable | Gros fichiers |
|---|---|---|---|
| `pure` (défaut) | Le contenu du fichier, SLH-DSA FIPS 205, contexte vide | Oui (OpenSSL 3.5+) | Chargé en mémoire, limite de 256 Mio |
| `digest` | Une empreinte SHA-512 avec étiquette `pqsign-v1|` | Non | Lu par blocs de 1 Mio |

`verify` lit le mode dans le fichier de signature. Les anciennes signatures `pqsign-sig-v1` sont vérifiées comme des signatures en mode `digest`.

Codes de retour (utilisables dans un script) :

| Code | Signification |
|---|---|
| 0 | Opération réussie, signature valide |
| 1 | Signature invalide (fichier modifié, mauvaise clé, signature corrompue) |
| 2 | Erreur d'usage ou d'entrée-sortie (fichier absent, format invalide, algorithme inconnu, permissions trop ouvertes, fichier existant) |

La clé secrète est créée en mode 0600 et jamais écrasée ; `pqsign` refuse de l'utiliser si ses permissions sont trop ouvertes. Un fichier `.sig` ou une clé existants ne sont pas écrasés non plus : les supprimer avant de recommencer.

## Vérifier avec OpenSSL 3.5 ou plus

```bash
pqsign export-key --pub alice.pub --out alice.pem
pqsign export-sig contrat.txt.sig --out contrat.raw
openssl pkeyutl -verify -pubin -inkey alice.pem -rawin -in contrat.txt -sigfile contrat.raw
# Signature Verified Successfully ; après modification du fichier : Signature Verification Failure
```

OpenSSL 3.5 s'installe dans le dossier personnel, sans toucher à celui du système :

```bash
curl -LO https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz
tar xzf openssl-3.5.9.tar.gz && cd openssl-3.5.9
./Configure --prefix=$HOME/openssl35 --libdir=lib no-docs no-tests no-shared
make -j4 && make install_sw
$HOME/openssl35/bin/openssl version
```

## Validation de l'implémentation

```bash
python src/bench/validate_nist.py | tee results/nist_validation.txt
OPENSSL=$HOME/openssl35/bin/openssl python src/bench/crosscheck_openssl.py | tee results/crosscheck_openssl.txt
```

- `validate_nist.py` : liboqs contre les vecteurs d'exemple du NIST (ACVP, FIPS 205, interface external/pure avec contexte), vérification de signatures valides et invalides. Résultat : 336 vecteurs sur 336 conformes (12 jeux). Les vecteurs téléchargés vont dans `results/nist/` (environ 70 Mo, non versionné).
- `crosscheck_openssl.py` : liboqs contre OpenSSL 3.5.9 dans les deux sens et avec une clé OpenSSL importée dans liboqs. Résultat : 12 jeux sur 12 concordants.

Ce sont des vecteurs d'exemple, pas une certification officielle ; seul le mode pur est validé.

## Reproduire les mesures

Conditions : machine sur secteur, mode performance, applications fermées. Machine utilisée : [À COMPLÉTER : processeur, mémoire ; voir `results/env.txt`].

```bash
mkdir -p results
lscpu > results/env.txt; uname -a >> results/env.txt; python3 --version >> results/env.txt; pip freeze >> results/env.txt

for i in 1 2 3; do taskset -c 2 python src/bench/bench_slhdsa.py results/slhdsa_run$i.csv; done
for i in 1 2 3; do taskset -c 2 python src/bench/bench_classical.py results/classical_run$i.csv; done

python src/bench/check_runs.py slhdsa      # écarts entre exécutions et tailles
python src/bench/check_runs.py classical
python src/bench/plots.py                  # results/all.csv et results/figures/*.png

openssl speed rsa2048 rsa3072 ecdsap256 ecdsap384 ecdsap521   # référence indépendante
```

Durées approximatives : une dizaine de minutes par exécution SLH-DSA (12 jeux), quelques minutes par exécution ECDSA et RSA (la génération de clé RSA-7680 domine). RSA-15360 est exclu : sa génération de clé est trop longue.

## Tests

```bash
pytest -q
```

Douze tests : aller-retour sur un fichier de 5 Mio (modes pure et digest), signature pure vérifiable directement par liboqs sur le contenu du fichier, fichier modifié rejeté, signature corrompue rejetée, fichier absent, clé publique d'un autre jeu de paramètres, `keygen` sans écrasement, export PEM, export refusé en mode digest, mode 0600 de la clé secrète, clé secrète lisible par tous refusée.

## Structure du dépôt

```
pqsign-project/
├── README.md
├── pyproject.toml
├── requirements.txt
├── src/
│   ├── pqsign/
│   │   ├── __init__.py
│   │   ├── __main__.py
│   │   ├── core.py          # keygen, sign, verify (modes pure et digest)
│   │   ├── fileformat.py    # format des fichiers, export PEM (OID SLH-DSA)
│   │   └── cli.py           # interface en ligne de commande
│   └── bench/
│       ├── 00_check_env.py
│       ├── 01_demo_slhdsa.py
│       ├── common.py        # méthode de mesure partagée
│       ├── bench_slhdsa.py
│       ├── bench_classical.py
│       ├── check_runs.py
│       ├── plots.py
│       ├── validate_nist.py       # vecteurs de test du NIST
│       └── crosscheck_openssl.py  # vérification croisée avec OpenSSL 3.5+
├── tests/
│   └── test_roundtrip.py
├── results/                 # CSV, graphiques, validations (results/nist/ non versionné)
└── report/                  # rapport et analyse
```

## Limites connues

- Le mode `digest` (pré-hachage applicatif SHA-512) diffère de HashSLH-DSA de FIPS 205 et n'est pas interopérable ; le mode `pure` l'est, mais charge le fichier en mémoire.
- La clé secrète n'est pas chiffrée : elle n'est protégée que par ses permissions (0600).
- liboqs est une bibliothèque de recherche et de prototypage ; `pqsign` n'est pas prêt pour la production.
- Les signatures sont randomisées (mode hedged) : deux signatures du même message diffèrent.
- La validation porte sur le mode pur et sur les vecteurs d'exemple du NIST, pas sur une certification.
- Mesures réalisées sur une seule machine, en Python, avec un seul message de 1 Kio.
