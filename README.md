# pqsign : signature post-quantique SLH-DSA (FIPS 205)

Mini-projet du module **Quantum Computing** (ENICarthage, Génie Informatique), encadré par Iyed Ben Slimen. Auteure : Rahma Kefi. Décembre 2026.

Ce dépôt contient trois choses :

1. **Un banc de mesures** qui compare les 12 jeux de paramètres de SLH-DSA (le standard NIST FIPS 205, signature construite uniquement avec des fonctions de hachage) à ECDSA et RSA : tailles des clés et des signatures, temps de génération de clés, de signature et de vérification.
2. **Un outil en ligne de commande, `pqsign`**, qui génère des clés, signe et vérifie des fichiers. En mode `pure`, ses signatures sont des signatures SLH-DSA standard, vérifiables par OpenSSL 3.5 ou plus.
3. **Une validation** de la bibliothèque utilisée (liboqs) : vecteurs d'exemple du NIST et vérification croisée avec OpenSSL 3.5.9.

## Résultats principaux

Médianes de 3 exécutions, message de 1 Kio, jeux SHA2 (détails dans `results/all.csv` et `results/figures/`).

| 128 bits | SLH-DSA-128s | SLH-DSA-128f | ECDSA P-256 | RSA-3072 |
|---|---|---|---|---|
| Signature | 7 856 o | 17 088 o | 64 o | 384 o |
| Clé publique | 32 o | 32 o | 65 o | 398 o |
| Génération de clés | 44,5 ms | 0,69 ms | 0,009 ms | 97,2 ms |
| Signature (temps) | 340 ms | 16,3 ms | 0,017 ms | 0,52 ms |
| Vérification | 0,35 ms | 0,98 ms | 0,047 ms | 0,031 ms |

- La signature SLH-DSA-128s est environ 123 fois plus grande que celle d'ECDSA P-256 et environ 20 fois plus grande que celle de RSA-3072.
- La clé publique SLH-DSA (32 à 64 octets selon le niveau) est plus petite que celles d'ECDSA et de RSA.
- La variante **s** (small) a la plus petite signature et vérifie plus vite ; la variante **f** (fast) signe environ 21 fois plus vite à 128 bits.
- Le temps suit le nombre d'appels à la fonction de hachage : le modèle de coût prédit un rapport s/f de 20,5 en signature à 128 bits, et la mesure donne 20,9.

## Structure du dépôt

```
pqsign-project/
├── README.md
├── pyproject.toml
├── requirements.txt
├── src/
│   ├── pqsign/
│   │   ├── core.py          # clés, signature, vérification (modes pure et digest)
│   │   ├── fileformat.py    # format des fichiers de clé et de signature, export PEM
│   │   ├── cli.py           # interface en ligne de commande
│   │   └── __main__.py
│   └── bench/
│       ├── 00_check_env.py        # versions de liboqs, noms des algorithmes
│       ├── 01_demo_slhdsa.py      # premier cycle : générer, signer, vérifier, altérer
│       ├── common.py              # fonction de mesure partagée
│       ├── bench_slhdsa.py        # banc SLH-DSA (12 jeux)
│       ├── bench_classical.py     # banc ECDSA et RSA
│       ├── check_runs.py          # écarts entre exécutions, tailles
│       ├── plots.py               # fusion des exécutions, all.csv, figures
│       ├── validate_nist.py       # vecteurs d'exemple du NIST
│       ├── crosscheck_openssl.py  # vérification croisée avec OpenSSL 3.5+
│       └── toy_slhdsa.py          # exemple pédagogique de SLH-DSA sur de petits nombres
├── tests/test_roundtrip.py        # 12 tests automatiques
├── results/                       # CSV, figures, journaux de validation, env.txt
└── report/                        # notes d'analyse
```

## Environnement utilisé

| Élément | Version |
|---|---|
| Machine | AMD Ryzen 5 7640HS (6 cœurs, 12 threads) |
| Système | Ubuntu 24.04.5 LTS sous WSL2 |
| Python | 3.12.3 |
| liboqs | 0.16.0 (liboqs-python 0.16.1-dev) |
| cryptography | 50.0.2 (OpenSSL 4.0.3 embarquée), utilisée pour ECDSA et RSA |
| OpenSSL | 3.5.9 pour la vérification croisée ; 3.0.13 (système) uniquement pour `openssl speed` |

La configuration complète (processeur, versions des paquets) est dans `results/env.txt`.

## Installation

Prérequis : Linux ou WSL2 (Ubuntu), Python 3.9 ou plus, git, cmake, ninja, un compilateur C.

```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build git python3 python3-venv python3-pip libssl-dev

git clone https://github.com/rahma-kefi/pqsign-project.git pqsign-project
cd pqsign-project
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install cryptography numpy pandas matplotlib pytest
pip install git+https://github.com/open-quantum-safe/liboqs-python
pip install -e .
```

`liboqs-python` compile liboqs automatiquement au premier `import oqs` si la bibliothèque est absente. Pour des mesures fiables, liboqs doit être compilée en mode **Release** (un binaire sans optimisations fausse les temps). Compilation manuelle :

```bash
git clone --depth=1 https://github.com/open-quantum-safe/liboqs
cmake -S liboqs -B liboqs/build -GNinja -DBUILD_SHARED_LIBS=ON \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=$HOME/.local
cmake --build liboqs/build --parallel 4
cmake --build liboqs/build --target install
export LD_LIBRARY_PATH=$HOME/.local/lib:$LD_LIBRARY_PATH
```

Vérification : `python src/bench/00_check_env.py` affiche les versions et les noms `SLH_DSA_PURE_*` (FIPS 205).

## Utilisation de pqsign

```bash
pqsign algs                                              # liste les 12 jeux SLH_DSA_PURE_*
pqsign keygen --alg SLH_DSA_PURE_SHA2_128F --out alice   # crée alice.pub et alice.sk
pqsign sign --key alice.sk contrat.txt                   # crée contrat.txt.sig
pqsign verify --pub alice.pub contrat.txt                # Signature VALID ou Signature INVALID
pqsign export-key --pub alice.pub --out alice.pem        # clé publique PEM pour OpenSSL
pqsign export-sig contrat.txt.sig --out contrat.raw      # signature brute pour OpenSSL
```

Deux modes de signature (option `--mode` de `sign`) :

| Mode | Ce qui est signé | Interopérable | Gros fichiers |
|---|---|---|---|
| `pure` (par défaut) | Le contenu du fichier, SLH-DSA FIPS 205, contexte vide | Oui (OpenSSL 3.5+) | Fichier chargé en mémoire, limite de 256 Mio |
| `digest` | Une empreinte SHA-512 avec l'étiquette `pqsign-v1\|` | Non | Lu par blocs de 1 Mio |

`verify` lit le mode dans le fichier de signature.

Codes de retour, utilisables dans un script :

| Code | Signification |
|---|---|
| 0 | Opération réussie, signature valide |
| 1 | Signature invalide (fichier modifié, mauvaise clé, signature corrompue) |
| 2 | Erreur d'usage ou d'entrée-sortie (fichier absent, format invalide, algorithme inconnu, permissions trop ouvertes, fichier existant) |

La clé secrète est créée avec les droits 0600 et jamais écrasée ; `pqsign` refuse de l'utiliser si ses permissions sont trop ouvertes. Un fichier `.sig` ou une clé existants ne sont pas écrasés non plus : il faut les supprimer avant de recommencer.

## Vérifier une signature avec OpenSSL 3.5 ou plus

```bash
pqsign export-key --pub alice.pub --out alice.pem
pqsign export-sig contrat.txt.sig --out contrat.raw
openssl pkeyutl -verify -pubin -inkey alice.pem -rawin -in contrat.txt -sigfile contrat.raw
# Signature Verified Successfully ; après modification du fichier : Signature Verification Failure
```

OpenSSL 3.5 peut s'installer dans le dossier personnel, sans toucher à celui du système :

```bash
curl -LO https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz
tar xzf openssl-3.5.9.tar.gz && cd openssl-3.5.9
./Configure --prefix=$HOME/openssl35 --libdir=lib no-docs no-tests no-shared
make -j4 && make install_sw
$HOME/openssl35/bin/openssl version
```

## Exemple pédagogique sur de petits nombres

`toy_slhdsa.py` déroule un exemple complet de SLH-DSA avec une fonction de hachage d'un seul octet : chaîne de hachage, WOTS+, arbre de Merkle, hypertree à deux couches et FORS. Chaque valeur est calculée pour de vrai. Le script n'utilise que la bibliothèque standard de Python.

```bash
python3 src/bench/toy_slhdsa.py --step      # demande le message ; Entrée avance d'une étape
python3 src/bench/toy_slhdsa.py "pay 10" "pay 99"
```

Avec le message « pay 10 », la signature est valide ; avec « pay 99 », la racine recalculée diffère de la clé publique et la signature est rejetée. Ce modèle est simplifié et n'offre aucune sécurité : les vrais jeux de paramètres utilisent des valeurs de 16 à 32 octets.

## Validation de l'implémentation

```bash
python src/bench/validate_nist.py | tee results/nist_validation.txt
OPENSSL=$HOME/openssl35/bin/openssl python src/bench/crosscheck_openssl.py | tee results/crosscheck_openssl.txt
```

- `validate_nist.py` vérifie liboqs contre les vecteurs d'exemple du NIST (ACVP, FIPS 205, interface pure avec contexte) : **336 vecteurs sur 336 conformes**, pour les 12 jeux. Les vecteurs téléchargés vont dans `results/nist/` (environ 70 Mo, non versionnés).
- `crosscheck_openssl.py` compare liboqs et OpenSSL 3.5.9 dans les deux sens, et avec une clé OpenSSL importée dans liboqs : **12 jeux sur 12 concordants**.

Il s'agit de vecteurs d'exemple, pas d'une certification officielle, et seul le mode pur est validé.

## Reproduire les mesures

Pour des temps stables : machine sur secteur, mode performance, autres applications fermées.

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

Méthode de mesure : message de 1 Kio identique pour tous les essais, 2 appels d'échauffement écartés, puis 10 à 500 appels chronométrés avec `time.perf_counter_ns()` (arrêt après 20 s), médiane retenue, 3 exécutions complètes. Les algorithmes sont comparés à niveau de sécurité classique équivalent (P-224 et RSA-2048 : 112 bits ; P-256 et RSA-3072 : 128 bits ; P-384 et RSA-7680 : 192 bits ; P-521 : 256 bits). RSA-15360 est exclu, car sa génération de clé est trop longue. Durée approximative : une dizaine de minutes par exécution SLH-DSA, quelques minutes par exécution ECDSA et RSA.

## Tests

```bash
pytest -q
```

Douze tests : aller-retour sur un fichier de 5 Mio (modes pure et digest), signature pure vérifiable directement par liboqs, fichier modifié rejeté, signature corrompue rejetée, fichier absent, clé publique d'un autre jeu de paramètres, `keygen` sans écrasement, export PEM, export refusé en mode digest, droits 0600 de la clé secrète, clé secrète lisible par tous refusée.

## Limites connues

- Mesures réalisées sur une seule machine, en Python, avec un seul message de 1 Kio, sans mesure de mémoire.
- Pour les opérations de quelques microsecondes (ECDSA), le surcoût de l'appel Python pèse sur les mesures.
- liboqs est une bibliothèque de recherche, moins optimisée qu'OpenSSL : une partie de l'écart de vitesse vient de l'implémentation et pas de l'algorithme. Les deux familles ne sont pas mesurées avec la même bibliothèque (liboqs pour SLH-DSA, OpenSSL via `cryptography` pour ECDSA et RSA).
- La génération de clé RSA-7680 n'a que 3 essais par exécution et varie de 1,5 à 3,7 s d'une exécution à l'autre.
- Les signatures sont randomisées : deux signatures du même message diffèrent.
- Le mode `digest` (pré-hachage SHA-512 propre à `pqsign`) diffère de HashSLH-DSA de FIPS 205 et n'est pas interopérable. Le mode `pure` l'est, mais charge le fichier en mémoire.
- La clé secrète n'est pas chiffrée : elle n'est protégée que par ses permissions (0600).
- La validation porte sur le mode pur et sur les vecteurs d'exemple du NIST, pas sur une certification. `pqsign` n'est pas prêt pour la production.

## Sources et crédits

- NIST, FIPS 205, *Stateless Hash-Based Digital Signature Standard* : https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf
- Open Quantum Safe, liste des algorithmes de liboqs : https://openquantumsafe.org/liboqs/algorithms/
- liboqs et liboqs-python (Open Quantum Safe) ; OpenSSL ; bibliothèque Python `cryptography`.
- La structure du projet, le banc de mesures et la première version de `pqsign` suivent le guide de démarrage fourni pour le projet. Le mode `pure` avec export vers OpenSSL, les scripts de validation (`validate_nist.py`, `crosscheck_openssl.py`) et le script pédagogique `toy_slhdsa.py` ont été développés avec l'aide d'un assistant IA (Claude, Anthropic). Toutes les mesures et validations ont été exécutées sur la machine décrite plus haut.