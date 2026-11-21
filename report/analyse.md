Meilleur compromis par niveau
Cela dépend du critère. Si on signe souvent, f est meilleure : à 128 bits, sign prend 16 ms contre 340 ms (21 fois plus vite). Si la taille et la vérification priment, s est meilleure : signature de 7 856 octets contre 17 088, verify de 0,35 ms contre 0,98 ms. Même logique à 192 bits (16 224 contre 35 664 octets) et à 256 bits (29 792 contre 49 856 octets). Sur ta machine, SHA2 est environ 1,7 fois plus rapide que SHAKE.
Taille de signature
7 856 octets pour 128s, soit environ 123 fois ECDSA P-256 (64 octets) et environ 20 fois RSA-3072 (384 octets). Cela vient du nombre de valeurs de hachage dans la signature : FORS plus la chaîne WOTS+ de chacune des couches de l’hypertree (formule de l’étape 0).
Taille de clé publique
Oui, elle est plus petite : 32 à 64 octets, contre 65 à 133 octets pour ECDSA (format non compressé) et environ 400 octets ou plus pour RSA. Nuance : en format compressé, ECDSA P-256 descend à 33 octets, et la clé secrète SLH-DSA est plus grosse (64 octets contre 32).
Vérification
À 128 bits, 128s vérifie en 0,35 ms, soit environ 7 fois plus lent qu’ECDSA P-256 et environ 11 fois plus lent que RSA-3072. L’écart se réduit avec le niveau : à 256 bits, 256s n’est qu’environ 2 fois plus lente que ECDSA P-521. Elle reste sous la milliseconde, donc utilisable, mais pas compétitive si on vérifie à très haute fréquence.
Modèle de coût
Il est confirmé : rapports keygen prédits 64 / 64 / 16 et mesurés 64 / 63 / 16 ; rapports sign prédits 20,5 / 21,1 / 8,3 et mesurés 20,9 / 22,7 / 9,8. Le temps vaut environ 0,17 µs par appel de hachage. Les écarts en sign viennent probablement de coûts ignorés par le modèle (nœuds internes de FORS, compressions).
Limites de l’étude
Une seule machine.
Python : le surcoût de l’appel pèse sur les opérations de quelques microsecondes d’ECDSA.
Un seul message de 1 Kio.
Pas de mesure de mémoire.
liboqs est une bibliothèque de recherche, moins optimisée qu’OpenSSL : une partie de l’écart de vitesse vient de l’implémentation, pas de l’algorithme.
Les implémentations ne sont pas comparables strictement : OpenSSL 4.0.3 embarquée pour RSA et ECDSA, liboqs pour SLH-DSA.
RSA-7680 keygen n’a que 3 essais, et RSA-15360 est exclu.
Signatures randomisées et mode pur seulement.
