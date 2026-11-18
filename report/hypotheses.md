verify est très rapide, et plus lente en f qu’en s.
sign est bien plus lente en s qu’en f (de l’ordre de 10 à 30 fois).
keygen est bien plus lent en s qu’en f.

Les temps augmentent avec le niveau (128, 192, 256), mais moins vite que les tailles.

Les temps n’augmentent pas régulièrement avec le niveau de sécurité. 256s est plus rapide que 192s en keygen 
(43 ms contre 64 ms) et en sign (543 ms contre 608 ms), parce que son arbre est plus petit : 
h’ = 8 au lieu de 9. Ce sont les paramètres qui comptent, pas seulement n.

SHAKE contre SHA2
SHAKE est plus lent sur ta machine (par exemple sign en 128s : 584 ms contre 340 ms). 
C’est sans doute dû aux optimisations de ton processeur pour SHA-2. 
Rapporte l’écart sans en faire une règle générale, comme le recommande le guide.
