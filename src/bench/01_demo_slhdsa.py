import oqs

ALG = 'SLH_DSA_PURE_SHA2_128S'
message = b'Bonjour, ceci est un message a signer.'

# 1) Côté signataire : paire de clés puis signature
with oqs.Signature(ALG) as signer:
    details = signer.details
    public_key = signer.generate_keypair()
    secret_key = signer.export_secret_key()
    signature = signer.sign(message)
    print('Algorithme :', details['name'])
    print('Niveau NIST :', details.get('claimed_nist_level'))
    print('Clé publique (o) :', len(public_key))
    print('Clé secrète (o) :', len(secret_key))
    print('Signature (o) :', len(signature))

    # Deux signatures du même message sont-elles identiques ?
    signature_bis = signer.sign(message)
    print('Signature randomisée ? ', signature != signature_bis)

# 2) Côté vérificateur : il ne connaît que le message, la signature, la clé publique
with oqs.Signature(ALG) as verifier:
    print('Signature valide :', verifier.verify(message, signature, public_key))
    print('Message modifié :', verifier.verify(message + b'!', signature, public_key))
    bad_signature = bytearray(signature)
    bad_signature[0] ^= 0x01
    print('Signature modifiée :', verifier.verify(message, bytes(bad_signature), public_key))

# 3) Réutiliser une clé secrète exportée (indispensable pour la CLI)
with oqs.Signature(ALG, secret_key) as signer2:
    signature2 = signer2.sign(message)
with oqs.Signature(ALG) as verifier2:
    print('Signature avec clé rechargée :', verifier2.verify(message, signature2, public_key))
