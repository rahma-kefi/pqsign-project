import oqs
print('liboqs', oqs.oqs_version(), '| liboqs-python', oqs.oqs_python_version())
sigs = oqs.get_enabled_sig_mechanisms()
for name in sigs: 
    if 'SLH' in name.upper() or 'SPHINCS' in name.upper(): 
        print(name)