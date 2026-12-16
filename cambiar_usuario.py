# Genera HUELLA_USUARIO y CLAVE_ENVUELTA para uMain.pas
# Uso:  python cambiar_usuario.py "Usuario" contrasena LlavePrivada
# Requiere:  pip install cryptography
import sys, os, hashlib, base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding

usuario, contrasena, llave_privada = sys.argv[1], sys.argv[2], sys.argv[3]
IT = 10000
cred = (usuario.strip().lower() + '\x00' + contrasena).encode('utf-8')
huella = hashlib.pbkdf2_hmac('sha256', cred, b'ContactosGmail|usuario|v1', IT, 32).hex()
kek = hashlib.pbkdf2_hmac('sha256', cred, b'ContactosGmail|kek|v1', IT, 16)
aes = hashlib.pbkdf2_hmac('sha256', llave_privada.encode('utf-8'), b'ContactosGmail|aes|v1', IT, 16)
iv = os.urandom(16)
p = padding.PKCS7(128).padder()
datos = p.update(aes) + p.finalize()
e = Cipher(algorithms.AES(kek), modes.CBC(iv)).encryptor()
envuelta = base64.b64encode(iv + e.update(datos) + e.finalize()).decode()
print("  HUELLA_USUARIO = '%s';" % huella)
print("  CLAVE_ENVUELTA = '%s';" % envuelta)
