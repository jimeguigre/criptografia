#Módulo que gestiona la password interna de la PKI.
#La password de la PKI (32 bytes aleatorios) cifra las claves privadas de AC1, AC2 y Entidad
#La password se almacena cifrada en pki_password.json.
#La clave usada para cifrar/descifrar se deriva automáticamente del path del directorio PKI
#Así se evita contraseñas fijas en el código y sin pedir nada al usuario

import os
import json
import base64
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Directorio de la PKI y ruta donde se almacena la password PKI cifrada
BASE_PKI = os.path.join("servidor", "pki")
RUTA_PKI_PASSWORD = os.path.join(BASE_PKI, "pki_password.json")

#Deriva una clave AES-256 a partir del path absoluto del directorio PKI
def _derivar_clave_desde_path() -> bytes:
    #Mientras la carpeta esté en el mismo sitio, esta clave será siempre la misma.
    path = os.path.abspath(BASE_PKI).encode("utf-8")
    return hashlib.sha256(path).digest()   #32 bytes

#Devuelve la password real de la PKI
def obtener_password_pki() -> bytes:

    os.makedirs(BASE_PKI, exist_ok=True)  #Asegura carpeta
    clave_aes = _derivar_clave_desde_path()  #Clave AES estable a partir del path absoluto
    aes = AESGCM(clave_aes)

    #Caso 1: si la password PKI ya existe la descifra
    if os.path.exists(RUTA_PKI_PASSWORD):
        with open(RUTA_PKI_PASSWORD, "r", encoding="utf-8") as f:
            datos = json.load(f)

        nonce = base64.b64decode(datos["nonce"])
        ciphertext = base64.b64decode(datos["ciphertext"])
        tag = base64.b64decode(datos["tag"])

        return aes.decrypt(nonce, ciphertext + tag, None)

    #Caso 2: si la password PKI no existe la crea, la cifra y la guarda
    pki_password = os.urandom(32)      #Password real de la PKI
    nonce = os.urandom(12)             #Nonce AES-GCM
    ct_tag = aes.encrypt(nonce, pki_password, None)

    datos = {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ct_tag[:-16]).decode(),
        "tag": base64.b64encode(ct_tag[-16:]).decode(),
    }

    with open(RUTA_PKI_PASSWORD, "w", encoding="utf-8") as f:
        json.dump(datos, f, indent=4)

    return pki_password
