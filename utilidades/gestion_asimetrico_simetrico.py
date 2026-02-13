"""
RSA-2048 (OAEP-SHA256) para cifrar/descifrar informes (asimétrico)
PBKDF2-HMAC-SHA256 para derivar clave AES a partir de la contraseña
AES-256 (modo CFB) para cifrar/descifrar la clave privada RSA (simétrico)
"""

import os
import base64
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


#Generación clave pública y privada RSA-2048
def generar_par_claves_rsa():

    #RSA 2048 bits, exponente público 65537 (estándar)
    clave_privada = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    clave_publica = clave_privada.public_key()
    return clave_privada, clave_publica


#Convierte la clave privada en bytes y la cifra con AES-CFB
#La clave AES se genera a partir de la contraseña del usuario aplicando PBKDF2-HMAC-SHA256
def cifrar_clave_privada_con_password(clave_privada, password: str):

    #Convertir la clave privada RSA a texto codificado en bytes (PEM) para que se pueda usar
    clave_privada_pem = clave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,       #formato ASCII con delimitadores
        format=serialization.PrivateFormat.PKCS8,  #estándar para claves privadas
        encryption_algorithm=serialization.NoEncryption()  #sin contraseña interna
    )

    #Generar salt aleatorio de 16 bytes
    salt = os.urandom(16)
    #Creación del derivador PBKDF2 que define como transformar una contraseña humana en una clave segura
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),  #función hash base
        length=32,  #32 bytes=256 bits(AES-256)
        salt=salt,  #salt aleatoria generada arriba
        iterations=100_000  #repeticiones para endurecer la contraseña
    )

    #Ejecuta el derivador en la contraseña de usuario
    #El resultado es una clave AES-256
    clave_simetrica = kdf.derive(password.encode("utf-8"))

    #Crear vector de inicialización necesario para modo CFB (sin padding)
    iv = os.urandom(16)  #16 bytes= bloque AES de 128 bits

    #Crear el objeto cifrador AES-CFB
    #Usa el algoritmo AES con la clave simétrica derivada y el IV generado
    encryptor = Cipher(algorithms.AES(clave_simetrica), modes.CFB(iv)).encryptor()

    #Cifrar la clave privada con el cifrador AES-CFB
    clave_privada_cifrada = encryptor.update(clave_privada_pem) + encryptor.finalize()

    #Devolver datos necesarios para descifrar
    return clave_privada_cifrada, salt, iv


#Recuperar la clave privada con la contraseña
def descifrar_clave_privada_con_password(password: str, salt: bytes, iv: bytes, clave_privada_cifrada: bytes):

    #Creación del derivador PBKDF2 que define como transformar una contraseña humana en una clave segura
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100_000)

    #Re-derivación la contraseña del usuario con PBKDF2 para obtener una clave AES-256
    clave_simetrica = kdf.derive(password.encode("utf-8"))

    #Crear descifrador AES-CFB con la clave derivada y con el mismo IV
    decryptor = Cipher(algorithms.AES(clave_simetrica), modes.CFB(iv)).decryptor()

    #Descrifrar la clave privada cifrada
    clave_privada_pem = decryptor.update(clave_privada_cifrada) + decryptor.finalize()

    #Convertir a objeto RSA
    clave_privada = serialization.load_pem_private_key(clave_privada_pem, password=None)

    return clave_privada


#Cifrado del informe con clave pública RSA (OAEP + SHA256)
def cifrar_informe_con_rsa(informe_texto: str, clave_publica):

    return clave_publica.encrypt(
        informe_texto.encode("utf-8"),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )

#Descifrado del informe con clave privada RSA (OAEP + SHA256)
def descifrar_informe_con_rsa(informe_cifrado: bytes, clave_privada):

    informe_plano_b = clave_privada.decrypt(
        informe_cifrado,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )
    return informe_plano_b.decode("utf-8")

#Codifica bytes a Base64 (string) para guardar en JSON
def b64e(b: bytes):
    return base64.b64encode(b).decode("utf-8")
#Decodifica Base64 (string) a bytes
def b64d(s: str):
    return base64.b64decode(s.encode("utf-8"))
