#Generación clave AES, cifrado y descifrado de mensaje con AES-GCM

#Se importa AES-GCM desde la librería cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

#Generar una clave simétrica AES de 128 bits
def generar_clave_aes():

    # AESGCM.generate_key() crea una clave aleatoria (k) de 128 bits.
    clave = AESGCM.generate_key(128)
    return clave

#Función que cifra un mensaje con AES-GCM
def cifrar_mensaje_aesgcm(mensaje: str, clave: bytes):

    #Crea un objeto AES-GCM con la clave (k)
    aesgcm = AESGCM(clave)

    #Genera un nonce (IV), vector de inicialización de 12 bytes
    nonce = os.urandom(12)

    #Cifra el mensaje
    #En la función envía el vector de inicialización (IV), el mensaje en claro (M) y los datos asociados (AD) (que no hay)
    #encrypt() devuelve en cifrado el texto cifrado (C) + el tag de autenticación (Auth Tag) concatenados
    cifrado = aesgcm.encrypt(nonce, mensaje.encode("utf-8"), None)

    #Se devuelve nonce y el cifrado
    return nonce, cifrado

#Función que descifra un mensaje con AES-GCM
def descifrar_mensaje_aesgcm(nonce: bytes, cifrado: bytes, clave: bytes) -> str:

    #Crear el objeto AES-GCM con la misma clave usada (k) para cifrar
    aesgcm = AESGCM(clave)

    try:
        #Intenta descifrar el mensaje
        #decrypt(IV, C+Auth Tag, AD)
        #Si el tag de autenticación no coincide, lanza una excepción
        texto_plano = aesgcm.decrypt(nonce, cifrado, None)

        #Se convierten los bytes descifrados a cadena de texto
        return texto_plano.decode("utf-8")

    except Exception:
        # Si algo falla se lanza una excepción
        raise ValueError("Error: autenticación fallida o mensaje alterado")
