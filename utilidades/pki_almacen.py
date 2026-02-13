#Módulo encargado de almacenar y recuperar claves privadas y certificados

import os, shutil
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption
from cryptography import x509

from utilidades.pki_secret import obtener_password_pki

#Carpeta base donde se almacenan los certificados y claves
BASE_PKI = os.path.join("servidor", "pki")


#Crea el directorio si no existe
def _asegurar_directorio(ruta_fichero: str):
    directorio = os.path.dirname(ruta_fichero)
    if directorio and not os.path.exists(directorio):
        os.makedirs(directorio, exist_ok=True)

#Guarda la clave privada en formato PEM
def guardar_clave_privada(clave_privada, filename: str):

    #Asegura que el directorio existe
    _asegurar_directorio(filename)
    #Obtiene la contraseña de la PKI
    password = obtener_password_pki()

    #Cifra la clave privada en formato PEM
    pem_key = clave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,  #Convierte la clave privada a formato PEM
        format=serialization.PrivateFormat.PKCS8,  #Formato estándar para guardar claves privadas
        encryption_algorithm=BestAvailableEncryption(password)  #Cifra la clave privada con el mejor algoritmo posible
    )

    #Guarda la clave privada cifrada en un archivo .key
    with open(filename, "wb") as f:
        f.write(pem_key)

#Carga clave privada cifrada desde un archivo .key usando la contraseña PKI
def cargar_clave_privada(filename: str):

    try:
        #Recupera la contraseña de la PKI
        password = obtener_password_pki()

        #Lee el contenido binario del archivo PEM cifrado
        with open(filename, "rb") as f:
            pem_data = f.read()

        #Descifra y reconstruye la clave privada
        return serialization.load_pem_private_key(pem_data, password=password)

    except Exception:
        #Falta archivo
        if os.path.exists(BASE_PKI):
            shutil.rmtree(BASE_PKI)
        raise FileNotFoundError("Error: Fallo en PKI. Vuelva a iniciar la aplicación")


#Guarda un certificado X.509 (público) en formato PEM
def guardar_certificado(certificado, filename: str):

    #Asegura el directorio antes de guardar
    _asegurar_directorio(filename)

    #Serializa el certificado a formato PEM
    pem_cert = certificado.public_bytes(serialization.Encoding.PEM)

    #Guarda el certificado .crt
    with open(filename, "wb") as f:
        f.write(pem_cert)

#Carga un certificado X.509 (público) desde un archivo .crt
def cargar_certificado(filename: str):

    try:
        #Lee el fichero PEM
        with open(filename, "rb") as f:
            pem_data = f.read()

        #Reconstruye el objeto certificado X.509
        return x509.load_pem_x509_certificate(pem_data)

    except Exception:
        #Falta archivo
        if os.path.exists(BASE_PKI):
            shutil.rmtree(BASE_PKI)
        raise FileNotFoundError("Error: Fallo en PKI. Vuelva a iniciar la aplicación")

