#Módulo encargado de asegurar que la PKI está completa
import os
import shutil

from utilidades.pki_certificados import generar_pki_completa
from utilidades.pki_certificados import RUTA_AC1_PRIV, RUTA_AC1_CERT, RUTA_AC2_PRIV, RUTA_AC2_CERT, RUTA_ENTIDAD_PRIV, RUTA_ENTIDAD_CERT
from utilidades.pki_secret import RUTA_PKI_PASSWORD

#Carpeta base de la PKI
BASE_PKI = os.path.dirname(RUTA_AC1_PRIV)

#Lista de archivos que deben existir para que la PKI sea válida
ARCHIVOS_PKI = [
    RUTA_AC1_PRIV,
    RUTA_AC1_CERT,
    RUTA_AC2_PRIV,
    RUTA_AC2_CERT,
    RUTA_ENTIDAD_PRIV,
    RUTA_ENTIDAD_CERT,
    RUTA_PKI_PASSWORD,
]

#Verifica si todos los archivos de la PKI existen
def asegurar_pki_instalada():

    #Si todos los archivos existen no hace nada
    if all(os.path.exists(f) for f in ARCHIVOS_PKI):
        return

    print("\nGenerando la PKI...\n")

    #Si existe carpeta la elimina completamente
    if os.path.exists(BASE_PKI):
        shutil.rmtree(BASE_PKI)

    #Crea carpeta vacía
    os.makedirs(BASE_PKI, exist_ok=True)

    #Regenera toda la PKI (AC1, AC2, Entidad)
    generar_pki_completa()

