import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography import x509
from utilidades.pki_validacion import validar_cadena_certificados

from utilidades.pki_almacen import (
    cargar_clave_privada,
    cargar_certificado
)

from utilidades.pki_certificados import (
    RUTA_ENTIDAD_PRIV,
    RUTA_ENTIDAD_CERT,
    RUTA_AC2_CERT,
    RUTA_AC1_CERT
)


#Calcula el hash SHA-256 del informe
def calcular_hash_informe(informe_dic: dict) -> bytes:

    #Se convierte el diccionario a JSON ordenado
    informe_json_str = json.dumps(informe_dic, sort_keys=True)

    #Pasa el JSON a bytes
    informe_bytes = informe_json_str.encode("utf-8")

    #Crea un objeto para SHA-256
    digest = hashes.Hash(hashes.SHA256())

    #Se añaden los datos
    digest.update(informe_bytes)

    #Se devuelve el hash
    return digest.finalize()


#Firma digital del informe usando la clave privada de la Entidad
def firmar_informe(informe_dic: dict):

    #Calcula hash SHA-256 del informe
    h = calcular_hash_informe(informe_dic)

    #Carga clave privada de la Entidad
    private_key = cargar_clave_privada(RUTA_ENTIDAD_PRIV)

    #Firma el hash del informe usando la CLAVE PRIVADA de la Entidad (RSA-PSS)
    firma = private_key.sign(
        h,  #Hash SHA-256 del informe
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),  #Parámetro interno
            salt_length=padding.PSS.MAX_LENGTH  #Longitud del salt
        ),
        hashes.SHA256()  #Hash usado en la firma digital (SHA-256)
    )

    #Cargar certificados de la Entidad, AC2 y AC1
    cert_entidad = cargar_certificado(RUTA_ENTIDAD_CERT)
    cert_ac2 = cargar_certificado(RUTA_AC2_CERT)
    cert_ac1 = cargar_certificado(RUTA_AC1_CERT)

    #Devolver firma + cadena completa codificada en PEM
    return {
        "firma": firma,
        "cert_entidad": cert_entidad.public_bytes(serialization.Encoding.PEM),
        "cert_ac2": cert_ac2.public_bytes(serialization.Encoding.PEM),
        "cert_ac1": cert_ac1.public_bytes(serialization.Encoding.PEM),
    }


#Verifica la firma del informe usando el certificado de la Entidad
def verificar_firma(informe_dic: dict, firma: bytes, cert_entidad_pem: bytes) -> bool:

    #Carga el certificado de la Entidad en formato X.509
    cert = x509.load_pem_x509_certificate(cert_entidad_pem)

    #Obtiene la clave pública de la Entidad (para verificar)
    public_key = cert.public_key()

    #Recalcula el hash del informe
    h = calcular_hash_informe(informe_dic)

    try:
        #Verificación de la firma con la clave pública del certificado
        public_key.verify(
            firma,  #La firma digital recibida del informe
            h,       #Hash SHA-256 del informe recalculado
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()), #Parámetro interno
                salt_length=padding.PSS.MAX_LENGTH #Longitud salt
            ),
            hashes.SHA256()  #Hash usado en la firma original
        )
        return True

    except Exception:
        #Firma inválida o informe manipulado
        return False


#Verifica firma digital y cadena de certificación
def verificar_firma_y_cadena(informe_dic: dict,
                             firma: bytes,
                             cert_entidad_pem: bytes,
                             cert_ac2_pem: bytes,
                             cert_ac1_pem: bytes) -> bool:

    #Se valida la cadena completa de certificados
    if not validar_cadena_certificados(cert_entidad_pem, cert_ac2_pem, cert_ac1_pem):
        return False

    #Se verifica la firma digital del informe
    return verificar_firma(informe_dic, firma, cert_entidad_pem)
