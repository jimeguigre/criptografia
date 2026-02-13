#Validación certificados

import datetime
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding

#Verifica que cert_emisor ha firmado cert_hijo comprobando la firma digital del certificado hijo
def _verificar_cert_firmado_por(cert_hijo: x509.Certificate, cert_emisor: x509.Certificate) -> bool:

    #Clave pública del certificado emisor (para verificar la firma del hijo)
    public_key = cert_emisor.public_key()

    try:
        public_key.verify(
            cert_hijo.signature,              #Firma del certificado hijo
            cert_hijo.tbs_certificate_bytes,   #Contenido original del certificado (antes de ser firmado)
            padding.PKCS1v15(),                #Esquema de firma RSA PKCS#1 v1.5
            cert_hijo.signature_hash_algorithm   #Algoritmo hash usado al firmar (SHA-256)
        )
        return True

    except Exception:
        #Si falla, no fue firmado por ese emisor
        return False

#Valida la cadena completa de certificados
def validar_cadena_certificados(cert_entidad_pem: bytes, cert_ac2_pem: bytes, cert_ac1_pem: bytes) -> bool:

    #Carga certificados desde PEM a X.509
    cert_entidad = x509.load_pem_x509_certificate(cert_entidad_pem)
    cert_ac2 = x509.load_pem_x509_certificate(cert_ac2_pem)
    cert_ac1 = x509.load_pem_x509_certificate(cert_ac1_pem)

    #Fecha y hora actual para comprobar validez
    ahora = datetime.datetime.now(datetime.timezone.utc)

    #Comprobar fechas de validez de la cadena
    for cert in (cert_entidad, cert_ac2, cert_ac1):
        #Si no está dentro de su periodo de validez la cadena es inválida
        if not (cert.not_valid_before_utc <= ahora <= cert.not_valid_after_utc):
            return False

    #Comprobación del encadenamiento lógico
    #El certificado de la entidad debe haber sido emitido por AC2
    if cert_entidad.issuer != cert_ac2.subject:
        return False
    #AC2 debe haber sido emitido por AC1
    if cert_ac2.issuer != cert_ac1.subject:
        return False
    #La raíz debe ser autofirmada
    if cert_ac1.issuer != cert_ac1.subject:
        return False

    #Validación de firmas digitales
    #La entidad debe estar firmada por AC2
    if not _verificar_cert_firmado_por(cert_entidad, cert_ac2):
        return False
    #AC2 debe estar firmada por AC1
    if not _verificar_cert_firmado_por(cert_ac2, cert_ac1):
        return False
    #La raíz debe estar autofirmada
    if not _verificar_cert_firmado_por(cert_ac1, cert_ac1):
        return False

    #Si pasa todas las comprobaciones se valida toda la cadena
    return True
