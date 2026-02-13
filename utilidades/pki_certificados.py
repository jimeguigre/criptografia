#Generar AC1, AC2 y certificado de la entidad firmante. Guarda la clave privada cifrada y cada certificado.

import os
import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

from utilidades.gestion_asimetrico_simetrico import generar_par_claves_rsa
from utilidades.pki_almacen import guardar_clave_privada, guardar_certificado


#Duración de los certificados
VALIDITY_DAYS = 3 * 365

#Carpeta base donde se almacenan los certificados y claves
BASE_PKI = os.path.join("servidor", "pki")

#Rutas donde se guardará la clave y certificado de AC1
RUTA_AC1_PRIV = os.path.join(BASE_PKI, "ac1_private.key")
RUTA_AC1_CERT = os.path.join(BASE_PKI, "ac1_root.crt")
#Rutas de AC2
RUTA_AC2_PRIV = os.path.join(BASE_PKI, "ac2_private.key")
RUTA_AC2_CERT = os.path.join(BASE_PKI, "ac2_intermediate.crt")
#Rutas de la entidad firmante
RUTA_ENTIDAD_PRIV = os.path.join(BASE_PKI, "signing_entity_private.key")
RUTA_ENTIDAD_CERT = os.path.join(BASE_PKI, "signing_entity.crt")

#Genera la Autoridad de Certificación Raíz (AC1) con certificado autofirmado
def generar_ac_raiz():

    print("Generando AC Raíz...")  # Mensaje informativo

    #Generación de clave pública y clave privada (RSA-2048 bits)
    ac1_private_key, ac1_public_key = generar_par_claves_rsa()

    #Guarda la clave privada cifrada en un archivo
    guardar_clave_privada(ac1_private_key, RUTA_AC1_PRIV)

    #Información del sujeto del certificado raíz
    subject_ac1 = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"ES"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Fábrica Nacional de Moneda y Timbre"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"AC1-FNMT"),
    ])

    #Fecha actual en UTC
    ahora = datetime.datetime.now(datetime.timezone.utc)

    #Construcción del certificado X.509 autofirmado
    cert_ac1 = (
        x509.CertificateBuilder()
        .subject_name(subject_ac1)  #Dueño del certificado
        .issuer_name(subject_ac1)   #Emisor (autofirmado)
        .public_key(ac1_public_key)  #Clave pública
        .serial_number(x509.random_serial_number())  #Num serie aleatorio
        .not_valid_before(ahora)  #Inicio de validez
        .not_valid_after(ahora + datetime.timedelta(days=VALIDITY_DAYS))  #Fin validez
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1),  #Autoridad de certificación con 1 subordinada
            critical=True,    #Obligatoria comprobación
        )
        .sign(ac1_private_key, hashes.SHA256())  #Firma el hash generado del contenido del certificado con su propia clave privada
    )

    #Guarda certificado en un archivo
    guardar_certificado(cert_ac1, RUTA_AC1_CERT)
    return ac1_private_key, cert_ac1

#Genera la AC subordinada (AC2) firmada por AC1
def generar_ac_subordinada(ca_private_key, ca_cert):

    print("\nGenerando AC Subordinada... ")  # Mensaje informativo

    #Generación de clave pública y clave privada (RSA-2048 bits)
    ac2_private_key, ac2_public_key = generar_par_claves_rsa()

    #Guarda la clave privada cifrada en un archivo
    guardar_clave_privada(ac2_private_key, RUTA_AC2_PRIV)

    #Información del sujeto del certificado subordinado (AC2)
    subject_ac2 = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"ES"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Sistema de Gestión de Hospitales de España"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"AC2-Gestión Hospitalaria Española"),
    ])

    #Fecha actual en UTC
    ahora = datetime.datetime.now(datetime.timezone.utc)

    #Construcción del certificado X.509 firmado por AC1
    cert_ac2 = (
        x509.CertificateBuilder()
        .subject_name(subject_ac2)   #Dueño del certificado (AC2)
        .issuer_name(ca_cert.subject)  #Emisor del certificado = AC1
        .public_key(ac2_public_key)   #Clave pública de AC2
        .serial_number(x509.random_serial_number())  #Num serie aleatorio
        .not_valid_before(ahora)     #Inicio de validez
        .not_valid_after(ahora + datetime.timedelta(days=VALIDITY_DAYS))  #Fin validez
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),  #Es una CA subordinada, no puede emitir otras CA
            critical=True,   #Obligatoria comprobación
        )
        .sign(ca_private_key, hashes.SHA256())  #Firma el hash generado del contenido del certificado con la clave privada de AC1
    )

    #Guarda certificado en un archivo
    guardar_certificado(cert_ac2, RUTA_AC2_CERT)
    return ac2_private_key, cert_ac2

#Genera el certificado de la entidad final (Sistema de Gestión de Citas e Informes Médicos), firmado por AC2
def generar_certificado_entidad(ca_private_key, ca_cert):

    print("\nGenerando certificado de entidad firmante...")  # Mensaje informativo

    #Generación de clave pública y clave privada (RSA-2048 bits)
    entidad_private_key, entidad_public_key = generar_par_claves_rsa()

    #Guarda la clave privada cifrada en un archivo
    guardar_clave_privada(entidad_private_key, RUTA_ENTIDAD_PRIV)

    #Información del sujeto del certificado de la entidad firmante (no es una CA)
    subject_entidad = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"ES"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Sistema de Gestión de Citas e Informes Médicos"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"Sistema de Gestión de Citas e Informes Médicos"),
    ])

    #Fecha actual en UTC
    ahora = datetime.datetime.now(datetime.timezone.utc)

    #Construcción del certificado X.509 firmado por AC2
    cert_entidad = (
        x509.CertificateBuilder()
        .subject_name(subject_entidad)  #Dueño del certificado (la entidad firmante)
        .issuer_name(ca_cert.subject)  #Emisor del certificado = AC2
        .public_key(entidad_public_key)  #Clave pública de la entidad firmante
        .serial_number(x509.random_serial_number())  #Num serie aleatorio
        .not_valid_before(ahora)     #Inicio de validez
        .not_valid_after(ahora + datetime.timedelta(days=VALIDITY_DAYS))  #Fin validez
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),  #Entidad final, NO es una CA
            critical=True,  #Obligatoria comprobación
        )
        .sign(ca_private_key, hashes.SHA256())  #Firma el hash generado del contenido del certificado con la clave privada de AC2
    )

    #Guardar certificado en un archivo
    guardar_certificado(cert_entidad, RUTA_ENTIDAD_CERT)
    return entidad_private_key, entidad_public_key, cert_entidad

#Genera AC1, AC2, Entidad firmante
def generar_pki_completa():

    #Genera AC raíz
    private_key_ac1, cert_ac1 = generar_ac_raiz()

    #Genera AC subordinada (firmada por AC1)
    private_key_ac2, cert_ac2 = generar_ac_subordinada(private_key_ac1, cert_ac1)

    #Genera certificado de la entidad firmante (firmada por AC2)
    private_key_entidad, public_key_entidad, cert_entidad = generar_certificado_entidad(private_key_ac2, cert_ac2)

    print("\n--- PKI Generada con Éxito ---\n")
    print("Cadena de Confianza:\n")
    print(f"1. AC1 (Raíz): {cert_ac1.subject.rfc4514_string()}")
    print(f"2. AC2 (Subordinada): {cert_ac2.subject.rfc4514_string()}")
    print(f"3. Entidad Firmante: {cert_entidad.subject.rfc4514_string()}")

    return
