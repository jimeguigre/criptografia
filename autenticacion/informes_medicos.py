#Generación y lectura de informes médicos

import os
import json
import hashlib

from utilidades.gestion_asimetrico_simetrico import (
    generar_par_claves_rsa,
    cifrar_clave_privada_con_password,
    descifrar_clave_privada_con_password,
    cifrar_informe_con_rsa,
    descifrar_informe_con_rsa,
    b64e, b64d
)
from utilidades.generador_informes import generar_informe_medico
from utilidades.gestion_json import cargar_json, guardar_json

from utilidades.firma_digital import (
    firmar_informe,
    verificar_firma_y_cadena
)

ARCHIVO_INFORMES = os.path.join("servidor", "informes_medicos.json")


def generar_y_ver_informe(dni: str, contrasena_usuario: str):
    """
    1) Genera informe médico
    2) Firma el informe con la entidad firmante (RSA-PSS + SHA256)
    3) Genera par RSA (único por usuario) para confidencialidad del informe
    4) Protege la clave privada RSA con la contraseña del usuario (PBKDF2 + AES-CFB)
    5) Genera informe y lo cifra con la clave pública RSA
    6) Lo guarda en el JSON
    7) Se recarga y descifra para verificar y verifica firma + cadena de certificación
    """

    #Limpiar informes previos del mismo usuario
    informes = cargar_json(ARCHIVO_INFORMES)
    dni_hash = hashlib.sha512(dni.encode("utf-8")).hexdigest()
    informes = [i for i in informes if i.get("dni_hash") != dni_hash]

    #Generar informe médico
    informe_dic = generar_informe_medico(dni)
    #Pasa el diccionario a JSON
    informe_json = json.dumps(informe_dic, sort_keys=True)

    #FIRMA DIGITAL (RSA-2048-PSS)
    datos_firma = firmar_informe(informe_dic)
    firma = datos_firma["firma"]
    cert_entidad_pem = datos_firma["cert_entidad"]
    cert_ac2_pem = datos_firma["cert_ac2"]
    cert_ac1_pem = datos_firma["cert_ac1"]

    #CIFRADO HÍBRIDO (RSA-2048 (OAEP-SHA256) + AES-256-CFB (PBKDF2-HMAC-SHA256))
    #Claves RSA-2048 pública y privada
    clave_privada_rsa, clave_publica_rsa = generar_par_claves_rsa()

    #Proteger la clave privada con la contraseña del usuario (PBKDF2 + AES-CFB)
    clave_privada_cifrada, salt, iv = cifrar_clave_privada_con_password(clave_privada_rsa,contrasena_usuario)

    #Cifrar informe con RSA clave pública
    informe_cifrado = cifrar_informe_con_rsa(informe_json, clave_publica_rsa)

    #Entrada JSON
    entrada = {
        "dni_hash": dni_hash,
        "informe_cifrado": b64e(informe_cifrado),
        "clave_privada_cifrada": b64e(clave_privada_cifrada),
        "salt": b64e(salt),
        "iv": b64e(iv),

        # Firma digital y cadena de certificados
        "firma": b64e(firma),
        "cert_entidad": cert_entidad_pem.decode("utf-8"),
        "cert_ac2": cert_ac2_pem.decode("utf-8"),
        "cert_ac1": cert_ac1_pem.decode("utf-8"),
    }

    informes.append(entrada)
    # Guardar en JSON
    guardar_json(ARCHIVO_INFORMES, informes)

    #Descifrado con la misma contraseña + verificación firma + cadena de certificación

    texto = ver_informe(dni, contrasena_usuario)
    if texto:
        print(texto)
        print("\nVerificación correcta: "
              "RSA-2048 (OAEP-SHA256) + AES-256-CFB (PBKDF2-HMAC-SHA256)"
              " + Firma RSA-2048-PSS (SHA256) + Verificación cadena de certificación\n")

#Descifra y devuelve el informe asociado al usuario. Verifica la firma digital del informe y cadena de certificación
def ver_informe(dni: str, contrasena_usuario: str):

    #Cargar el JSON
    informes = cargar_json(ARCHIVO_INFORMES)
    dni_comp = hashlib.sha512(dni.encode("utf-8")).hexdigest()

    #Buscar informe de usuario
    entrada = next((i for i in informes if i.get("dni_hash") == dni_comp), None)
    if not entrada:
        print("No existe informe para este usuario")
        return None

    try:
        #Recuperar datos del JSON
        informe_cifrado = b64d(entrada["informe_cifrado"])
        clave_privada_cifrada = b64d(entrada["clave_privada_cifrada"])
        salt = b64d(entrada["salt"])
        iv = b64d(entrada["iv"])

        firma = b64d(entrada["firma"])
        cert_entidad_pem = entrada["cert_entidad"].encode("utf-8")
        cert_ac2_pem = entrada["cert_ac2"].encode("utf-8")
        cert_ac1_pem = entrada["cert_ac1"].encode("utf-8")

        #Recuperar clave privada RSA con la contraseña del usuario
        clave_privada_rsa = descifrar_clave_privada_con_password(contrasena_usuario, salt, iv, clave_privada_cifrada)

        #Descifrar informe con RSA con la clave PRIVADA
        informe_json = descifrar_informe_con_rsa(informe_cifrado, clave_privada_rsa)

        #Se vuelve al diccionario
        informe_dic = json.loads(informe_json)

        #Verificar firma + cadena de certificados
        ok = verificar_firma_y_cadena(
            informe_dic,
            firma,
            cert_entidad_pem,
            cert_ac2_pem,
            cert_ac1_pem
        )
        if not ok:
            raise ValueError("Firma inválida o cadena de certificados no válida")

        #Construir texto legible para mostrarlo por pantalla
        dni_paciente = informe_dic["dni_paciente"]
        fecha = informe_dic["fecha_emision"]
        diagnostico = informe_dic["diagnóstico"]
        estado = informe_dic["estado_general"]

        informe_texto = (
            f"\nInforme médico del paciente {dni_paciente} ({fecha}):\n"
            f"  - Diagnóstico: {diagnostico}\n"
            f"  - Estado general: {estado}."
        )

        return informe_texto
    except Exception:
        print("\nError al verificar informe (contraseña equivocada, informe alterado, firma incorrecta o cadena de certificación)\n")
        return None
