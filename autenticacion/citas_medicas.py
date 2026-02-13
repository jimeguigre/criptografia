#Mostrar citas de usuario
import hashlib
import random
from utilidades.gestion_aes_gcm import generar_clave_aes, cifrar_mensaje_aesgcm, descifrar_mensaje_aesgcm
from utilidades.generador_citas import generar_citas_medicas
from utilidades.gestion_json import guardar_json, cargar_json

#Archivo donde se guardan las citas cifradas
ARCHIVO_CITAS = "servidor/citas_medicas.json"

def mostrar_citas_autenticadas(dni: str):

    print(f"\n===Citas médicas de {dni} ===")

    #Cargar todas las citas existentes
    todas=cargar_json(ARCHIVO_CITAS)


    #Quitar las citas antiguas del usuario
    dni_hash = hashlib.sha512(dni.encode("utf-8")).hexdigest()
    todas = [e for e in todas if e.get("dni_hash") != dni_hash]

    #Generar citas nuevas
    clave = generar_clave_aes()
    num_citas = random.randint(3, 5)
    citas = generar_citas_medicas(dni, num_citas)

    #Para cada cita creada se cifra
    nuevas = []
    for cita in citas:
        nonce, cifrado = cifrar_mensaje_aesgcm(cita, clave)
        nuevas.append({
            "dni_hash": dni_hash,
            "nonce": nonce.hex(),
            "cita_cifrada": cifrado.hex()
        })

    #Añadir las nuevas citas al resto y guardarlas
    todas.extend(nuevas)
    guardar_json(ARCHIVO_CITAS,todas)

    #Mostrar las citas descifradas y comprueba autenticación

    # Cargar todas las citas del archivo
    citas = cargar_json(ARCHIVO_CITAS)
    # Calcular hash del DNI
    dni_hash = hashlib.sha512(dni.encode("utf-8")).hexdigest()

    # Filtrar citas del usuario
    citas_usuario = [c for c in citas if c.get("dni_hash") == dni_hash]
    if not citas_usuario:
        print("No existen citas para este usuario.")
        return

    print(f"\n {len(citas_usuario)} citas para {dni}\n")

    # Descifrar cada cita
    for i, cita in enumerate(citas_usuario, start=1):
        nonce = bytes.fromhex(cita["nonce"])
        cifrado = bytes.fromhex(cita["cita_cifrada"])
        texto = descifrar_mensaje_aesgcm(nonce, cifrado, clave)
        print(f"[{i}] {texto}")
        print("\nAES-GCM (128 bits): Autenticación de mensaje verificada correctamente\n")

