#Registro de nuevos usuarios

from utilidades.gestion_hash_salt import generar_hash_y_salt, verificar_hash_y_salt
from utilidades.gestion_json import cargar_json, guardar_json

ARCHIVO_USUARIOS = "servidor/usuarios.json"

#Función que registra un usuario validando sus datos
def registrar_usuario(dni, contrasena, telefono):
    #Carga usuarios actuales
    usuarios = cargar_json(ARCHIVO_USUARIOS)

    #Evita duplicados de DNI
    if any((verificar_hash_y_salt(dni, u["salt"], u["dni_hash_salt"]) for u in usuarios)):
        print("Este DNI ya está registrado")
        return

    #Evita duplicados de teléfono
    if any((verificar_hash_y_salt(telefono, u["salt"], u["telefono_hash_salt"]) for u in usuarios)):
        print("Este número de teléfono ya está registrado")
        return

    #Genera hash y salt
    salt, hash_dni, hash_contrasena, hash_telefono = generar_hash_y_salt(dni, contrasena, telefono)

    #Guarda datos en el archivo de usuarios
    usuarios.append({
        "salt": salt,
        "dni_hash_salt": hash_dni,
        "password_hash_salt": hash_contrasena,
        "telefono_hash_salt": hash_telefono
    })
    guardar_json(ARCHIVO_USUARIOS, usuarios)
    print(f"\nUsuario con DNI {dni} registrado correctamente con algoritmo SHA-512+salt")
