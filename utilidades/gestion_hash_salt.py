#Generación de hash con salt y verificación de todos los campos

import hashlib, os

#Genera hash de los campos concatenando salt
def generar_hash_y_salt(dni:str, contrasena: str, telefono:str):

    #Genera un salt de 16 bytes aleatorios
    salt = os.urandom(16)

    #Calcula el hash SHA-512 con salt + dni/contraseña/telefono(en bytes), y lo pasa a hexadecimal
    hash_obj = hashlib.sha512(salt + dni.encode("utf-8")).hexdigest()
    hash_obj1 = hashlib.sha512(salt + contrasena.encode("utf-8")).hexdigest()
    hash_obj2 = hashlib.sha512(salt + telefono.encode("utf-8")).hexdigest()

    #Se devuelve el salt en hexadecimal junto al hash
    return salt.hex(), hash_obj, hash_obj1, hash_obj2

#Verifica el campo comparando el hash generado con el hash guardado
def verificar_hash_y_salt(campo: str, salt_hex: str, hash_guardado: str):

    #Se convierte a bytes
    salt_bytes = bytes.fromhex(salt_hex)

    #Se calcula de nuevo el hash
    nuevo_hash = hashlib.sha512(salt_bytes + campo.encode("utf-8")).hexdigest()

    #Comparación de hash generado con hash guardado
    return nuevo_hash == hash_guardado