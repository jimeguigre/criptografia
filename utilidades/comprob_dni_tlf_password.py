# Validación de DNI y teléfono

import re

# Tabla oficial de letras para calcular la letra del DNI
TABLA_DNI = "TRWAGMYFPDXBNJZSQVHLCKE"

#Función que valida el DNI
def validar_dni(dni: str):

    #Comprueba que sea str
    if not isinstance(dni, str):
        return False
    #Se eliminan espacios y se pasa a mayúsculas
    dni = dni.strip().upper()

    #Comprobar que tenga el formato correcto y la letra indicada
    m = re.fullmatch(r"(\d{8})([A-Z])", dni)
    if m:
        numero = int(m.group(1))
        letra = m.group(2)
        letra_correcta = TABLA_DNI[numero % 23]
        return letra == letra_correcta

    #Si el DNI no es válido devuelve False
    return False

#Función que valida el teléfono
def validar_telefono(telefono: str):

    # Comprueba que sea str
    if not isinstance(telefono, str):
        return False

    #Se elimina espacios
    telefono = telefono.strip()

    #Comprueba que tiene el formato correcto
    return bool(re.fullmatch(r"\+34\d{9}", telefono))

#Función que comprueba que la contraseña sea robusta
def validar_contrasena_fuerte(contrasena: str):

    #Tiene que tener una longitud mayor o igual a ocho
    if len(contrasena) < 8:
        return False

    #Tiene que tener mayúscula, minúscula, número y símbolo
    tiene_mayuscula = re.search(r"[A-Z]", contrasena)
    tiene_minuscula = re.search(r"[a-z]", contrasena)
    tiene_numero = re.search(r"\d", contrasena)
    tiene_simbolo = re.search(r"[!@#$%^&*(),.?\":{}|<>]", contrasena)

    return all([tiene_mayuscula, tiene_minuscula, tiene_numero, tiene_simbolo])
