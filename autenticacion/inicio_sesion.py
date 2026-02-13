#Inicio de sesión de usuarios registrados

from utilidades.gestion_hash_salt import verificar_hash_y_salt
from utilidades.gestion_json import cargar_json
from utilidades.sms import enviar_sms, verificar_sms

ARCHIVO_USUARIOS = "servidor/usuarios.json"

#Función para iniciar sesión
def iniciar_sesion(dni, contrasena, telefono):

    #Carga los usuarios registrados
    usuarios = cargar_json(ARCHIVO_USUARIOS)
    usuario = None
    for u in usuarios:
        if  verificar_hash_y_salt(dni, u["salt"], u["dni_hash_salt"]):
            usuario = u
            break
    #Si no existe el DNI, se detiene la ejecución
    if not usuario:
        print("No existe ningún usuario con ese DNI")
        return False

    #Control de intentos de contraseña
    max_intentos= 3
    intentos = 1

    #Mientras el hash no coincida y no superemos el límite de intentos
    while not verificar_hash_y_salt(contrasena, usuario["salt"], usuario["password_hash_salt"]):
        print(f"\nContraseña incorrecta (intento {intentos}/{max_intentos})")

        #Comprobar el número de intentos de contraseña
        #Si se superan los tres intentos se detiene la ejecución
        if intentos >= max_intentos:
            print("Has superado el número máximo de intentos")
            return False

        intentos += 1
        contrasena = input("Vuelve a introducir la contraseña: ").strip()

    # Control de intentos de telefono
    max_intentos = 3
    intentos = 1

    # Mientras el hash no coincida y no superemos el límite de intentos
    while not verificar_hash_y_salt(telefono, usuario["salt"], usuario["telefono_hash_salt"]):
        print(f"\nTeléfono incorrecto (intento {intentos}/{max_intentos})")

        # Comprobar el número de intentos de telefono
        # Si se superan los tres intentos se detiene la ejecución
        if intentos >= max_intentos:
            print("Has superado el número máximo de intentos")
            return False

        intentos += 1
        telefono = input("Vuelve a introducir el teléfono: ").strip()


    #Una vez acertada la contraseña se envía SMS al teléfono (simulado)
    print("\nContraseña y teléfono verificados con SHA-512+salt. Enviando código de verificación...")
    codigo = enviar_sms(telefono)

    #Se pide al usuario que introduzca el código recibido
    if verificar_sms(telefono, codigo):
        print(f"Acceso concedido al usuario con DNI {dni}")
        return True
    else:
        print("Código incorrecto. Acceso denegado")

    return False
