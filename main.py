#Menú principal
from autenticacion.citas_medicas import mostrar_citas_autenticadas
from utilidades.comprob_dni_tlf_password import validar_dni, validar_telefono, validar_contrasena_fuerte
from autenticacion.registro import registrar_usuario
from autenticacion.inicio_sesion import iniciar_sesion
from autenticacion.informes_medicos import generar_y_ver_informe
from utilidades.pki_instalacion import asegurar_pki_instalada

#Función menú
def menu():
    #Bucle infinito hasta que el usuario decida salir
    while True:
        print("\n=== Sistema de Gestión de Citas e Informes Médicos ===")
        #Se muestran las opciones
        print("\n1) Registrar usuario")
        print("2) Iniciar sesión")
        print("3) Salir")
        opcion = input("> ").strip()

        #La opción 1 es registro de usuario
        if opcion == "1":
            print("\n--- Registro de usuario ---")

            #Si se introduce q en cualquier campo se puede salir
            print("\nPuedes introducir q en cualquier campo para salir\n")

            #Se pide el DNI y se valida
            while True:
                dni = input("DNI: ").strip().upper()
                if dni.lower() == "q":
                    print("Registro cancelado")
                    break
                if validar_dni(dni):
                    break
                else:
                    print("DNI no válido. Debe tener formato correcto y letra válida")
            #Si se ha cancelado, se vuelve al menú
            if dni.lower() == "q":
                continue

            # Se pide la contraseña y se valida
            while True:
                contrasena = input(
                    "Contraseña (mín. 8 caracteres, mayúscula, minúscula, número y símbolo): ").strip()
                if contrasena.lower() == "q":
                    print("Registro cancelado")
                    break
                if not validar_contrasena_fuerte(contrasena):
                    print(
                        "Contraseña débil. Debe tener al menos 8 caracteres, una mayúscula, una minúscula, un número y un símbolo.")
                    continue
                break
            # Si se ha cancelado, se vuelve al menú
            if contrasena.lower() == "q":
                continue

            #Se pide el teléfono y se valida
            while True:
                telefono = input("Teléfono (+34...): ").strip()
                if telefono.lower() == "q":
                    print("Registro cancelado")
                    break
                if validar_telefono(telefono):
                    break
                else:
                    print("Teléfono no válido. Usa formato +34XXXXXXXXX")
            #Si se ha cancelado, se vuelve al menú
            if telefono.lower() == "q":
                continue

            #Se registra el usuario
            registrar_usuario(dni, contrasena, telefono)

        #La opción 2 es iniciar sesión
        elif opcion == "2":
            print("\n--- Inicio de sesión ---")

            #Introducir DNI, telefono y contraseña
            dni = input("DNI: ").strip().upper()
            contrasena = input("Contraseña: ").strip()
            telefono = input("Teléfono: ").strip()

            #Se inicia sesión con sus respectivas comprobaciones de que ya esté registrado
            resultado=iniciar_sesion(dni, contrasena, telefono)

            #Se pasa al siguiente menú del usuario
            if resultado:
                menu_post_login(dni, contrasena)

        #La opción 3 es salir de la aplicación
        elif opcion == "3":
            print("Saliendo de la aplicación de citas médicas...")
            break

        #Cualquier otra opción vuelve al menú
        else:
            print("Opción no válida")

#Menú del usuario tras haberse registrado e iniciado sesión correctamente
def menu_post_login(dni, contrasena):

    while True:
        print(f"\n--- MENÚ DE SESIÓN {dni}---")
        print("1) Ver mis informes ")
        print("2) Ver mis citas")
        print("3) Cerrar sesión")
        opcion = input("> ").strip()

        if opcion == "1":
            generar_y_ver_informe(dni, contrasena)

        elif opcion == "2":
            mostrar_citas_autenticadas(dni)

        elif opcion == "3":
            print("Cerrando sesión...")
            break

        else:
            print("Opción no válida")

if __name__ == "__main__":
    #Antes de arrancar la app, asegura que la PKI está creada
    asegurar_pki_instalada()
    #Se llama al menú
    menu()
