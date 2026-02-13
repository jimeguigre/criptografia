#Generación y verificación de SMS

import random

#Función que envía SMS
def enviar_sms(telefono):
    #Simula un código de verificación aleatoria
    codigo = str(random.randint(100000, 999999))
    print(f"(Simulación) Código para {telefono}: {codigo}")
    return codigo

#Función que verifica SMS envíado
def verificar_sms(telefono, codigo_enviado):
    #Comprueba si el SMS introducido es igual al generado
    introducido = input(f"Introduce el código recibido por SMS ({telefono}): ").strip()
    return introducido == codigo_enviado
