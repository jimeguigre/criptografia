#Genera citas médicas simuladas.

import random
from datetime import datetime, timedelta

#Listas de doctores, especialidades y motivos
DOCTORES = [
    "Dr. López", "Dra. Martínez", "Dr. García", "Dra. Pérez",
    "Dr. Sánchez", "Dra. Rodríguez", "Dr. Alonso", "Dra. Gómez"
]

MOTIVOS = [
    "Revisión rutinaria", "Control de medicación", "Análisis de sangre",
    "Dolor muscular", "Chequeo anual", "Consulta de resultados",
    "Dolor abdominal", "Seguimiento postoperatorio"
]

#Genera n citas aleatorias para cada usuario
def generar_citas_medicas(dni: str, n:int):

    citas = []
    fecha_base = datetime.now()

    for _ in range(n):

        #Eligir aleatoriamente
        doctor = random.choice(DOCTORES)
        motivo = random.choice(MOTIVOS)

        #Fecha aleatoria entre 1 y 30 días desde hoy
        fecha = fecha_base + timedelta(days=random.randint(1, 30))
        #Hora aleatoria entre 8:00 y 17:45
        hora = f"{random.randint(8, 17)}:{random.choice(['00', '15', '30', '45'])}"

        cita = (
            f"Cita médica para el paciente {dni}:\n"
            f"  - Médico/a: {doctor}\n"
            f"  - Fecha: {fecha.strftime('%d/%m/%Y')} a las {hora}\n"
            f"  - Motivo: {motivo}"
        )
        citas.append(cita)

    #Devuelve el listado de citas
    return citas
