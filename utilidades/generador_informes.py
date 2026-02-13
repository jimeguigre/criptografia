#Genera informes médicos simulados para cada paciente
import random
from datetime import datetime

#Posibles diagnósticos
DIAGNOSTICOS = [
    "Revisión general sin incidencias.",
    "Control de tensión arterial estable.",
    "Dolor lumbar leve en observación.",
    "Recuperación completa tras intervención.",
    "Revisión anual satisfactoria.",
    "Síntomas gripales leves, tratamiento domiciliario.",
    "Control de glucosa dentro de parámetros normales.",
    "Análisis de sangre sin alteraciones relevantes."
]

def generar_informe_medico(dni: str):

    fecha = datetime.now().strftime("%d/%m/%Y")
    diagnostico = random.choice(DIAGNOSTICOS)

    informe_dic = {"dni_paciente": dni,
                   "fecha_emision": fecha,
                   "diagnóstico": diagnostico,
                   "estado_general": "estable"}

    return informe_dic
