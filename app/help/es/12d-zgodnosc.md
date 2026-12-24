# Cumplimiento NIS2 y DORA
<!-- grupa: Datos y vistas | opis: Servicios, incidentes con plazos de notificación, registro de riesgos, planes de corrección y revisión de cumplimiento con pruebas. -->

SIEMDB **ayuda a cumplir** los requisitos de NIS2 (Directiva 2022/2555 y ley nacional) y DORA (Reglamento 2022/2554). Lleva los registros, sugiere, vigila los plazos y reúne pruebas. No envía nada a las autoridades ni sustituye la evaluación jurídica: las decisiones y los envíos los hace una persona.

## Por dónde empezar

1. **Cumplimiento → Ajustes de cumplimiento** (administrador): elija si la entidad está sujeta a NIS2, a DORA o a ninguna. Indique el nombre de la entidad, la persona de contacto y el destinatario de las notificaciones. Elija la notificación de incidentes y el proyecto para las tareas de los planes de corrección.
2. **Cumplimiento → Servicios**: describa los servicios que presta (p. ej. correo, sistema de pagos) con criticidad, propietario, RTO y RPO. Añádales dispositivos, aplicaciones, licencias, proyectos y empresas.
3. **Registro de riesgos** y **Revisión de cumplimiento**, descritos más abajo.

## Servicios

Un servicio une elementos del inventario en un todo. El fallo de cualquier elemento significa que el servicio está afectado. La criticidad («crítica», «importante», «estándar») cuenta al clasificar un incidente: DORA considera grave un incidente solo si afectó a servicios críticos o importantes. La ficha de cada dispositivo tiene la pestaña **Servicios**.

## Incidentes

Los incidentes del [SIEM](help:siem) se crean solos. **Incidentes → Añadir incidente** sirve para un evento comunicado por personas o por un proveedor, o detectado fuera del SIEM. El campo «Detectado» es importante: desde ese momento corren los plazos.

La ficha del incidente tiene estas pestañas:

- **Clasificación.** Preguntas del art. 23.3 NIS2 o del Reglamento 2024/1772 (DORA). Junto a las preguntas hay sugerencias a partir de los datos del sistema, pero nada se marca solo. Una persona confirma el resultado y puede considerar conscientemente el incidente significativo o no pese a los criterios.
- **Notificaciones.** Para un incidente significativo: etapas con plazos (NIS2: alerta temprana 24 h, notificación 72 h, informe final en un mes; DORA: notificación inicial 4 h tras la clasificación y como máximo 24 h tras la detección, informe intermedio 72 h, informe final en un mes). Cada etapa tiene texto listo para copiar. Tras enviarla, indique la fecha y el número asignado por la autoridad.
- **Plan de corrección**, descrito más abajo.
- **Causa y lecciones.** Pasan al informe final. La primera versión puede escribirla el asistente de IA (prefijo «Análisis de IA:», ver la ayuda del asistente de IA).

Los estados «mitigado» y «riesgo aceptado» requieren una nota: qué se hizo o por qué el riesgo es aceptable. Antes de un plazo llega un recordatorio (la notificación de los ajustes de cumplimiento, la notificación de la empresa afectada y la persona responsable del incidente). En la barra superior aparece un icono de bandera.

> Fines de semana y festivos: NIS2 no los excluye. DORA permite a algunas entidades trasladar el plazo al mediodía del siguiente día hábil; lo controla una opción de los ajustes de cumplimiento.

## Registro de riesgos

Un riesgo tiene una amenaza, activos en riesgo, probabilidad e impacto en una escala de 1 a 5, un propietario, una decisión y una fecha de revisión. La puntuación es probabilidad × impacto: 1–4 bajo, 5–9 medio, 10–14 alto, 15–25 crítico.

| Decisión | Significado |
|---|---|
| mitigación | acciones correctivas y después evaluación residual |
| aceptación | requiere justificación y fecha de la próxima revisión |
| transferencia | seguro o proveedor |
| evitación | abandonar la actividad |

La página **Matriz y propuestas de riesgos** muestra una matriz 5×5 (antes y después de las medidas) y propuestas a partir de los datos del sistema: vulnerabilidades CVE, fin de soporte, ajustes de red peligrosos, licencias que vencen, servicios sin RTO / RPO o sin propietario, cuentas sin 2FA. La propuesta se añade al registro o se marca «No aplica» con una justificación; ambas opciones quedan como prueba.

## Plan de corrección

Un incidente, un riesgo y un punto de la revisión de cumplimiento tienen la pestaña **Plan de corrección**. El sistema elige una plantilla de pasos según el tipo de incidente o el origen del riesgo, y las personas a partir de las relaciones: responsable, propietario del servicio, responsable del dispositivo, contacto del proveedor. Un campo sin persona queda vacío para que elija.

El borrador es una tabla y un diagrama de Gantt: mueva barras, cambie fechas, añada y elimine pasos. Los pasos dependientes se desplazan solos. Una barra roja termina después del plazo del informe final. **Aceptar el plan y crear las tareas** crea tareas en el proyecto elegido, con dependencias y dispositivos.

Si el [asistente de IA](help:ai) está configurado, el botón **Proponer con IA** pide a la IA su propio plan. La IA recibe el tipo de evento, la descripción y los roles (no los nombres), y las direcciones IP se enmascaran. El resultado aparece como plantilla «Propuesta de la IA» para corregir antes de aceptar.

El administrador cambia los pasos de las plantillas en **Ajustes → Diccionarios → Plantillas de planes de corrección**. «Restaurar predeterminado» vuelve a los pasos integrados.

## Revisión de cumplimiento

**Cumplimiento → Revisión de cumplimiento** es una lista de puntos: NIS2 art. 20, art. 21.2.a–j y art. 23, o los pilares de DORA (art. 5–16, 17–23, 24–27, 28–30, 45). En cada punto:

- **Pruebas del sistema**: hechos actuales, p. ej. riesgos abiertos, revisiones vencidas, incidentes sin clasificar, notificaciones tardías, servicios sin RTO, la última copia, vulnerabilidades, cuentas sin 2FA. El icono muestra el peor de ellos.
- **Evaluación**: cumple, parcialmente, no cumple, no aplica. Las tres últimas requieren justificación.
- **Documentos**: políticas y procedimientos de Documentación.
- **Historial de evaluaciones**: quién evaluó qué y cuándo.
- **Plan de corrección**: para una brecha, con la plantilla «Brecha en la revisión de cumplimiento».

El botón **Imprimir / PDF** abre una versión para imprimir (guárdela como PDF en el diálogo de impresión del navegador); **CSV** descarga una tabla para el auditor.

## Dashboard y Monitor

La tarjeta «Cumplimiento NIS2 / DORA: pendiente» del Dashboard y un mosaico del Monitor muestran notificaciones tardías, plazos próximos, revisiones de riesgos vencidas y riesgos críticos sin decisión. Las revisiones vencidas también tienen un icono en la barra superior.
