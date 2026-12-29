# Asistente de IA
<!-- grupa: Datos y vistas | opis: Conclusiones, amenazas y un plan de corrección de una IA externa (Claude) a partir de los datos del portal, y una conversación sobre ellos. -->

## Qué hace

El menú **Asistente de IA** (debajo de Incidentes) envía una instantánea de los datos del portal a la API de Claude de Anthropic. Por defecto, **Actualizar sugerencias** da **recomendaciones prioritarias** breves: los 3–7 asuntos más importantes, cada uno con qué hacer, la consecuencia si no se hace, qué amenazas elimina y la ruta de la amenaza (desde el elemento expuesto o averiado hasta lo que resultaría afectado).

Con **Informe detallado** marcado (junto al botón), el resultado es completo —más lento y más caro— y muestra:

- **Resumen**: el estado general y los hallazgos más importantes, cada uno marcado como «hecho de los datos» o «suposición»;
- **Plan de corrección**: pasos en orden, con dependencias («tras el paso 2»), esfuerzo y riesgo si se omite;
- **Prioridades de CVE**: vulnerabilidades ordenadas por exposición, zona, relaciones y si se explotan activamente (lista KEV), no solo por la puntuación CVSS; cada una con una solución alternativa si el parche debe esperar;
- **Cambios y tareas**: el riesgo de los trabajos planificados, p. ej. «no actualice esto hasta que desaparezca el incidente»;
- **Alcance y rutas de ataque**: qué deja de funcionar con un incidente y cómo un atacante podría moverse entre elementos;
- **Diagrama de dependencias**: un diagrama de los elementos relevantes para las amenazas actuales;
- **Calidad de datos y ruido**: lagunas en el inventario (hosts sin descripción, escaneos fallidos) y avisos recurrentes que conviene silenciar.

El asistente **solo aconseja**: no cambia nada en el portal ni en los dispositivos. Los enlaces de los resultados llevan a elementos, incidentes, tareas y descripciones de CVE. Compruebe las conclusiones del modelo antes de actuar.

## Actualización y conversación

El botón **Actualizar sugerencias** (arriba a la derecha) recoge los datos actuales y solicita un análisis nuevo. Suele tardar 1–3 minutos; la página se actualiza sola. Se ejecuta un análisis a la vez. Los análisis anteriores se eligen en la lista junto al botón.

Debajo del resultado está **Conversación sobre este análisis**. La IA ve los mismos datos y sus propias conclusiones, así que puede pedir detalles o añadir lo que no sabe (p. ej., «este router está detrás de un cortafuegos»). La conversación solo es visible para quien la mantiene. No escriba contraseñas ni claves.

## Qué se envía a la API

La instantánea incluye: dispositivos (estado, sistema, direcciones, zonas, uso, quién escanea), vulnerabilidades con alarmas, incidentes abiertos y cerrados en los últimos 90 días, alarmas, caídas de los últimos 30 días, ajustes peligrosos de dispositivos de red, cambios de los últimos 30 días, tareas, proyectos con su criticidad, otros elementos del inventario, relaciones y lagunas en los datos. **No se envían**: contraseñas, claves, credenciales de escaneo ni datos de contacto de personas.

**Decisiones sobre CVE**: las vulnerabilidades marcadas en el portal como «No afecta a este dispositivo», «Mitigada de otra forma» o «Riesgo aceptado» llegan a la IA como decisión del equipo. La IA no las vuelve a señalar ni pide parchearlas, salvo que los datos muestren un hecho nuevo que contradiga la decisión (y entonces lo indica).

La opción **Ocultar direcciones IP** sustituye las direcciones por marcadores IP-1, IP-2…; el portal las restituye al mostrarlas. Los nombres de los dispositivos se mantienen.


## Causas de los incidentes

En la ficha del incidente, en la pestaña **Causa y lecciones**, el botón **Analizar la causa (IA)** envía a la API la cadena de eventos: los datos del incidente y su último evento, el elemento del inventario, los registros del SIEM del mismo host o de la misma dirección de origen (desde media hora antes del primer evento hasta 10 minutos después del último, hasta 150 entradas), los incidentes anteriores de este elemento de los últimos 90 días con sus lecciones y el conocimiento adicional de los ajustes. La IA rellena tres campos: causa raíz, acciones aplicadas y en curso, y lecciones. Cada uno empieza por **«Análisis de IA:»** para que se vea que es un borrador que una persona debe revisar.

La misma petición prepara un **plan de corrección**: pasos con descripción, duración, rol de la persona y dependencias («Tras los pasos»: un paso empieza solo cuando terminan los indicados; los pasos independientes van en paralelo). El plan aparece en la pestaña **Plan de corrección** como borrador «Propuesta de la IA». Puede corregirlo (en la tabla o arrastrando las barras del gráfico); las tareas del proyecto se crean solo al pulsar **Aceptar el plan y crear las tareas**. Si ya hay un plan aceptado, la IA no propone otro.

La IA solo escribe en campos vacíos y en los que ella misma rellenó antes. Si tras revisarlo quita el prefijo «Análisis de IA:» o escribe su propio texto, el campo es suyo y la IA ya no lo cambiará. Un nuevo análisis solo actualiza los campos de la IA.

El análisis solo empieza con un botón: nunca se ejecuta solo en segundo plano. Los botones de IA (**Analizar la causa (IA)**, **Proponer con IA**, **Actualizar sugerencias**, **Crear esquema** en el editor de automatizaciones) funcionan cuando hay una clave API en Ajustes; sin clave aparecen en gris y una información emergente indica que no hay ninguna clave API de IA conectada. Cada análisis es una consulta aparte a la API; su coste se ve en la pestaña. La ocultación de direcciones IP funciona igual que en el análisis.

## Ajustes

`Ajustes → General → Asistente de IA` (solo administrador):

| Campo | Significado |
|---|---|
| Proveedor de IA | Claude (Anthropic), ChatGPT (OpenAI) o DeepSeek; el portal usa uno a la vez, las claves de los demás quedan guardadas |
| Avisar por correo / SMS | direcciones y números de quienes reciben un mensaje cuando la IA deja de funcionar: cuenta de la API sin saldo, clave rechazada o límite de solicitudes; un mensaje por motivo cada 6 horas |
| Clave de API | una clave de la consola de Anthropic (platform.claude.com → API keys), empieza por `sk-ant-`; se guarda cifrada en la base de datos, campo vacío = sin cambios |
| Modelo | Claude Opus 5.5 (recomendado), Sonnet 5.5, Haiku 5.5 o Fable 5.2; al lado, el precio por millón de tokens |
| Profundidad del análisis | de baja (rápida, barata) a máxima (lenta, cara); se recomienda alta |
| Ocultar direcciones IP | véase arriba |
| Conocimiento adicional para la IA | información permanente: sistemas críticos, ventanas de mantenimiento, historial de averías, qué no debe reiniciarse en horario laboral |

El botón **Guardar y probar la conexión** comprueba la clave en la API. Un análisis suele ocupar varias decenas de miles de tokens de entrada; el coste de cada análisis y respuesta se muestra junto al resultado. El proveedor lo cobra a la cuenta a la que pertenece la clave.

**ChatGPT y DeepSeek.** Escriba la clave del proveedor y pulse **Guardar y probar la conexión**: el portal descarga la lista de modelos, de la que elige uno. Copie los precios de entrada y salida por millón de tokens de la lista de precios del proveedor, porque con ellos el portal calcula el coste en el informe de uso de IA. El proveedor elegido lo atiende todo: el Asistente, el análisis de incidentes, los pasos de IA en Automatización y las sugerencias en informes. Los datos van a la empresa cuya clave utiliza: Anthropic y OpenAI los procesan en EE. UU., DeepSeek en China. Los resultados de distintos modelos difieren en calidad, así que tras cambiar de proveedor compruebe las automatizaciones con pasos de IA.

El menú **Asistente de IA** debe activarse manualmente en los perfiles de permisos (por defecto solo lo ve el administrador).
