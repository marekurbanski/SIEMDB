# Informes

<!-- grupa: Datos y vistas | opis: Informes de incidentes y ataques, vulnerabilidades, sistema, tareas y uso de IA: elección de periodo, secciones y filtros, sugerencias, PDF y CSV, informes guardados, envío desde Automatización y API. -->

El menú **Informes** reúne los datos del portal en un documento para el periodo elegido.

| Informe | Qué muestra |
|---|---|
| **Informe de incidentes** | evolución en el tiempo, incidentes importantes, mitigaciones (qué detuvo el ataque y a los cuántos segundos), soluciones (causas, lecciones, tareas), sugerencias, incidentes abiertos, direcciones atacantes, dispositivos atacados |
| **Informe de vulnerabilidades** | graves y usadas en ataques, qué actualizar, dispositivos, nuevas y tratadas en el periodo, sistemas sin soporte |
| **Informe del sistema** | estado de los dispositivos, interrupciones, alarmas, ocupación de discos y recursos, errores de escaneo, agentes en silencio, automatizaciones, carga del portal |
| **Informe de tareas** | vencidas, próximas a vencer, terminadas y añadidas en el periodo, por persona y proyecto, tareas de incidentes y vulnerabilidades |
| **Informe de uso de IA** | coste y tokens por módulo, tarea, modelo y persona, consultas más caras y fallidas, previsión a 30 días |

## Ataques de los últimos 2–3 días

1. Abra `Informes → Informe de incidentes` y elija en la lista **Ataques de los últimos días**.
2. Pulse **2 días** o **3 días**.
3. Descargue el **PDF** o el **CSV**.

El informe omite los incidentes sin dirección del atacante. Las repeticiones del mismo ataque son una sola entrada con su número, p. ej. «(×5)».

La sección **Mapa de ataques** muestra en un mapa del mundo un punto que late por cada país del que llegaron ataques; cuantos más incidentes, mayor el punto, y al señalarlo se ven el número de direcciones y de coincidencias. Bajo el mapa hay una tabla de países (también va al PDF y al CSV). El país procede del registro público de asignaciones de direcciones IP, que el portal descarga solo una vez por semana: las direcciones de los atacantes no se envían a ningún sitio. Es el país de registro de la asignación, así que un servidor en la nube puede estar en otro lugar. Los países con ataques están coloreados y las fronteras son más claras; el portal guarda los contornos de los países localmente. En el PDF el informe empieza con una portada (título, periodo, quién lo generó y cuándo, resumen) y el mapa va debajo del gráfico de evolución.

## Informe propio

**Personalizar** abre las opciones: título, periodo (también un rango de fechas propio), nivel de detalle, secciones y filtros. **Guardar informe** guarda estas opciones con un nombre, no el contenido: el informe «últimos 3 días» siempre muestra los tres últimos días. Un informe puede ser privado o visible para otras personas con permiso para ese tipo de informe. Los informes guardados y predefinidos están en `Informes → Informes guardados`.

El nivel de detalle fija el número de entradas por sección y la longitud de las descripciones: breve 10, normal 30, completo hasta 500.

## Sugerencias

La sección **Sugerencias** se calcula a partir de los datos, sin IA ni costes: direcciones que vuelven a pesar del bloqueo, ataques sin reacción de la automatización, dispositivos atacados con vulnerabilidades graves, tareas sin persona, discos llenos.

El botón **Sugerencias de IA** envía el informe a la IA, que describe qué es lo más importante y qué hacer. La consulta es de pago y cuenta en el informe de uso de IA. El resultado queda en el informe, así que un PDF con sugerencias no se paga dos veces. Las direcciones IP se enmascaran igual que en el Asistente de IA.

## Envío desde Automatización

El bloque **Informe del menú Informes** (categoría Datos) crea un informe predefinido o guardado. Ejemplo de mensaje diario: **Horario** → **Informe del menú Informes** (Ataques de los últimos días, periodo `24h`) → **Correo / SMS** con el texto `{{ prev.text }}` y el adjunto `{{ prev.file }}`.

- **Periodo**: `24h`, `3d`, `today`, `yesterday`, `week`, `month`, `prev_month`; campo vacío = periodo del informe.
- **Sugerencias de IA**: como en el informe, sí o no. Si la IA no responde, el informe se crea sin sugerencias y el motivo queda en `ai_error`.
- Las cifras para condiciones están en `numbers`, p. ej. `{{ prev.numbers.important }}` en el informe de incidentes.

## API

Con un token de ámbito **automation**: `GET /api.php/v1/automation/reports` devuelve la lista y `GET /api.php/v1/automation/reports/attacks?period=3d&format=pdf` un informe terminado (en lugar de `attacks`, una clave o un número de la lista). Parámetros: `period`, `title`, `detail`, `ai`, `format` (`pdf`, `csv`, `md`, `none`). El archivo está en el campo `file.data` (base64).

## Permisos y exactitud

- Cada informe es un elemento de menú propio en el perfil de permisos, desactivado por defecto. También hace falta permiso para los datos de origen, p. ej. para Incidentes. El informe del sistema requiere acceso a todo el inventario.
- El uso de IA se registra desde la versión 4.4.0. Las consultas anteriores se reconstruyeron a partir del historial, por lo que las automatizaciones previas a esa versión no tienen nombre de tarea.
- El coste de la IA se calcula con la lista de precios de la API y puede variar ligeramente respecto a la factura.
