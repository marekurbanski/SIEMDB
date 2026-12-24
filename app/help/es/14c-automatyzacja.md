# Automatización

<!-- grupa: Scripts | opis: Editor de flujos integrado: disparadores, condiciones, bucles, análisis de datos, IA, scripts RCE, correo / SMS, aprobaciones, historial de ejecuciones. -->

El menú **Automatización** une pasos en flujos: ocurre algo (un incidente nuevo, una alarma, un resultado de escaneo, un dispositivo deja de responder, termina un script RCE, una llamada API) o llega una hora programada, y las flechas llevan por los bloques siguientes. Cada bloque ve el resultado del anterior y de todos los previos.

El editor forma parte del portal (sin servicio ni inicio de sesión aparte). Acceso: los administradores siempre; otras personas, si **Automatización** está marcada en su perfil de permisos (Configuración → Perfiles de permisos).

## Páginas

- **Automatizaciones** – la lista: activar / desactivar, **Ejecutar** (inicio como manual), **Copiar**, **Historial**, **Eliminar**. Los administradores ven todas; otras personas, solo las suyas.
- **Historial de ejecuciones** – resultado, disparador, tiempo y número de pasos; **Detalles** muestran los datos del disparador y el resultado de cada paso, y **Mostrar en el editor**, el recorrido en el esquema.
- **Por aprobar** – pasos que esperan aprobación y decisiones recientes. Cuando algo espera, la barra superior muestra un icono con un número.
- **Nueva automatización** – un editor vacío.

## Editor

- **Añadir bloques**: haz clic en un bloque de la paleta de la izquierda. El bloque nuevo se coloca detrás del seleccionado (o del último añadido) y recibe al momento una flecha desde él. Los bloques también se pueden arrastrar al esquema.
- **Flechas**: arrastra desde el punto de salida (lado derecho de un bloque) hasta la entrada de otro bloque. Colores: verde – «sí» / «aprobación», rojo – «no» / «denegado», morado discontinuo – «repetir» en un bucle. Una flecha o un bloque seleccionados se quitan con la tecla **Supr** (un bloque también con su cruz).
- **Configuración del paso**: haz clic en un bloque – panel a la derecha. El botón **{{ }}** junto a un campo inserta datos del disparador, de pasos anteriores y de variables.
- **Guardar** guarda el esquema; **Guardar y probar** lo guarda y ejecuta el flujo enseguida con los datos de prueba del bloque **Manual** o **Llamada API** (los demás disparadores empiezan con datos vacíos). El resultado se ve en el esquema: marco verde – paso correcto, rojo – error, amarillo – en espera, atenuado – paso no alcanzado; el recorrido seguido se ve con flechas azules en movimiento. Un bloque seleccionado muestra su resultado.
- La lista **Ejecuciones** de la barra muestra en el esquema cualquiera de las últimas ejecuciones. Las lupas cambian el zoom y ⤢ ajusta todo el esquema a la ventana.

Una automatización tiene un disparador. Solo se puede activar una automatización con disparador.

## Bloques

**Disparadores**

- **Manual** – el botón **Ejecutar** o una prueba en el editor; campo **Datos de prueba (JSON)**.
- **Horario** – cada N minutos, a diario a una hora, en días de la semana elegidos o expresión cron (minuto hora día mes día-de-la-semana, p. ej. `0 7 * * 1-5`).
- **Incidente de seguridad** – incidente nuevo o modificado, umbral de gravedad, opcionalmente solo si contiene un texto (nombre, host, IP).
- **Alarma de un dispositivo o servidor** – alarma activada o vuelta a la normalidad, tipo de elemento.
- **Resultado del escaneo** – terminó el escaneo de un dispositivo (correcto / con error).
- **Disponibilidad del dispositivo** – comprobación rápida (ping / puerto): dejó de responder o vuelve a hacerlo.
- **Fin de script RCE** – resultado del script (correcto / con error), opcionalmente de un solo script.
- **Llamada API** – inicio desde fuera (ver abajo).

**Flujo**

- **Condición** – todas o cualquiera de las condiciones (es igual a, mayor, contiene, empieza por, patrón regex, vacío…); salidas **sí** / **no**.
- **Elegir camino** – compara un valor con una lista de casos (uno por línea); cada caso tiene su salida, la última es **otros**.
- **Bucle** – N veces, para cada elemento de una lista o mientras se cumpla una condición. La salida **repetir** lleva a los pasos del bucle: une el último de ellos con una flecha de vuelta a la entrada del bucle; tras la última repetición se usa la salida **listo**. Dentro del bucle: `{{ loop.item }}`, `{{ loop.index }}` (desde 0), `{{ loop.n }}` (desde 1). Límite: campo **Máximo de repeticiones**, como mucho 1000.
- **Pausa** – espera segundos, minutos u horas.
- **Aprobación humana** – espera una decisión en **Por aprobar**: salida **aprobación** o **denegado** (también al agotarse el tiempo).
- **Fin** – termina la ejecución como correcta o como error.

**Datos**

- **Obtener datos de SIEMDB** – incidentes, detalles de un incidente, alarmas activas, elementos del inventario, dispositivos, vulnerabilidades, resultado de una ejecución RCE.
- **Análisis de datos** – JSON, CSV, líneas, tabla de texto (p. ej. salida `print` de MikroTik), clave: valor o expresión regular con grupos con nombre. Resultado: `items` (lista) y `count`.
- **Filtrar y ordenar lista** – conserva los elementos que cumplen las condiciones (campo del elemento: `{{ item.nombre }}`), ordena y recorta.
- **Definir variables** – guarda valores como `{{ vars.nombre }}`; el campo **Aumentar una variable en 1** crea un contador.
- **Texto desde plantilla** – compone texto con datos (`{{ prev.text }}` para los pasos siguientes).
- **Informe de vulnerabilidades (PDF)** – cifras, un texto breve para el mensaje y un PDF con la lista completa.
- **Crear archivo** – PDF, TXT, CSV, JSON o Markdown a partir de texto, p. ej. para adjuntar.

**IA** (clave de Configuración → Asistente de IA; las direcciones IP de la instrucción y de los datos se enmascaran como en el Asistente)

- **IA: procesar** – instrucción y datos de pasos anteriores; resultado como texto, datos JSON (campos para los pasos siguientes, p. ej. `{{ prev.data.level }}`), código o archivo.
- **IA: elegir camino** – asigna los datos a una categoría; cada categoría tiene su salida, la última es **otros**.
- **IA: filtrar lista** – conserva los elementos que cumplen el criterio descrito (p. ej. «solo ataques reales»).

**Acciones**

- **Script RCE en un dispositivo** – un script en un elemento (opcionalmente con un conjunto de Credentials), esperando el resultado. El script puede ser fijo o indicado por un paso anterior (p. ej. IA); entonces solo de la lista **Scripts permitidos**. Las variables de la automatización sustituyen `[FLOW:nombre]` en el texto del script; cada variable tiene una regla (dirección IP, red, número, palabra, nombre de host, dirección MAC, texto corto sin caracteres del shell): un valor que no la cumple detiene el script antes de ejecutarse. Un script con `[FLOW:…]` ejecutado manualmente desde el menú RCE no se ejecuta.
- **Correo / SMS** – envío mediante una notificación de Configuración → Notificaciones (destinatarios y canal de allí), asunto y texto propios, adjuntos de pasos anteriores (p. ej. `{{ prev.file }}`; solo correo, hasta 8 MB en total).
- **Incidente: añadir / cambiar**, **Tarea en un proyecto**, **Análisis con IA del incidente**.

El código escrito por la IA nunca se ejecuta solo: sale como texto o archivo. Solo se puede ejecutar un script RCE guardado en el portal.

Cada bloque de acción tiene el campo **En caso de error**: detener la automatización o continuar (resultado del paso: `error`).

## Datos entre pasos

En los campos marcados con **{{ }}** se escriben expresiones:

- `{{ trigger.title }}` – datos del disparador, `{{ prev.output }}` – resultado del paso anterior, `{{ steps.3.items }}` – resultado del paso #3 (el número aparece en el bloque), `{{ vars.n }}` – variables, `{{ now }}`, `{{ today }}`.
- Filtros tras una barra: `{{ prev.items | count }}`, `{{ prev.items | pluck:host | join:", " }}`, `{{ trigger.source_ip | default:"-" }}`, `{{ prev.output | slice:0:2000 }}`, `{{ trigger.time | date:"Y-m-d H:i" }}`. Disponibles: json, text, upper, lower, trim, count, first, last, keys, lines, join, default, number, round, replace, date, slice, pluck. Escribe entre comillas un argumento con dos puntos o barra.
- Un campo con una sola expresión pasa el valor sin convertirlo en texto (p. ej. una lista para un bucle o un archivo para adjuntar).

## Aprobación antes de un paso

Los bloques que cambian o envían algo tienen la opción **Requerir aprobación antes de ejecutar**. Ese paso espera (hasta el número de minutos fijado) una decisión en **Por aprobar**. **Aprobar** ejecuta la acción al momento y la automatización continúa; **Rechazar** o el fin del plazo termina el paso con una negativa (con **En caso de error: continuar** – resultado `error`). Sin esta opción los pasos se ejecutan de inmediato.

## Permisos

Una automatización se ejecuta con los permisos de la persona propietaria: una persona normal no puede hacer en ella nada que no pueda hacer en el portal (p. ej. RCE requiere el permiso «gestión del inventario»). Las automatizaciones de los administradores y las creadas con el comando se ejecutan como administrador.

## Llamada desde fuera (API)

Una automatización con el disparador **Llamada API** se inicia con `POST /api.php/v1/automation/flows/{id}/run` y un token de API con el ámbito **automation** (API y tokens). El cuerpo JSON va a `{{ trigger }}`. `GET /api.php/v1/automation/flows` devuelve la lista y `GET /api.php/v1/automation/runs/{id}`, el estado de una ejecución.

## Automatizaciones de ejemplo

Un comando en el contenedor del portal crea dos ejemplos listos en la cuenta de administradores:

- **intrusión → tabla de conexiones en el router → correo**: un incidente nuevo (desde gravedad alta) ejecuta en un router MikroTik el script RCE «Tablica połączeń (MikroTik)» (solo lectura) y envía un correo con la descripción del incidente y el resultado del script;
- **informe diario de vulnerabilidades (PDF) → correo**: cada día a las 7:00 un informe con el PDF adjunto.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=direccion@empresa.es
```

Opciones: `--router=ID` (dispositivo de red; por defecto el primer MikroTik), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (las crea desactivadas, para revisarlas). El script RCE y la notificación por correo que falten los crea el propio comando. Los mensajes salen una vez configurado el correo (Configuración → Correo y SMS).

## Límites y trabajo en segundo plano

Las ejecuciones se hacen en segundo plano (el horario se comprueba cada unos 10 s): como máximo 5 a la vez, 1000 pasos por ejecución, 200 bloques por automatización, 50 ejecuciones en espera de una automatización. Una automatización no se inicia a sí misma, y una cadena de eventos (una automatización crea un incidente que inicia otra) tiene como máximo 3 niveles. El historial guarda las últimas 200 ejecuciones de cada automatización.

## Paso desde n8n (hasta la versión 2.9)

Desde la versión 3.0 no se usa n8n: su contenedor se elimina al actualizar y se borran las cuentas y tokens de n8n. Los flujos de n8n no se trasladan; los ejemplos se pueden crear de nuevo con el comando anterior. Los datos de n8n quedan en el volumen de Docker `automation` hasta que lo elimines manualmente.
