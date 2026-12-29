# Automatización

<!-- grupa: Scripts | opis: Editor de flujos integrado: disparadores, condiciones, bucles, análisis de datos, IA, scripts RCE, correo / SMS, aprobaciones, historial de ejecuciones. -->

El menú **Automatización** une pasos en flujos: ocurre algo (un incidente nuevo, una alarma, un resultado de escaneo, un dispositivo deja de responder, termina un script RCE, una llamada API) o llega una hora programada, y las flechas llevan por los bloques siguientes. Cada bloque ve el resultado del anterior y de todos los previos.

El editor forma parte del portal (sin servicio ni inicio de sesión aparte). Acceso: los administradores siempre; otras personas, si **Automatización** está marcada en su perfil de permisos (Configuración → Perfiles de permisos).

## Páginas

- **Automatizaciones** – la lista: activar / desactivar, **Ejecutar** (inicio como manual), **Copiar**, **Historial**, **Eliminar**. Los administradores ven todas; otras personas, solo las suyas.
- **Historial de ejecuciones** – resultado, disparador, tiempo y número de pasos; **Detalles** muestran los datos del disparador y el resultado de cada paso, y **Mostrar en el editor**, el recorrido en el esquema. Las ejecuciones seleccionadas se pueden lanzar otra vez con **Volver a ejecutar las seleccionadas** (p. ej. tras una caída de la IA); **Seleccionar las terminadas con error** elige todas las fallidas. La nueva ejecución recibe los mismos datos del disparador y el flujo actual, y sus pasos se ejecutan de verdad.
- **Por aprobar** – pasos que esperan aprobación y decisiones recientes. Cuando algo espera, la barra superior muestra un icono con un número.
- **Exclusiones** – grupos con nombre de direcciones IP, redes (CIDR) y dominios, p. ej. «No crear reglas IP» con sus propias redes, la VPN y la dirección del portal. Los usa el bloque **Exclusiones**; los grupos no cambian los incidentes ni los registros SIEM. El contador **Coincidencias** muestra cuántas veces actuó una entrada, y cada grupo indica qué automatizaciones lo usan. Los modifica un administrador.
- **Nueva automatización** – un editor vacío.

## Editor

- **Añadir bloques**: haz clic en un bloque de la paleta de la izquierda. El bloque nuevo se coloca debajo del seleccionado (o del último añadido) y recibe al momento una flecha desde él. Los bloques también se pueden arrastrar al esquema.
- **Las flechas** van de arriba abajo: arrastra desde el punto de salida (parte inferior de un bloque; con varias salidas la etiqueta está bajo el punto) hasta el punto de entrada de otro bloque (arriba). Colores: verde – «sí» / «aprobación», rojo – «no» / «denegado», morado discontinuo – «repetir» en un bucle. Una flecha o un bloque seleccionados se quitan con la tecla **Supr** (un bloque también con su cruz).
- **Configuración del paso**: haz clic en un bloque – panel a la derecha. El botón **{{ }}** junto a un campo inserta datos del disparador, de pasos anteriores y de variables.
- **Guardar** guarda el esquema; **Guardar y probar** lo guarda y ejecuta el flujo enseguida con los datos de prueba del bloque **Manual** o **Llamada API**; con un disparador de incidente, alarma, resultado de escaneo, disponibilidad o fin de script RCE, con un evento real elegido en el campo **Datos de prueba del editor** (por defecto el más reciente), como si acabara de ocurrir. La prueba se ejecuta de verdad: IA, tareas, incidentes, scripts RCE en dispositivos y mensajes. Solo los bloques con **Requerir aprobación antes de ejecutar** marcado esperan aprobación en **Por aprobar** (o con los botones del panel del paso). El resultado se ve en el esquema: marco verde – paso correcto, rojo – error, amarillo – en espera, atenuado – paso no alcanzado; las flechas del recorrido son verdes cuando el paso que sigue se ha ejecutado, azules y en movimiento mientras el paso está en curso o en espera, y rojas si hay un error. Un bloque seleccionado muestra arriba del panel su estado: inicio, duración, resultado o error y, si espera aprobación, su texto, el plazo (sin decisión el paso termina con error) y los botones **Aprobar** / **Rechazar**. Bajo el esquema está el **Registro de la ejecución**: los pasos en orden con hora, estado, duración y un resultado breve; al hacer clic en una fila se muestra ese bloque. El editor muestra enseguida la última ejecución y la actualiza mientras dura; una ejecución en curso se puede detener con **Cancelar** (el paso en curso termina, los siguientes ya no se ejecutan).
- **Agente IA** (sección desplegable sobre los ajustes del paso): describe con palabras sencillas qué debe pasar, p. ej. «incidente nuevo → informe PDF por correo → ping a 8.8.8.8 en el dispositivo del incidente», y pulsa **Crear esquema**. El agente elige los bloques, las flechas y los datos entre pasos, usa solo scripts RCE, notificaciones y proyectos existentes y muestra bajo el botón qué hay que revisar. El borrador va al esquema: no se guarda ni se ejecuta nada hasta que pulses **Guardar**. Los scripts RCE y los mensajes del borrador tienen marcada la aprobación antes de ejecutarse. El agente usa la clave de **Ajustes → Asistente IA** (normalmente unos céntimos) y requiere acceso al Asistente IA; las direcciones IP de la descripción se enmascaran como en otros pasos de IA. Si la descripción pide expresamente un automatismo sin preguntas (p. ej. «que no pregunte»), ningún paso espera aprobación. Los dispositivos nombrados por IP y las personas nombradas por su nombre llegan al agente con sus id; en un bucle sobre una lista sustituye él mismo `{{ trigger.… }}` por el elemento actual `{{ loop.item.… }}`. La última descripción se guarda con la automatización y vuelve al campo de descripción con su fecha: puede corregirla y volver a crear el esquema.
- La lista **Ejecuciones** de la barra muestra en el esquema cada una de las últimas ejecuciones. Los botones de lupa cambian el zoom, ⤢ ajusta todo el esquema a la ventana y el botón de árbol ordena los bloques desde el disparador hacia abajo (ramas una al lado de otra). Los esquemas de versiones anteriores (bloques en fila) se ordenan así automáticamente al abrirlos; guarda para conservar la nueva disposición.

Una automatización tiene un disparador. Solo se puede activar una automatización con disparador.

## Bloques

**Disparadores**

- **Manual** – el botón **Ejecutar** o una prueba en el editor; campo **Datos de prueba (JSON)**.
- **Horario** – cada N minutos, a diario a una hora, en días de la semana elegidos o expresión cron (minuto hora día mes día-de-la-semana, p. ej. `0 7 * * 1-5`).
- **Incidente de seguridad** – incidente nuevo o modificado, umbral de gravedad, opcionalmente solo si contiene un texto (nombre, host, IP). Cuando el nivel de un incidente abierto sube hasta el umbral, la automatización para incidentes nuevos también se inicia para él (una vez).
- **Alarma de un dispositivo o servidor** – alarma activada o vuelta a la normalidad, tipo de elemento.
- **Resultado del escaneo** – terminó el escaneo de un dispositivo (correcto / con error).
- **Disponibilidad del dispositivo** – comprobación rápida (ping / puerto): dejó de responder o vuelve a hacerlo.
- **Fin de script RCE** – resultado del script (correcto / con error), opcionalmente de un solo script.
- **Llamada API** – inicio desde fuera (ver abajo).

**Flujo**

- **Condición** – todas o cualquiera de las condiciones (es igual a, mayor, contiene, empieza por, patrón regex, vacío…); salidas **sí** / **no**.
- **Elegir camino** – compara un valor con una lista de casos (uno por línea); cada caso tiene su salida, la última es **otros**.
- **Exclusiones** – busca direcciones IP (y dominios, si el grupo los tiene) en el valor indicado, p. ej. `{{ steps.8.data.ip }}` o `{{ loop.item }}`, y las comprueba en el grupo elegido. Una dirección del grupo va a la salida **excluido**; si no, a **continuar**. Modo **alguna dirección está en el grupo** o **todas las direcciones están en el grupo**. Los datos siguen sin cambios, con los campos `excluded`, `matched` (direcciones del grupo) y `kept` (direcciones fuera del grupo) añadidos. Póngalo antes de un paso que bloquea una dirección (p. ej. RCE con una regla de firewall), para que la automatización nunca bloquee sus propias direcciones.
- **Evaluación de amenaza (sin IA)** – decide sobre el bloqueo de una dirección sin llamar a la IA, así que no cuesta nada. Suma puntos (0–100): nivel del incidente (bajo 5, medio 20, alto 40, crítico 55), regla marcada con una técnica de ataque (+10), número de coincidencias (+5 a +15), otros incidentes de esta dirección en 30 días (+10 a +30), un incidente anterior alto o crítico (+10), ataques a distintos dispositivos (+15), incidentes aceptados como riesgo conocido (−30). La **sensibilidad** fija los umbrales: confiado (bloqueo desde 85, sin bloqueo hasta 45), tranquilo (70 / 35), equilibrado (55 / 25), vigilante (40 / 15), pánico (bloquea toda dirección ajena). Salidas: **bloquear**, **no bloquear** y **dudoso** – resultado entre los umbrales; conecte allí el paso de IA, así la IA evalúa solo los casos dudosos. Una dirección privada, propia, excluida o del escáner de SIEMDB siempre da **no bloquear**. Los motivos están en `{{ prev.reason_text }}`, el resultado en `{{ prev.score }}`.
- **Bucle** – N veces, para cada elemento de una lista o mientras se cumpla una condición. La salida **repetir** lleva a los pasos del bucle: une el último de ellos con una flecha de vuelta a la entrada del bucle; tras la última repetición se usa la salida **listo**. Dentro del bucle: `{{ loop.item }}`, `{{ loop.index }}` (desde 0), `{{ loop.n }}` (desde 1). Límite: campo **Máximo de repeticiones**, como mucho 1000.
- **Pausa** – espera segundos, minutos u horas.
- **Aprobación humana** – espera una decisión en **Por aprobar**: salida **aprobación** o **denegado** (también al agotarse el tiempo).
- **Fin** – termina la ejecución como correcta o como error.

**Datos**

- **Obtener datos de SIEMDB** – incidentes y detalles de un incidente, los **dispositivos relacionados** del incidente (cada uno con un campo `ref` con la forma `tipo:id`, el tipo de dispositivo para RCE y la marca `main` para el dispositivo principal), **las tareas del incidente y su progreso**, un **resumen de incidentes** (nuevos en las últimas horas, asumidos – en curso o con responsable, antiguos sin resolver y sin asumir, cerrados en ese periodo; texto listo en `text`), **el progreso de las tareas por incidente** (terminadas del total, progreso medio, tareas vencidas, incidentes sin tareas), alarmas activas, elementos del inventario, dispositivos, **vulnerabilidades con el dispositivo** (cada una tiene `device_ref` y el nombre del dispositivo; la lista `devices` reúne los dispositivos con sus CVE; filtro por dispositivos, p. ej. `{{ trigger.entity_type }}:{{ trigger.entity_id }}` o la lista del paso «dispositivos relacionados»), **logs SIEM** (una consulta como en el buscador SIEM sobre los últimos minutos, servidores Linux, red o ambos; una consulta vacía no devuelve nada) y el resultado de una ejecución RCE.
- **Análisis de datos** – JSON, CSV, líneas, tabla de texto (p. ej. salida `print` de MikroTik), clave: valor o expresión regular con grupos con nombre. Resultado: `items` (lista) y `count`.
- **Resumen de datos para la IA** – de datos grandes (registros SIEM, incidentes, varios pasos a la vez) conserva las direcciones IP con su número de apariciones (las externas aparte, redes internas configurables), los mensajes repetidos con un ejemplo, hosts, programas y el intervalo de tiempo; la dirección externa más frecuente es `top_ip`. Colóquelo antes del paso de IA. Si los datos para la IA aun así superan el límite (unos 200 000 caracteres), el paso de IA ya no se detiene con un error: acorta los datos y añade ese resumen.
- **Filtrar y ordenar lista** – conserva los elementos que cumplen las condiciones (campo del elemento: `{{ item.nombre }}`), ordena y recorta.
- **Definir variables** – guarda valores como `{{ vars.nombre }}`; el campo **Aumentar una variable en 1** crea un contador.
- **Texto desde plantilla** – compone texto con datos (`{{ prev.text }}` para los pasos siguientes).
- **Informe del menú Informes** – informe predefinido o guardado (incidentes y ataques, vulnerabilidades, sistema, tareas, uso de IA) para el periodo elegido: texto, cifras y archivo. Detalles en el apartado «Informes».
- **Informe de vulnerabilidades (PDF)** – cifras, un texto breve para el mensaje y un PDF con la lista completa.
- **Crear archivo** – PDF, TXT, CSV, JSON o Markdown a partir de texto, p. ej. para adjuntar.

**IA** (clave de Configuración → Asistente de IA; las direcciones IP de la instrucción y de los datos se enmascaran como en el Asistente)

- **IA: procesar** – instrucción y datos de pasos anteriores; resultado como texto, datos JSON (campos para los pasos siguientes, p. ej. `{{ prev.data.level }}`), código o archivo.
- **IA: elegir camino** – asigna los datos a una categoría; cada categoría tiene su salida, la última es **otros**.
- **IA: filtrar lista** – conserva los elementos que cumplen el criterio descrito (p. ej. «solo ataques reales»).

Escribe la instrucción con palabras normales, p. ej. «valora si es un ataque y da la dirección que hay que bloquear». Junto con ella, la IA recibe una descripción integrada de SIEMDB y reglas para valorar ataques, el objetivo y los pasos de esta automatización, lo que harán los pasos siguientes con la respuesta (condiciones, variables del script) y datos del portal sobre las direcciones IP: propia, privada, en un grupo de exclusión, dispositivo conocido, incidentes anteriores. También se incluye el conocimiento del entorno de Configuración → Asistente de IA. La IA no ejecuta nada por sí misma: lo hacen los bloques siguientes; si falta un bloque necesario, la IA debe indicarlo. El texto de los registros va marcado como datos y la IA debe ignorar las instrucciones que un atacante haya escrito en él.

**Acciones**

- **Script RCE en un dispositivo** – un script en un elemento (opcionalmente con un conjunto de Credentials), esperando el resultado. El elemento puede ser fijo o tomarse **de los datos**: el tipo «dispositivo de los datos (tipo:id)» y el campo **Dispositivo**, p. ej. `{{ loop.item.ref }}` en un bucle por los dispositivos del incidente, `{{ prev.main.ref }}` o `{{ item.device_ref }}` de la lista de vulnerabilidades. El script puede ser fijo, **según el tipo de dispositivo** (el primero de la lista **Scripts permitidos** para MikroTik, Linux, Windows…; así la misma automatización funciona en dispositivos distintos) o indicado por un paso anterior (p. ej. IA), también solo de la lista de permitidos. Las variables de la automatización sustituyen `[FLOW:nombre]` en el texto del script; cada variable tiene una regla (dirección IP, red, número, palabra, nombre de host, dirección MAC, texto corto sin caracteres del shell): un valor que no la cumple detiene el script antes de ejecutarse. Un script con `[FLOW:…]` ejecutado manualmente desde el menú RCE no se ejecuta.
- **Correo / SMS** – envío mediante una notificación de Configuración → Notificaciones (destinatarios y canal de allí), asunto y texto propios, adjuntos de pasos anteriores (p. ej. `{{ prev.file }}`; solo correo, hasta 8 MB en total). La opción **notificaciones de incidentes nuevos (ajustes del SIEM)** envía por todas las notificaciones marcadas en SIEM → Ajustes (p. ej., correo con adjunto y SMS sin él): un solo bloque para las alertas de incidentes en todas las automatizaciones.
- **Tarea en un proyecto** – una tarea o **una por cada elemento de la lista** (p. ej. una lista de tareas de la IA: `{{ prev.data.tasks }}`; en el título y la descripción el elemento es `{{ item }}`, p. ej. `{{ item.title }}`, el plazo p. ej. `{{ item.days }}` días; como máximo 30 tareas, una sola aprobación para toda la lista). Con el campo **Incidente (id)** las tareas pasan al plan de corrección del incidente (ficha del incidente, informes de progreso) y reciben sus dispositivos. Campos **Inicio** y **Fin** (p. ej. `{{ item.start }}`, `{{ item.end }}`), **Responsables** y **Depende de** (títulos de tareas anteriores de la misma lista, p. ej. `{{ item.depends_on }}`; pasan a ser tareas superiores).
- **Incidente: añadir / cambiar**, **Análisis con IA del incidente**. Al cambiar un incidente se pueden rellenar **Causas**, **Acciones** y **Lecciones** (p. ej. desde la IA).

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

Una automatización con el disparador **Llamada API** se inicia con `POST /api.php/v1/automation/flows/{id}/run` y un token de API con el ámbito **automation** (API y tokens). El cuerpo JSON va a `{{ trigger }}`. `GET /api.php/v1/automation/flows` devuelve la lista y `GET /api.php/v1/automation/runs/{id}`, el estado de una ejecución. `GET /api.php/v1/automation/reports` y `/reports/{clave o id}` devuelven informes del menú Informes.

## Automatizaciones de ejemplo

Un comando en el contenedor del portal crea ejemplos listos en la cuenta de administradores:

- **intrusión → tabla de conexiones en el router → correo**: un incidente nuevo (desde gravedad alta) ejecuta en un router MikroTik el script RCE «Tablica połączeń (MikroTik)» (solo lectura) y envía un correo con la descripción del incidente y el resultado del script;
- **informe diario de vulnerabilidades (PDF) → correo**: cada día a las 7:00 un informe con el PDF adjunto;
- **incidente → análisis con IA → informe → tareas → RCE en el dispositivo**: los detalles del incidente, las vulnerabilidades de su dispositivo y los logs SIEM de sus direcciones van a la IA, que valora el riesgo y propone tareas de corrección; se genera un informe PDF, las tareas pasan al plan de corrección del incidente, en el dispositivo del incidente se ejecuta un «Ping 8.8.8.8» según su tipo y al final sale un correo con el informe;
- **incidente → IA → informe → tareas → RCE en los dispositivos relacionados**: como el anterior, pero el ping se ejecuta en bucle en cada dispositivo mencionado en el incidente (compatible con RCE) y el correo reúne los resultados;
- **resumen diario de incidentes**: a las 7:00 los incidentes divididos en nuevos, asumidos (en curso), antiguos sin resolver y cerrados – PDF y correo;
- **progreso diario de las tareas de corrección por incidente**: a las 7:30, para cada incidente sin resolver, sus tareas, el progreso y las tareas vencidas, además de la lista de incidentes sin tareas – PDF y correo.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=direccion@empresa.es
```

Opciones: `--router=ID` (dispositivo de red para el primer ejemplo; por defecto el primer MikroTik; sin él ese ejemplo se omite), `--project=ID` (proyecto para las tareas de corrección; por defecto se crea «Zadania naprawcze z automatyzacji»), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (las crea todas desactivadas). Los ejemplos con IA, RCE y tareas se crean siempre desactivados: revísalos y actívalos en el editor (necesitan una clave de IA). Los scripts RCE que falten («Ping 8.8.8.8» para cada tipo de dispositivo, tabla de conexiones) y la notificación por correo los crea el propio comando. Los mensajes salen una vez configurado el correo (Configuración → Correo y SMS).

## Límites y trabajo en segundo plano

Cuando llega una hora programada y la ejecución anterior de esta automatización sigue en curso, esa hora se omite (queda en el registro de eventos): dos ejecuciones no duplican tareas ni mensajes.

El bloque **Obtener datos de SIEMDB** ordena los incidentes desde los más peligrosos, así una automatización los atiende primero. Los registros SIEM con ambas fuentes incluyen también eventos de herramientas y de servidores web.

Las ejecuciones se hacen en segundo plano (el horario se comprueba cada unos 10 s): como máximo 5 a la vez, 1000 pasos por ejecución, 200 bloques por automatización, 50 ejecuciones en espera de una automatización. Una automatización no se inicia a sí misma, y una cadena de eventos (una automatización crea un incidente que inicia otra) tiene como máximo 3 niveles. El historial guarda las últimas 200 ejecuciones de cada automatización. Una automatización iniciada por un evento y sin pasos de IA tiene prioridad: hay 3 plazas reservadas solo para ellas y pueden esperar 500, así que el bloqueo de un atacante no hace cola detrás de los análisis de IA.

## Paso desde n8n (hasta la versión 2.9)

Desde la versión 3.0 no se usa n8n: su contenedor se elimina al actualizar y se borran las cuentas y tokens de n8n. Los flujos de n8n no se trasladan; los ejemplos se pueden crear de nuevo con el comando anterior. Los datos de n8n quedan en el volumen de Docker `automation` hasta que lo elimines manualmente.
