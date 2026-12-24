# Registros del sistema

<!-- grupa: Configuración | opis: Registro de eventos: inicios de sesión, clics, cambios de datos, escaneos, relay, RCE. Filtros, envío a syslog y tiempo de archivo. -->

El menú **Configuración → Registros → Registro de eventos** (solo administrador) muestra todos los eventos del sistema:

| Categoría | Qué registra |
|---|---|
| Inicio de sesión | inicios de sesión correctos, cierres de sesión, intentos fallidos |
| Clics y páginas | cada página abierta |
| Cambios de datos | cada acción de formulario (guardar, eliminar, añadir); en el registro solo constan los nombres de los campos, nunca los valores |
| Escaneos | inicio y fin del escaneo de un dispositivo, duración, resultado |
| Agentes relay | conexiones de agentes rechazadas (token incorrecto, agente bloqueado), datos aceptados |
| RCE | resultado de cada ejecución de un script |
| Configuración | cambios en la configuración de los registros |
| WAF (mod_security) | coincidencias de reglas OWASP CRS en peticiones al portal: número y descripción de la regla, dirección, IP del remitente |
| Servidor web | avisos y errores de Apache y PHP del portal |

## Filtros

Categoría, nivel (información / advertencia / error), quién (usuario o agente), búsqueda en el contenido, rango de fechas.
Los detalles del evento se despliegan con el botón «datos». El contenido de los eventos está siempre en polaco.

## Adónde se envían los registros

La parte superior de la página indica adónde van los registros. Los eventos siempre se guardan localmente en la base de datos.
Si en **Configuración → General → Registros y syslog** se ha indicado un servidor syslog (host, puerto, UDP o TCP), cada evento se envía también allí
en formato syslog (programa `sysmon`, categoría entre corchetes).

## Servidor web del portal y mod_security

El portal incluye mod_security con las reglas OWASP CRS. Por defecto **solo detecta y registra** (no bloquea nada).
Las coincidencias de reglas y los avisos de Apache/PHP van a este registro (categorías «WAF (mod_security)» y «Servidor web»)
y al servidor syslog de la Configuración (programa `sysmon`, categoría `waf` o `web`), y de ahí al SIEM. Los valores de los campos de formulario
(p. ej., contraseñas) se eliminan: en el registro quedan el número de regla, la descripción, la dirección y la IP del remitente.

- Activar/desactivar: **Configuración → General → Registros y syslog → Registros del servidor web del portal**.
- Modo: la variable `SIEMDB_WAF` del archivo `.env`: `DetectionOnly` (por defecto), `On` (bloquea ataques), `Off` (desactivado); después `./run.sh start`.
- No se inspecciona el contenido de los resultados de escaneo de los agentes y de la API, ni de los scripts RCE y de corrección (por naturaleza contienen comandos);
  la dirección y las cabeceras de esas peticiones sí.
- A este registro van como máximo 300 entradas por minuto; el resto va solo a syslog.

## Conservación

**Configuración → General → Registros y syslog → Archivo local: días.** Las entradas más antiguas se eliminan durante la limpieza
(una vez al día o con el botón «Limpiar ahora»). 0 significa sin límite. Syslog no se elimina: lo conserva el servidor syslog.
