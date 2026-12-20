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

## Filtros

Categoría, nivel (información / advertencia / error), quién (usuario o agente), búsqueda en el contenido, rango de fechas.
Los detalles del evento se despliegan con el botón «datos». El contenido de los eventos está siempre en polaco.

## Adónde se envían los registros

La parte superior de la página indica adónde van los registros. Los eventos siempre se guardan localmente en la base de datos.
Si en **Configuración → General → Registros y syslog** se ha indicado un servidor syslog (host, puerto, UDP o TCP), cada evento se envía también allí
en formato syslog (programa `sysmon`, categoría entre corchetes).

## Conservación

**Configuración → General → Registros y syslog → Archivo local: días.** Las entradas más antiguas se eliminan durante la limpieza
(una vez al día o con el botón «Limpiar ahora»). 0 significa sin límite. Syslog no se elimina: lo conserva el servidor syslog.
