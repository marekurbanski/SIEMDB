# Automatización

<!-- grupa: Scripts | opis: Flujos de n8n en el portal: bloques SIEMDB (incidentes, filtro de IA, datos de dispositivos, RCE, notificaciones, tareas, informes NIS2 / DORA), eventos, aprobaciones, historial. -->

El menú **Automatización** encadena pasos en flujos: algo ocurre en el portal (un incidente nuevo, una alarma, un script RCE terminado) o se cumple una programación, y los bloques siguientes obtienen datos, los filtran, envían mensajes y cambian cosas en el portal. Cada bloque recibe el resultado del anterior.

El editor es n8n, que funciona en un contenedor aparte y se abre dentro de la ventana del portal (sin un segundo inicio de sesión). Acceso: los administradores siempre; otras personas, cuando **Automatización** está marcada en su perfil de permisos (Configuración → Perfiles de permisos).

## Subpáginas

- **Automatizaciones**: lista de flujos: activar / desactivar, editar, historial, eliminar. Los administradores ven todos; las demás personas, solo los suyos.
- **Historial de ejecuciones**: ejecuciones recientes con resultado y duración; **Detalles** abre la ejecución en el editor (datos de entrada y salida de cada bloque).
- **Por aprobar**: pasos que esperan aprobación y decisiones recientes. Si algo espera, en la barra superior aparece un icono con el número.
- **Nueva automatización** y la pestaña **Editor**: el editor de n8n.

## Bloques SIEMDB

Busque «SIEMDB» en el editor:

- **SIEMDB Trigger**: inicia el flujo con un evento: incidente nuevo o modificado (con gravedad mínima), inicio o fin de una alarma, script RCE terminado. Se registra en el portal al activar el flujo; los eventos llegan en segundos.
- **SIEMDB**: acciones:
  - **Incident**: lista (estado, gravedad mínima, últimos N minutos, búsqueda), detalles, crear, modificar (estado, gravedad, causa, mitigación, lecciones), análisis con IA, texto del informe NIS2 / DORA para las etapas.
  - **Alert**: alarmas activas.
  - **Inventory Element** y **Device**: elementos del inventario y búsqueda de dispositivos (fabricante, modelo, sistema, firmware).
  - **Vulnerability**: vulnerabilidades de la base CVE.
  - **RCE Script**: ejecutar un script en un dispositivo (opcionalmente con un conjunto de Credentials) y esperar el resultado.
  - **Notification**: envío mediante una notificación de Configuración → Notificaciones (correo, SMS, HTTP), con asunto y texto propios.
  - **Task**: tarea nueva en un proyecto.
  - **AI**: preguntar a la IA sobre los datos del bloque anterior o un filtro de IA que conserva solo los elementos que cumplen un criterio (p. ej. «solo ataques reales»). Usa la clave de Configuración → Asistente de IA; las direcciones IP se enmascaran como en el Asistente.

Los demás bloques de n8n (programación, condiciones, bucles, HTTP, código) funcionan con normalidad.

## Adjuntos en el correo

En el bloque **Notification → Send**, el campo **Attachments (Binary Properties)** indica archivos del paso anterior, p. ej. `data` del informe PDF (**Vulnerability → Get Report (PDF)**). Los adjuntos solo funcionan con notificaciones por correo (hasta 8 MB en total; PDF, CSV, texto, JSON, PNG / JPEG, XLSX, ZIP).

## Automatizaciones de ejemplo

Un comando en el contenedor del portal crea dos ejemplos listos en la cuenta de administradores:

- **intrusión → tabla de conexiones en el router → correo**: un incidente nuevo (gravedad alta o superior) ejecuta en un router MikroTik el script RCE «Tablica połączeń (MikroTik)» (solo lectura) y envía un correo con el incidente y la salida del script;
- **informe diario de vulnerabilidades (PDF) → correo**: cada día a las 7:00, un informe con el PDF adjunto.

```
docker exec -u www-data sysmon_app php /var/www/app/cli/automation-examples.php --email=direccion@empresa.es
```

Opciones: `--router=ID` (dispositivo de red; por defecto el primer MikroTik), `--hour=7`, `--min-level=high|critical|medium`, `--no-activate` (los crea desactivados, para revisarlos). El script RCE y la notificación por correo que falten se crean solos. Los mensajes salen cuando el correo está configurado (Ajustes → Correo y SMS).

## Permisos de los bloques

Los bloques SIEMDB actúan con los permisos de la persona propietaria del flujo: una persona normal no puede hacer en una automatización nada que no pueda hacer en el portal (p. ej. RCE requiere el permiso «gestionar inventario»). Los flujos de los administradores actúan como administrador. Si una persona pierde el acceso a Automatización o se desactiva su cuenta, sus bloques dejan de funcionar; al eliminar la cuenta, la cuenta de administradores asume sus flujos.

El portal crea las cuentas de n8n y las credenciales «SIEMDB» (un token de API con el ámbito «automation», visible en **API y tokens**). No hay que escribir nada.

## Aprobación antes de un paso

Los bloques que cambian o envían algo tienen la opción **Require approval**. Ese paso espera (hasta el número de minutos fijado) una decisión en **Por aprobar**. **Aprobar y ejecutar** ejecuta la acción en el acto y el flujo continúa con su resultado; **Rechazar** o el fin del plazo terminan el paso con error. Sin esta opción los pasos se ejecutan de inmediato.

## Copia y actualización

`./run.sh export` guarda también los datos de Automatización (flujos, historial, clave de n8n) y `./run.sh import` los restaura. La primera actualización a una versión con Automatización descarga la imagen de n8n (unos 2 GB). El portal funciona también sin el contenedor de n8n: la página de Automatización indica entonces que el servicio no responde.
