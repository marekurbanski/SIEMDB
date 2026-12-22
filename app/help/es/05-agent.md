# Agente en el host (Linux, ESXi, Proxmox, Windows)
<!-- grupa: Escaneo | opis: Un script que se ejecuta en el propio host y envía los datos al portal, para cuando el portal no puede conectarse al host. -->

El agente es un script que se ejecuta en el host: `sysmon-agent.sh` para Linux, ESXi y Proxmox; `sysmon-agent.ps1` para Windows. Recoge los mismos datos que un escaneo por SSH, pero funciona al revés: **es el host el que envía** el informe al portal. Es útil cuando el portal no tiene acceso SSH al host, pero el host ve el portal.

> Si el portal puede conectarse al host por SSH, es más sencillo añadirlo en [Escaneo de dispositivos](help:skanowanie): el agente se envía y se ejecuta automáticamente, sin instalación.

## Ejecución (Linux, ESXi, Proxmox)

1. Cree un token con el ámbito `ingest` en `Configuración → API → Tokens y registro` (se muestra una sola vez).
2. Copie el script al host; puede descargarlo de `…/agent.php?download`.
3. Ejecute:

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." sh sysmon-agent.sh
```

Si se ejecuta manualmente, el agente pregunta si el host es un hipervisor y si debe añadirse a cron. En cron no hace preguntas. Lanzado desde cron, el agente pregunta primero al portal si ya le toca (Ajustes → Escaneo de dispositivos → Agentes en hosts y, para un host, la columna «Informe cada» en Informes de hosts) y se salta la ejecución si es demasiado pronto. En un host funciona como máximo una ejecución a la vez. Para forzarla: `SYS_MON_FORCE=1`.

## Variables

| Variable | Significado |
|---|---|
| `SYS_MON_URL` | dirección de `agent.php` del portal |
| `SYS_MON_TOKEN` | token de API con el ámbito `ingest` |
| `SYS_MON_HOST_ROLE` | `hypervisor` fuerza el rol de hipervisor (el informe crea un servidor y un hipervisor en lugar de una VM) |
| `SYS_MON_HYPERVISOR_TYPE` | `proxmox`, `esxi`, `kvm`, `hyper-v` |
| `SYS_MON_NONINTERACTIVE=1` | sin preguntas (cron) |
| `SYS_MON_CRON_SCHEDULE` | programación de la entrada de cron (dos veces al día de forma predeterminada) |
| `SYS_MON_OUT_FILE` | dónde guardar el informe XML |
| `SYS_MON_AGENT_ID` | identificador permanente propio del host |

Ejemplo para cron en Proxmox:

```
SYS_MON_URL="https://portal-address/agent.php" SYS_MON_TOKEN="smk_..." SYS_MON_HOST_ROLE="hypervisor" SYS_MON_HYPERVISOR_TYPE="proxmox" SYS_MON_NONINTERACTIVE=1 sh sysmon-agent.sh
```

## Qué recoge

El sistema y el número de versión completo, kernel, CPU, RAM, discos, interfaces y VLAN, vecinos (ARP), puertos abiertos con procesos, servicios en ejecución, la **lista completa de paquetes**, las versiones indicadas por los propios programas (Apache, PHP, nginx, MySQL/MariaDB, PostgreSQL, Docker…), cuentas locales (sin contraseñas), BIOS y placa base. En ESXi, además, las máquinas virtuales, los datastores y la red virtual.

Con la lista de paquetes se crea la [lista de software con versiones](help:wersje). En Debian y Ubuntu el agente indica también el paquete fuente de cada paquete y el nombre en clave de la versión, y en RHEL, CentOS, AlmaLinux y Rocky Linux, la época de la versión, el paquete fuente y el módulo (AppStream). A partir de esto se calculan las [correcciones de seguridad pendientes](help:podatnosci). Un agente descargado antes del 2 de diciembre de 2026 no envía estos datos: descárguelo de nuevo.

## Puertos y procesos

Para cada puerto en escucha el agente indica el **proceso**: nombre, usuario, unidad systemd, ruta del programa y comando. Un agente ejecutado como root (o un escaneo SSH con sudo) lo ve todo. Sin root el sistema no muestra los procesos de otros usuarios; entonces el agente toma la unidad systemd del socket (p. ej. `mongod.service`), su proceso y el programa de la definición del servicio, y convierte el propietario del socket de un número (`uid:104`) en un nombre de cuenta. Se ve en la pestaña «Puertos y servicios» del elemento. El agente Windows indica el proceso, la ruta del programa y el servicio de Windows.

## Lista de paquetes y cambios

El agente calcula una **suma de control** (SHA-256) de la lista de paquetes. Envía la lista completa solo cuando la suma ha cambiado o una vez al día; los demás informes llevan solo la suma marcada como «sin cambios». Si el portal no conoce esa suma (p. ej. tras restaurar la base de datos), responde de forma que el siguiente informe envíe la lista entera. Un escaneo SSH siempre envía la lista completa.

El portal compara la lista con la anterior. Los paquetes añadidos, eliminados y con versiones cambiadas se muestran en la pestaña «Versiones y software» (tarjeta «Paquetes instalados – cambios»), y cada cambio puede generar un [incidente](help:siem), por defecto con el nivel «bajo». La primera lista es el estado inicial y no notifica nada.

## Agente Windows

El script de PowerShell se descarga en `Configuración → Agentes → Agentes de escaneo → Agente Windows` o de `…/agent.php?download=windows`. Funciona en Windows PowerShell 5.1 y posteriores.

Ejecución única:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..."
```

Instalación con una tarea en el Programador de tareas, en PowerShell ejecutado **como administrador**:

```
powershell -ExecutionPolicy Bypass -File .\sysmon-agent.ps1 -Url "https://portal-address/agent.php" -Token "smk_..." -Install
```

| Parámetro | Significado |
|---|---|
| `-Url`, `-Token` | dirección de `agent.php` y token con el ámbito `ingest` (o las variables `SYS_MON_URL`, `SYS_MON_TOKEN`) |
| `-Install` | copia el agente a `%ProgramData%\SysMon`, guarda la dirección y el token en un archivo accesible solo para SYSTEM y los administradores, crea la tarea «SysMon Agent» ejecutada como SYSTEM |
| `-IntervalHours` | cada cuántas horas se ejecuta la tarea (12 de forma predeterminada) |
| `-Uninstall` | elimina la tarea y la configuración guardada |
| `-NoUpload` | solo guarda el informe en un archivo |
| `-OutFile` | dónde guardar el informe (de forma predeterminada, `%ProgramData%\SysMon\sysmon-agent.json`) |
| `-SkipCertificateCheck` | no verifica el certificado del portal; solo para certificados autofirmados |

El agente Windows recoge: el sistema con su número de compilación, CPU, RAM, discos, interfaces y VLAN, rutas, vecinos, puertos en escucha con procesos, servicios en ejecución, programas instalados con versiones, cuentas locales, BIOS y placa base y, en un host Hyper-V, también las máquinas virtuales y los switches.

> De forma predeterminada, el agente Windows **verifica el certificado** del portal (el agente para Linux no). Un portal con un certificado autofirmado requiere `-SkipCertificateCheck`.

## Un host sin acceso al portal

El agente siempre guarda el informe en un archivo: `/var/tmp/sysmon-agent/sysmon-agent.xml` en Linux, `%ProgramData%\SysMon\sysmon-agent.json` en Windows. Puede trasladar el archivo y subirlo o pegarlo en `Configuración → Agentes → Agentes de escaneo → Importación de archivo del agente`.

## Reconocimiento del host y bloqueo

- Cada agente tiene un **identificador permanente** (el UUID del sistema en ESXi, `machine-id` con una dirección MAC en Linux, el UUID del equipo en Windows). El portal reconoce el host por él, así que el siguiente informe sobrescribe el anterior en lugar de crear un duplicado, también cuando muchos hosts usan un mismo token.
- La lista «Agentes (informes…)» tiene el botón **Eliminar**. Un agente eliminado queda **bloqueado**: sus siguientes informes se rechazan y el script muestra en el host qué hacer. Lo mismo ocurre al eliminar el elemento al que pertenecía el informe.
- El bloqueo se levanta con «Desbloquear» en la lista de agentes bloqueados, con un «Actualizar» manual junto al dispositivo o al añadir de nuevo el dispositivo.

## Respuestas del portal

| Respuesta | Significado |
|---|---|
| `ok: true` | informe aceptado |
| 401 `unauthorized` | falta el token o no es válido, está revocado o ha caducado |
| 403 `forbidden` | el token no tiene el ámbito `ingest` |
| 403 `agent_blocked` | el agente se eliminó en el panel |
