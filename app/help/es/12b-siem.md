# Seguridad e incidentes (SIEM)
<!-- grupa: Datos y vistas | opis: Herramientas de seguridad en hosts Linux, OpenSearch Security Analytics, incidentes y las tareas creadas a partir de ellos. -->

## Cómo funciona

El agente de un host Linux envía al portal las nuevas entradas de los registros: cada minuto cuando se ejecuta desde cron (`sysmon-agent.sh --security-install`), o en cada escaneo cuando los registros los recoge el escaneo SSH. El portal las pasa a rsyslog, este a Logstash, y Logstash las guarda en OpenSearch. El módulo Security Analytics las compara con reglas; cada 20 segundos aproximadamente el portal recoge lo encontrado y lo convierte en **incidentes**.

Ocho inicios de sesión SSH fallidos desde una dirección en 5 minutos son un intento de adivinar la contraseña, y un inicio correcto desde esa dirección en los 15 minutos siguientes a esa serie es un incidente crítico. Un escaneo SSH con root actualiza también la copia del agente instalada en cron, así que no hace falta instalarla de nuevo tras actualizar el portal. Un host que el portal no escanea por SSH necesita ejecutar otra vez `--security-install`. También cuentan los intentos en un servidor que solo acepta claves y las entradas agrupadas por rsyslog («message repeated»). Una dirección de internet que prueba unas pocas contraseñas en muchos servidores se cuenta en conjunto. Un host que envía los registros por rsyslog (sin agente) tiene la misma detección y, además, la de contraseñas adivinadas en el correo (Dovecot, Postfix), FTP y la centralita Asterisk.

**Instalación.** `./install.sh` pregunta si instalar el SIEM (Enter = sí; con menos de 3 GB de RAM libre o 10 GB de disco, por defecto no). Entonces instala OpenSearch, Logstash y rsyslog en el mismo servidor, elige puertos libres (si el 514 está ocupado, propone otro) y conecta el portal por sí mismo: la conexión con OpenSearch, el envío de los logs del portal, la dirección para los dispositivos, la retención de logs y la detección. Más tarde: `./install.sh --siem`. Para servidores separados se usan los instaladores del directorio `siem/`.

**Detectores e índices diarios.** Un detector no trabaja sobre el alias de todos los días (`siem-linux`), sino sobre `siem-detect-linux`, `siem-detect-tools` y `siem-detect-network`. Cada minuto el portal apunta estos alias al índice diario más reciente. OpenSearch no detectaba entradas nuevas cuando un alias abarcaba varios índices diarios. Las entradas que llegan a un índice anterior después del cambio de día (muy retrasadas) no las revisan los detectores.

## Herramientas en el host

La pestaña **Seguridad** de un servidor o máquina virtual muestra lo que hay en el host. Ahí el administrador marca las herramientas.

- **Marcar una herramienta que falta instala paquetes adicionales en el host.** Lo hace el agente en la próxima conexión.
- Una herramienta detectada en el host solo se lee. El botón **Configurar** permite al agente configurarla.
- Desmarcarla detiene la recogida de datos. El paquete se queda.
- Un SELinux desactivado pasa únicamente al modo de registro (permissive). Después hay que reiniciar el host a mano.
- **WAF** (Apache o nginx): mod_security con reglas OWASP CRS, solo en modo detección (`DetectionOnly`); no bloquea nada. Antes de recargar el servidor, el agente comprueba la configuración (`apache2ctl configtest`, `nginx -t`) y revierte el cambio si la prueba falla. Las coincidencias de reglas del registro de errores del servidor van al SIEM; un ataque según CRS (regla 949110) crea el incidente «mod_security: ataque al servidor web». El bloqueo (`SecRuleEngine On`) lo activa el administrador. Para nginx, el módulo está en los repositorios de Debian y Ubuntu; en otras distribuciones el agente indicará que falta el paquete.
- **Fail2ban**: detecta las direcciones que adivinan contraseñas SSH o atacan el servidor web (jails de Apache y nginx cuando el servidor está en el host) y solo las notifica (`banaction = dummy`): no bloquea ninguna dirección, así que no deja fuera al escáner del portal ni al administrador. Un baneo de los jails del servidor web crea un incidente; un baneo de SSH queda como registro porque duplica la regla «muchos inicios de sesión SSH fallidos». Un Fail2ban instalado antes por el administrador solo se lee.
- **Recomendado para este host**: la pestaña sugiere las herramientas que faltan: WAF cuando en el host funciona Apache o nginx, además de Fail2ban y auditd. El análisis de IA ve las mismas carencias y propone qué activar en cada host.
- Falco y osquery solo están en los repositorios de sus fabricantes. Wazuh solo se lee.

En un host con el agente de cron, la recogida se activa una vez con la orden que muestra esa pestaña (como root). Un host escaneado por SSH (desde el portal, una sonda o un agente relay) no necesita nada: en cada escaneo el agente comprueba los permisos en el orden **cuenta root → sudo sin contraseña → sudo con la contraseña de la cuenta de escaneo**, informa del estado de las herramientas e instala las marcadas en segundo plano (el siguiente escaneo muestra el resultado). Guardar los cambios solicita al momento un escaneo SSH. Sin root y sin un sudo que funcione no se instala nada y el escaneo muestra un aviso. La contraseña solo va a la entrada de sudo: no está en la orden, ni en el registro del escaneo ni en el disco del host; un intento fallido no se repite en ese escaneo (protección contra el bloqueo de la cuenta). Funciona en Linux (también Proxmox); no en ESXi ni en Windows.

### Logs del sistema del host

Las herramientas no lo son todo: las reglas de detección de Linux (inicios de sesión SSH, sudo, cambios de cuentas) necesitan los logs del sistema del host. La misma pestaña **Seguridad** muestra si llegan (última entrada en un día: «llegan») y, si no, da los comandos para ejecutar en el host como root: instalan rsyslog si falta y envían todos los logs por TCP a la dirección del rsyslog del portal, con una cola en el disco del host (hasta 256 MB) para cuando el portal no está disponible. El último comando envía una entrada de prueba. El host se reconoce por la dirección del remitente y, si no coincide (NAT, varias direcciones), por su nombre. El portal lo comprueba en cada descarga de detecciones.

**Hora de eventos de otra zona horaria.** Los comandos envían los logs en formato RFC 5424, con hora y zona horaria. Los dispositivos y servidores que envían el formato antiguo (RFC 3164, hora sin zona) y funcionan en una zona horaria distinta a la del SIEM (p. ej., UTC) reciben la hora de recepción en lugar de una hora desplazada en horas completas; la diferencia en segundos queda en el campo `clock_skew_s`. Las entradas retrasadas por otro motivo (p. ej., de la cola del remitente) conservan su propia hora.

### Servidor web: escaneos y ataques (mod_security)

Un servidor Apache con mod_security y las reglas OWASP CRS puede enviar su registro de errores al SIEM. El portal crea con él dos tipos de incidentes:

- **Intento de escaneo de un servidor web (acceso por dirección IP)**, nivel bajo. Alguien abrió el servidor por su dirección IP o por un nombre que el servidor no atiende. Así suelen empezar los escáneres automáticos. Este incidente se notifica siempre, aunque las reglas empiecen en un nivel más alto.
- **mod_security – ataque a un servidor web**, nivel medio. Las reglas CRS consideraron la petición un ataque (puntuación por encima del umbral, regla 949110). Este incidente sigue el nivel de reglas elegido.

Un incidente abierto por servidor y tipo reúne los siguientes impactos (contador, última dirección de origen y una petición de ejemplo). Los demás impactos de CRS quedan como registros normales en el SIEM.

Para ello, Apache necesita un sitio por defecto para la dirección IP y los nombres desconocidos. Ese sitio no muestra nada (403/404) ni bloquea nada, pero registra cada petición como posible escaneo. Además guarda la petición completa en el audit log de mod_security, que se queda en el servidor. Archivo `/etc/apache2/sites-available/000-catchall.conf` (se activa con `a2ensite 000-catchall`; el nombre empieza por `000` para que el sitio sea el primero):

```apache
<VirtualHost *:80>
    ServerName catchall.invalid
    DocumentRoot /var/www/catchall
    ErrorLog ${APACHE_LOG_DIR}/catchall-error.log
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,DIRECCION_PORTAL" "id:1100,phase:1,pass,nolog,ctl:auditEngine=On,ctl:forceRequestBodyVariable=On"
    SecRule REMOTE_ADDR "!@ipMatch 127.0.0.1,::1,DIRECCION_PORTAL" "id:1101,phase:2,pass,log,severity:NOTICE,tag:'siemdb-catchall',msg:'SIEMDB catchall: request to IP address or unknown host name (possible scan)',logdata:'%{REQUEST_METHOD} host=%{REQUEST_HEADERS.Host} uri=%{REQUEST_URI} ua=%{REQUEST_HEADERS.User-Agent} body=%{REQUEST_BODY}'"
</VirtualHost>
<Directory /var/www/catchall>
    Options None
    AllowOverride None
    Require all granted
</Directory>
```

Para el puerto 443 añade un segundo bloque igual `<VirtualHost *:443>` con `SSLEngine on`, un certificado (p. ej. `ssl-cert-snakeoil`) y las reglas 1102 y 1103. Crea el directorio vacío `/var/www/catchall`. `DIRECCION_PORTAL` es la dirección desde la que escanea el portal SIEMDB; así sus propios escaneos no se notifican.

rsyslog envía el registro de errores de Apache al SIEM (un archivo en `/etc/rsyslog.d/`, dirección y puerto del rsyslog del SIEM en Ajustes → SIEM):

```
module(load="imfile")
ruleset(name="apache_siemdb") {
    action(type="omfwd" target="DIRECCION" port="PUERTO" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*error.log" Tag="apache-error:" Facility="local1" Severity="warning" freshStartTail="on" ruleset="apache_siemdb")
```

### Servidor web: access.log

mod_security solo informa de las peticiones que las reglas CRS consideran un ataque. Para que el SIEM vea también las descargas de archivos y la búsqueda de direcciones, el servidor envía su registro de acceso como programa `apache-access` (o `nginx-access`). Archivo `/etc/rsyslog.d/92-access-siemdb.conf` (ponga la dirección y el puerto de su portal):

```
module(load="imfile")
ruleset(name="siemdbAccess") {
    action(type="omfwd" target="192.0.2.10" port="5514" protocol="tcp" template="RSYSLOG_SyslogProtocol23Format")
}
input(type="imfile" File="/var/log/apache2/*access.log" Tag="apache-access:" Facility="local1" Severity="info" freshStartTail="on" ruleset="siemdbAccess")
```

Si otro archivo de rsyslog ya carga `imfile`, quite la primera línea. Los parámetros de la dirección con contraseña, token o sesión se ocultan en el SIEM. El portal crea con estos registros cinco tipos de incidentes, uno distinto por cada dirección atacante:

- **el servidor web entregó un archivo sensible**, nivel alto, al instante: respuesta 200 a `.env`, `.git`, `.inc`, `.md`, copias, archivos de copia de seguridad, claves y archivos de configuración. Un sitio que responde 200 a cualquier dirección desconocida también lo provoca; lo mejor es bloquear esos archivos en el servidor web.
- **intento de intrusión en el servidor web**, nivel alto, por defecto desde la primera petición: la dirección lleva una carga de ataque: inyección SQL, XSS, salto de directorio, ejecución de comandos (también Log4Shell y Shellshock en la cabecera del navegador), SSRF, SSTI. Si mod_security notificó la misma petición, ambas van a un solo incidente.
- **ataques al servidor web desde una dirección**, nivel medio: búsqueda de archivos sensibles, direcciones de fallos conocidos, paneles y API que el servidor no tiene (WordPress, phpMyAdmin, swagger; solo con respuesta 4xx), escáneres. Por defecto a partir de 5 peticiones en 10 minutos.
- **muchos intentos de inicio de sesión en una web**, nivel medio: por defecto a partir de 20 peticiones POST a una página de acceso o respuestas 401 en 10 minutos.
- **escaneo de direcciones del servidor web**, nivel medio: por defecto a partir de 30 respuestas 400, 403, 404 o 405 en 10 minutos, o al instante cuando una dirección de internet pide 60 direcciones distintas de la página en un minuto (esto detecta también sitios que responden 200 a todo). La serie no se cuenta para direcciones privadas, porque así se ve un proxy inverso.

Los umbrales se cambian en **Ajustes → SIEM**, en la parte de reacciones. El campo `attack_class` del evento indica qué se reconoció (p. ej. `sqli`, `traversal`, `scanner_tool`).

Todos los ataques (también los de mod_security y los intentos de adivinar contraseñas en equipos) tienen un incidente distinto por cada dirección de origen, así que una automatización puede bloquear a cada atacante. De MikroTik el SIEM cuenta también las conexiones L2TP e IPsec fallidas.

**Intentos de entrar en el router y en la VPN (MikroTik).** Dan alarma ocho intentos fallidos desde una dirección en 5 minutos o veinte en una hora (adivinación lenta). Se cuentan: contraseña errónea del router (Winbox, SSH, WebFig, API, Telnet, FTP), contraseña errónea de usuario de L2TP, PPTP, SSTP y OpenVPN, clave compartida de IPsec errónea y autenticación IKEv2 fallida. Un inicio de sesión correcto tras una serie así es un incidente crítico, también una conexión VPN correcta. Incidentes aparte de nivel medio:

- **sondeo de VPN**: ocho propuestas de cifrado IPsec rechazadas desde una dirección en 5 minutos (así se ve un escáner de VPN sin la clave);
- **escaneo de puertos**: el cortafuegos del router descartó en 5 minutos conexiones de una dirección a al menos 15 puertos o direcciones distintos. Hace falta marcar la regla que descarta: `log=yes log-prefix=siemdb-drop` (el comando está en la pestaña **Seguridad** del dispositivo). Las líneas sueltas del cortafuegos no se guardan, al SIEM solo llega el escaneo detectado.

Con una contraseña L2TP errónea el router no da la dirección en la misma línea. El SIEM la toma de la línea sobre el inicio de la conexión, pero solo si en los últimos 30 segundos se conectaba exactamente una dirección; si no, el incidente queda sin dirección y no bloquea a nadie. Tras la actualización pega otra vez los comandos de la pestaña **Seguridad**, porque se añadieron los temas `l2tp` y `firewall`.

Lo que el router no registra: los intentos fallidos de WireGuard. La dirección del remitente de un solo paquete se puede falsificar, así que antes de bloquear automáticamente tras un escaneo de puertos añade tus direcciones públicas a un grupo de exclusiones.

## Routers, switches y cortafuegos

En estos dispositivos no se instala nada. El portal los vigila de tres formas y muestra el resultado en `Red → Seguridad de red` y en la pestaña **Seguridad** del dispositivo.

- **Cambios de configuración.** Cada escaneo compara la configuración con la anterior. Un cambio crea un incidente con la lista de líneas añadidas y eliminadas. Los cambios en listas de direcciones, concesiones DHCP y DNS estático solo van al historial, salvo que la lista deje pasar tráfico por el cortafuegos. El historial guarda las últimas 100 versiones por dispositivo. En la pestaña Configuración de la ficha del dispositivo, la tabla de versiones tiene el botón «Mostrar» (la versión completa); al marcar exactamente dos versiones, «Comparar» las muestra lado a lado: los bloques eliminados, añadidos y modificados se unen con conectores y ambos paneles se desplazan juntos.
- **Ajustes peligrosos.** Por ejemplo, gestión o DNS accesibles desde Internet, Telnet, SNMP con la community `public`, sin cortafuegos. El botón **Aceptar** significa que debe quedarse así. El incidente se cierra solo cuando todo está corregido o aceptado.
- **Registros.** El dispositivo los envía al portal o a un agente relay, según quién lo vea. Crean un incidente: 8 inicios de sesión fallidos desde una dirección en 5 minutos, un inicio correcto tras esa serie, un cambio de cuentas, un reinicio, un ataque detectado por FortiGate y un inicio de sesión desde una dirección nueva. Durante la primera semana el portal aprende las direcciones y solo avisa de las de Internet.

Para activar los registros, pegue en el dispositivo los comandos de su pestaña **Seguridad**. El portal pone la dirección y el puerto correctos. Un dispositivo situado tras un agente relay envía los registros al agente, que los entrega al portal por el túnel; si el túnel no está activo, los registros esperan en el agente. Todas las direcciones están en `Ajustes → SIEM`, en **Adónde enviar los registros**, donde también se indica una dirección que el portal no conozca. La marca `siemdb-número` indica al portal de qué dispositivo se trata.

La evaluación necesita la configuración completa: MikroTik y FortiGate por SSH, Cisco con una cuenta privilege 15. Un escaneo por API REST o SNMP no la proporciona. Syslog no está cifrado ni firmado; envíelo solo por la red interna o por una VPN.

## Primera configuración

1. **Ajustes → General**: dirección de rsyslog, protocolo TCP.
2. **Ajustes → SIEM**: dirección, usuario, contraseña y certificado de OpenSearch, y luego **Probar la conexión**.
3. **Iniciar la detección**. El portal crea por sí mismo las reglas y los detectores.
4. En **Reacción a los incidentes** elige desde qué nivel se crea una tarea, en qué proyecto y qué notificaciones se envían. Se pueden marcar varias a la vez, p. ej., correo y SMS: cada incidente nuevo a partir del nivel elegido sale por todas las marcadas. El bloque **Correo / SMS** de las automatizaciones usa las mismas notificaciones al elegir «notificaciones de incidentes nuevos (ajustes del SIEM)»: cambiar los destinatarios en un sitio vale para todo.

## Incidentes

La misma detección en el mismo host aumenta el contador del incidente abierto. Una vez cerrado, la siguiente crea uno nuevo. La tarea tiene asignado el dispositivo, pero ninguna persona.

La lista de incidentes (Abiertos y Todos) se actualiza sola cada 30 segundos. Los incidentes abiertos más importantes también aparecen en el **Monitor (pantalla)**, con la CPU, la RAM y el disco del dispositivo y el número de agentes que lo escanean: locales (agente en el host) y remotos (portal, sonda, agente relay). La tarjeta **Carga del portal (24 h)** de esa pantalla muestra la CPU, la RAM, el disco, la carga (load) y la red del servidor donde funciona el portal (una muestra por minuto, 30 días de historial) y el número de conexiones a la base de datos. El tercer gráfico muestra los agentes en funcionamiento: locales (agentes en hosts que se han comunicado en la última hora) y remotos (agentes relay y sondas que se han comunicado en los últimos 10 minutos). El cuarto gráfico muestra los escaneos en curso (instancias en paralelo): escaneos de dispositivos del portal, escaneo profundo del portal y escaneos y trabajos RCE en agentes relay (los notifica el agente desde la versión 2.1.8; escanea hasta 10 dispositivos a la vez, variable `SYSMON_SCAN_WORKERS`, como máximo 100). Los agentes en hosts se ejecutan brevemente desde cron, así que para ellos el gráfico solo muestra cuántos se han comunicado en la última hora.

Las alertas menores (nivel bajo) de comandos ejecutados por el propio escaneo de SIEMDB no crean incidentes; las de nivel medio o superior siempre los crean. Una alerta menor cerrada y sin dirección del atacante no vuelve como incidente nuevo durante 24 horas: las siguientes se suman a la cerrada. Cuando sube el nivel de un incidente abierto, las notificaciones y automatizaciones con un umbral más alto se ejecutan otra vez para él.

En cualquier lista de incidentes puede marcar filas y elegir **Cambio masivo**: **Establecer estado** (para «mitigado» y «riesgo aceptado» se requiere una nota; una nota vacía no borra las existentes), **Establecer nivel** (una detección posterior de nivel más alto lo volverá a subir) o **Eliminar incidentes** (solo administradores, en cualquier estado). Solo se cambian los incidentes que puede editar. Si el problema de un incidente eliminado persiste, la próxima detección crea uno nuevo: así el portal lo vuelve a comprobar.

Ve un incidente quien puede ver el dispositivo y tiene activado **Incidentes** en su perfil (por defecto, solo el administrador). Las contraseñas de las órdenes se ocultan, pero los registros pueden contener otros datos sensibles.

### Cambio de paquetes instalados

El portal también genera un incidente cuando el agente envía una lista de paquetes distinta de la anterior (añadidos, eliminados, versiones cambiadas). El nivel – o «no notificar» – se elige en la sección **Reacción a los incidentes**; por defecto «bajo». Un incidente abierto por host recoge los cambios posteriores, y el historial completo está en la pestaña «Versiones y software» del host. Este incidente no necesita OpenSearch.

### Inicios de sesión del propio portal

El portal y los agentes relay inician sesión en los dispositivos en cada escaneo, por lo que los registros SSH muestran constantemente inicios correctos como `Accepted password for <usuario> from <dirección>`. En la sección **Inicios de sesión del propio portal** introduce las direcciones desde las que se conectan el portal y los agentes (una dirección IP o red CIDR por línea; tras un espacio, una descripción opcional). El portal también las aprende solo: un inicio correcto con el usuario de escaneo durante el escaneo del portal a ese dispositivo (hasta 5 minutos antes de que termine) añade la dirección a la lista **Aprendidas automáticamente**. Del mismo modo se omiten los escaneos de red propios: cuando el host del portal tiene auditd, el `nmap` que lanza el portal (escaneo de red, escaneo profundo, comprobación de disponibilidad) no crea un incidente «HackTool Execution». Solo cuenta exactamente el mismo comando en el mismo momento; cualquier otra ejecución de un programa así se notifica.

Un inicio de sesión correcto desde esa dirección con el usuario con el que el portal o un agente escanea ese dispositivo no crea un incidente, y el análisis de IA (general y del incidente) sabe que es un escaneo normal. Los inicios fallidos desde estas direcciones y los de otros usuarios se siguen notificando. Cierra a mano los incidentes ya abiertos sobre esos inicios de sesión.

**Por qué una automatización hizo o no hizo algo:** en el incidente, pestaña «Resumen», abajo está la lista «Ejecuciones de automatización». El enlace abre la ejecución paso a paso.
