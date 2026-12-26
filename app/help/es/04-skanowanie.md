# Escaneo de dispositivos
<!-- grupa: Escaneo | opis: Añadir dispositivos para escanear por SSH, WinRM, Telnet, API o SNMP, programación, registro y contraseñas. -->

`Agentes de escaneo` es el lugar donde se indican los dispositivos; el sistema se conecta a ellos por sí solo y rellena el inventario: hardware, sistema y versiones, interfaces, VLAN, direcciones, máquinas virtuales, vecinos en la red. Un escaneo solo lee datos: no cambia la configuración de los dispositivos.

## Añadir un dispositivo

El formulario se abre desde el menú `Ajustes → Agentes → Añadir dispositivo` o con el botón situado sobre la lista; guardar y **Cancelar** devuelven a la lista. Al final de la edición de un host Linux están también las herramientas de seguridad ([SIEM](help:siem)). Debajo de la lista de dispositivos está la tabla **Informes de los hosts**: resultados de escaneos y agentes, no ajustes.

**Directamente desde la ficha del elemento.** Los dispositivos de red, servidores físicos, hipervisores y máquinas virtuales tienen en la pestaña **Resumen** la tarjeta **Escaneo de este dispositivo**: elija el tipo y la conexión, introduzca usuario y contraseña, y el elemento llega aquí con su dirección de gestión, ya vinculado. Si el acceso ya existe, la tarjeta muestra su estado y el botón **Cambiar usuario y contraseña**. En servidores y máquinas hay además un enlace al agente, que envía el resultado al portal por sí mismo en lugar de usar una contraseña.

Formulario «Añadir dispositivo para escanear»:

1. Elija el **dispositivo** y la **conexión**; el puerto se rellena solo.
2. Introduzca la dirección, el usuario y la contraseña (para la API de FortiGate, un token).
3. Opcionalmente, un nombre, notas y una asignación: empresa, proyecto, etiquetas.
4. **Guardar y escanear** solicita de inmediato el primer escaneo; **Guardar** solo añade el dispositivo.

| Dispositivo | Conexión | Qué se recoge |
|---|---|---|
| Linux | SSH o Telnet | sistema y versión, CPU/RAM, particiones, interfaces, VLAN, puertos, servicios, paquetes, cuentas locales, BIOS y placa base |
| VMware ESXi | SSH | lo mismo, más máquinas virtuales, datastores, vSwitches y grupos de puertos con VLAN, sensores, BIOS del host |
| Proxmox VE | API o SSH | VM y contenedores, almacenamiento, redes, etiquetas VLAN en las tarjetas de las VM |
| Windows | SSH (OpenSSH + PowerShell) o WinRM (puerto 5985 / 5986) | sistema, discos, interfaces, puertos con procesos, servicios, programas instalados, cuentas, Hyper-V |
| Cisco IOS / IOS-XE | SSH, Telnet o SNMP | versión, modelo, número de serie, bootloader, VLAN, puertos access/trunk, direcciones, ARP, CDP |
| MikroTik RouterOS | SSH, API (RouterOS 7), Telnet o SNMP | versión, RouterBOOT, paquetes, interfaces, VLAN, direcciones, rutas, túneles, DHCP, ARP, vecinos, WiFi, volcado de configuración |
| FortiGate | API (token), SSH, Telnet o SNMP | modelo, FortiOS, interfaces, VLAN, direcciones, ARP, redes WiFi |
| FortiManager, FortiAnalyzer (tipo «FortiGate») | SSH | modelo, número de serie, versión, interfaces, rutas, CPU, RAM, disco, modo HA, licencia, dispositivos gestionados, configuración |
| Otro dispositivo de red | SNMP | nombre, descripción, fabricante, modelo, número de serie, firmware, interfaces con direcciones MAC y velocidad, direcciones IP, VLAN (802.1Q), ARP, vecinos LLDP |

### WinRM (Windows sin SSH)

Windows se puede escanear por **WinRM**: PowerShell remoto, activado de forma predeterminada en los sistemas de servidor (puerto 5985 abierto). En `Agentes de escaneo` elija el tipo **Windows** y la conexión **WinRM**; el puerto se sugiere solo.

- **Puerto 5985** (HTTP) – inicio de sesión NTLM; la contraseña no viaja por la red y el contenido de cada mensaje va cifrado con la clave de sesión. **Puerto 5986** (HTTPS) – cifrado con TLS.
- **Cuenta**: un administrador. Una cuenta de dominio se escribe como `DOMINIO\usuario`; una local, solo con el usuario.
- El alcance de los datos es el mismo que por SSH: se ejecuta el mismo script, que solo lee. No hay que instalar nada en Windows.
- Si WinRM está desactivado (típico en Windows 10/11), ejecute en PowerShell como administrador `Enable-PSRemoting -Force`.
- «Rechazó el usuario o la contraseña» con la contraseña correcta y una cuenta local distinta del Administrador integrado suele deberse al UAC remoto (`LocalAccountTokenFilterPolicy`): use una cuenta de dominio o el Administrador integrado.
- No se admite el inicio de sesión con Kerberos ni con certificado; el servidor debe aceptar Negotiate/NTLM (configuración predeterminada).

### Telnet

La conexión **Telnet** funciona igual que SSH (los mismos comandos y el mismo alcance de datos) y está pensada para dispositivos que no tienen SSH. El usuario y la contraseña se introducen como para SSH (en Cisco se usa la misma contraseña para `enable`).

> Telnet no cifra nada: el usuario, la contraseña y los datos leídos viajan por la red en texto claro. Úselo solo en una red de administración de confianza y solo si el dispositivo no admite SSH.

### SNMP

La conexión **SNMP** lee las tablas estándar del dispositivo (puerto 161/UDP), así que funciona también con hardware que el sistema no conoce por su nombre; en ese caso elija «Otro dispositivo de red (SNMP)».

| Versión | Qué introducir |
|---|---|
| v1, v2c | *community*: escríbala en el campo de la contraseña; el usuario queda vacío |
| v3 sin autenticación | solo el nombre de usuario |
| v3 con autenticación | usuario, contraseña y algoritmo: MD5, SHA o SHA-224/256/384/512 |
| v3 con cifrado | además, contraseña y algoritmo de cifrado: DES, AES-128, AES-192, AES-256 (para Cisco, las variantes AES-192-C / AES-256-C) |

Por SNMP no se puede leer todo lo que está disponible por SSH: no hay volcado de configuración, túneles, concesiones DHCP ni redes WiFi. Si el dispositivo tiene SSH o una API, elija esa opción y deje SNMP para el resto.

> Un escaneo no cambia nada, pero la cuenta debe poder iniciar sesión y leer la configuración. En MikroTik puede no bastar una cuenta de solo lectura: el ping al entorno requiere el permiso `test`, y el volcado de configuración, permisos más amplios. En Linux el escaneo prueba por orden: la cuenta root, sudo sin contraseña y sudo con la contraseña de la cuenta de escaneo (el registro del escaneo indica qué funcionó). Sin ninguno de ellos, parte de los datos (procesos de los puertos, firewall) estará incompleta. El escaneo omite lo que la cuenta no puede leer y lo anota en el registro.

## Este portal como dispositivo de escaneo

La tarjeta **Este portal** en la página de agentes de escaneo. Al marcar «Usar este portal como dispositivo de escaneo», el portal examina por sí mismo las redes indicadas, con el mismo ritmo que el escaneo de dispositivos:

1. hace ping a cada dirección (en su propia red local pregunta por ARP, así que también ve los hosts que no responden al ping),
2. lee los nombres del DNS,
3. comprueba los puertos TCP habituales: como máximo 40 hosts por pasada y cada dirección no más de una vez cada 12 horas.

No inicia sesión en los hosts ni necesita contraseñas. El resultado está en [Hosts descubiertos](help:otoczenie), filtrando por «portal SIEMDB». Un host que deja de responder permanece en la lista con esa indicación.

Indique redes IPv4 (también direcciones públicas usadas dentro de la red) de /20 a /32, como máximo 16 redes y 4096 direcciones. El portal sugiere sus propias redes cuando funciona en la red del host. En la red de Docker (también en macOS y Windows) no se ven las direcciones MAC ni los hosts que no responden al ping.

## Escaneo a petición y programado

- **Actualizar** junto a un dispositivo solicita un escaneo; se ejecuta en segundo plano en unos segundos, y la columna «Estado» muestra «en cola», «escaneando…» y el resultado. La página se actualiza sola.
- **El escaneo automático** abarca todos los dispositivos activos cada 15 minutos (exactamente a las :00, :15, :30 y :45). Su estado se ve en la cabecera de la lista de dispositivos. De estos escaneos salen los gráficos de uso y el historial de disponibilidad.
- **Escaneos a la vez** (`Ajustes → General → Escaneo de dispositivos`, 4 por defecto, como máximo 500): el portal escanea a la vez tantos dispositivos, cada uno en un proceso aparte. Con muchos dispositivos, una pasada completa dura varias veces menos. El portal reduce el número por sí mismo si la base de datos no admite tantas conexiones (`max_connections` menos 40).
- **Intervalo mínimo entre escaneos** (en el mismo lugar, 10 minutos por defecto, 0 = sin límite): un pase automático omite un dispositivo escaneado hace menos de esos minutos, para no cargarlo con inicios de sesión demasiado frecuentes. «Actualizar» manual escanea siempre al instante.
- Un dispositivo con la nota «sonda: …» lo escanea una sonda situada en su red, no el portal; véase [Sondas](help:sondy).

## Resultado, registro y diagnóstico

- La columna **Vínculo** apunta al elemento del inventario creado o actualizado por el escaneo.
- El botón **Registro del último escaneo** muestra su desarrollo paso a paso.
- Si falla un inicio de sesión SSH, el registro contiene la respuesta completa del dispositivo, la conversación con el servidor SSH (versión, métodos de inicio de sesión ofrecidos) y una conclusión: host inaccesible, sin algoritmos comunes, contraseña rechazada o inicio de sesión con contraseña desactivado. Si se rechaza la contraseña, el registro describe la contraseña guardada sin revelar su contenido (número de caracteres, espacios al final).

## Asignación establecida en el dispositivo

La empresa, el proyecto y las etiquetas elegidos en el formulario se aplican a todo lo que encuentra el escaneo: el propio dispositivo, el servidor y las VM de un hipervisor, los hosts del entorno.

- La asignación se aplica **una sola vez** por elemento: lo que después quite manualmente no vuelve.
- Si cambia la asignación en un dispositivo, el siguiente escaneo la aplica de nuevo a todos los elementos encontrados.

## Contraseñas

- Las contraseñas de los dispositivos se cifran en la base de datos con la clave del archivo `app/storage/scan_secret.key`. **Haga una copia de este archivo**: si se pierde, habrá que volver a introducir las contraseñas.
- Los caracteres especiales de una contraseña (`!`, `$`, un espacio) no se modifican.
- Los usuarios y contraseñas introducidos aquí los usa solo el escáner: no se ven en «Accesos» ni en la ficha del elemento, y no se pueden consultar en ningún sitio. Solo se pueden sustituir por otros nuevos. Los accesos que deben ver las personas se añaden aparte en [Accesos](help:uprawnienia).

## Quitar un dispositivo de la lista

Al eliminar una entrada se borran el historial de escaneos y el informe del agente, pero los elementos del inventario se conservan. A la inversa: al eliminar un elemento del inventario se **desactiva** su acceso de escaneo (conservando la contraseña), para que el siguiente escaneo no vuelva a crear el elemento.
