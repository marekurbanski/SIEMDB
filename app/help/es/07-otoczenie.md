# Escaneo del entorno y hosts descubiertos
<!-- grupa: Escaneo | opis: Hosts que los dispositivos escaneados ven en la red: qué se sabe de ellos y cómo convertirlos en elementos del inventario. -->

Cada dispositivo escaneado conoce su entorno: la tabla ARP, las concesiones DHCP, la tabla MAC, los vecinos LLDP/CDP. El escaneo del entorno comprueba esos hosts y los reúne en la lista `Red → Hosts descubiertos`.

## Cómo funciona

Un dispositivo con la opción «Usar este dispositivo para escanear el entorno» marcada (activada de forma predeterminada) hace lo siguiente después de cada escaneo:

- **hace ping a la dirección de broadcast** de sus redes y vuelve a leer la tabla ARP; así se descubren hosts con los que el dispositivo no se comunicaba desde hace tiempo (Linux, Proxmox, ESXi, MikroTik, Cisco, FortiGate, cada uno con su propio comando; Windows solo lee `arp -a`). Afecta a redes IPv4 de tamaño /30 a /16, como máximo 8 redes por dispositivo; se puede desactivar en [Configuración](help:ustawienia),
- **hace ping desde su lado** a los hosts que ve (MikroTik, Linux, Proxmox, ESXi, FortiGate por SSH o Telnet),
- el portal, o una sonda, **comprueba los puertos TCP habituales** (36 puertos, como máximo 40 hosts por pasada, cada dirección no más de una vez cada 12 horas),
- el sistema **supone el tipo y el sistema** del host a partir del TTL, los puertos abiertos, los banners, el nombre y el fabricante de la tarjeta de red.

> El escaneo normal es deliberadamente suave: no recorre subredes enteras, no usa UDP y no inicia sesión en ningún sitio. Un reconocimiento más preciso lo ofrece el escaneo profundo, que se activa aparte para los hosts elegidos.

Un puerto **902 (vmware-auth)** abierto indica un hipervisor VMware ESXi, aunque los demás indicios (SSH, TTL 64) apunten a Linux. Excepción: un host con puertos de Windows; ahí el 902 es VMware Workstation.

## Reconocimiento por certificado y dirección MAC

Cuando un host tiene un puerto web abierto, el portal – o la sonda o el agente relay que comprobó los puertos – lee lo que el propio dispositivo informa:

- **443 y 8443** – el certificado TLS (nombre CN, organización O, unidad OU, emisor); si el certificado no dice nada, también la cabecera `Server` y el título de la página por HTTPS,
- **80 y 8080** – la cabecera `Server`, el nombre de la ventana de inicio de sesión y el título de la página.

El resultado aparece en la columna del banner del puerto. La organización «Fortinet» indica un dispositivo Fortinet, y un CN que empieza por `FGT`, un FortiGate (`FAZ` – FortiAnalyzer, `FMG` – FortiManager, `FAP` – FortiAP). Se reconocen, entre otros, Fortinet, MikroTik, Cisco, Aruba, Huawei, Digi, Palo Alto, TP-Link, VMware, Proxmox, Juniper, Ubiquiti, Sophos, SonicWall, Synology, QNAP, Dell iDRAC y HPE iLO. El certificado es la respuesta del propio dispositivo, por lo que determina el **fabricante, sistema y tipo** con más peso que el TTL, los puertos o el fabricante de la tarjeta.

Un host sin nombre recibe el nombre del CN del certificado (p. ej. el número de serie del FortiGate), salvo que sea una dirección IP, un nombre con asterisco o un nombre predeterminado (`localhost`, certificado autofirmado de Cisco, dominios de acceso de routers domésticos).

Si no hay puerto web o no dice nada, queda la **dirección MAC**: el portal conoce los prefijos de tarjetas del registro público IEEE para varias decenas de fabricantes de equipos de red, servidores, virtualización, impresoras, cámaras e IoT. El fabricante de la tarjeta sugiere el tipo (p. ej. Fortinet y Palo Alto – cortafuegos, MikroTik, Juniper y Digi – router), pero es el indicio más débil.

## Redes detrás de un router (redes adicionales)

Un dispositivo escaneado por SSH (Linux, Proxmox) puede explorar por sí mismo redes a las que tiene ruta, aunque el portal y el agente relay no la tengan. Ejemplo: portal → agente relay → equipo `10.0.0.4` → router con NAT → red `192.168.10.0/24`. Solo el equipo `10.0.0.4` llega a esa red.

1. **Agentes de escaneo** → edita el dispositivo (aquí `10.0.0.4`).
2. En el campo **Redes adicionales que explorar desde este dispositivo** escribe las redes, una por línea, p. ej. `192.168.10.0/24`.
3. Guarda. En cada escaneo de este dispositivo (desde el portal, una sonda o a través de un agente relay) el propio dispositivo hace ping a cada dirección y después comprueba los puertos TCP habituales de los hosts que respondieron. Bajo el campo puedes fijar **Procesos a la vez** (varios procesos, cada uno en direcciones distintas, por una sola conexión SSH; ningún host se comprueba dos veces) y **Como máximo cada** (si desde el último barrido ha pasado menos tiempo, el escaneo lo omite; 0 = en cada escaneo). Los campos vacíos usan los valores por defecto de Ajustes.

Los hosts aparecen en **Hosts descubiertos** y sus puertos tienen el origen «dispositivo NOMBRE». Se admiten redes IPv4 (también direcciones públicas usadas dentro de la red), de /16 a /32, hasta 65 536 direcciones por dispositivo. Con `fping` en el dispositivo, una red /16 tarda alrededor de un minuto; sin él, unos minutos. El ping tiene un límite de 7 minutos; lo que no termine se indica en las observaciones del escaneo. Los puertos los comprueba `bash` (`/dev/tcp`) o `nc`, como máximo 128 hosts por escaneo. No habrá direcciones MAC (no atraviesan un router) y el dispositivo no encontrará los hosts que no responden al ping. En los puertos abiertos el dispositivo lee también el banner del servicio (p. ej. la versión de SSH), el certificado TLS (`openssl`) y la página web (`curl`, o sin él `openssl`, `bash` o `nc`), de modo que el nombre del certificado, el fabricante y el tipo de dispositivo se reconocen igual que en un escaneo desde el portal.

### Conexión a través de un dispositivo (salto)

Los hosts de esa red también se pueden escanear con inicio de sesión y abrir una consola hacia ellos, a través del mismo dispositivo:

1. **Agentes de escaneo** → **Añadir dispositivo**: la dirección del host detrás del router (p. ej. `192.168.10.20`), el tipo, una conexión SSH, Telnet o SNMP y el usuario y la contraseña de ese host.
2. En el campo **Conexión a través de dispositivo (salto)**, elige el dispositivo intermedio (aquí `10.0.0.4`).
3. Guarda y pulsa **Actualizar**.

El escáner inicia sesión primero en `10.0.0.4` y desde allí sigue: SSH va por un túnel SSH, Telnet por un reenvío de puerto y SNMP mediante un breve script de Python que se ejecuta en `10.0.0.4` solo durante el escaneo (se necesita `python3`). Lo escanea el mismo escáner que el dispositivo intermedio (portal, sonda o agente relay), así que el campo «Escaneado por» se ignora. Puede hacer de intermediario un Linux o Proxmox escaneado por SSH que no se conecte a su vez a través de otro dispositivo.

Los botones de consola SSH y Telnet de ese host llevan la nota «a través de NOMBRE». Lo mismo ocurre con los hosts encontrados en redes adicionales. En el dispositivo intermedio inicia sesión el portal (o el agente relay) con los datos guardados para ese dispositivo; el usuario y la contraseña del host se escriben en el terminal como siempre. La consola no funciona a través de un dispositivo escaneado por una sonda. A través de un agente relay tampoco funciona SNMP v3.

## Escaneo profundo

El escaneo profundo examina a fondo un host desde la red. Cada host tiene el ajuste **Escaneo profundo**, que de forma predeterminada es «No».

| Qué hace | De dónde procede la información |
|---|---|
| comprueba unos 200 puertos TCP y lee los saludos de los servicios | prueba integrada; funciona siempre |
| descarga la página principal de los servicios web: servidor, título, certificado | prueba integrada |
| pregunta a la interfaz de VMware la versión exacta y el número de compilación de ESXi / vCenter | prueba integrada (información disponible sin iniciar sesión) |
| comprueba SNMP: versiones v1 / v2c / v3 y la descripción del dispositivo | prueba integrada; los nombres de *community* que se comprueban se establecen en Configuración |
| reconoce las versiones de los servicios en los 1000 puertos más comunes (`nmap -sV`) y el sistema por su forma de responder a los paquetes (`-O --osscan-guess`) | nmap, solo si está en la imagen de la aplicación |

Cómo usarlo:

- **Columna «Escaneo profundo»** de la lista: la casilla activa o desactiva la repetición para el host, y al lado se ve el estado (en cola, en curso, fecha del último escaneo).
- **De forma masiva**: seleccione filas → «Cambio masivo» → «Escaneo profundo – activar / desactivar / ejecutar ahora».
- **Escanear a fondo ahora**: botón en la fila, en la ficha del host y en la ficha del elemento del inventario, pestaña **Puertos**; es un escaneo único, independiente del ajuste.
- El resultado (puertos con versiones de programas, páginas web, SNMP, el sistema reconocido con su justificación) está en la ficha del host y en la pestaña Puertos del elemento. Los puertos pasan también a la lista de puertos con el punto de observación «escaneo profundo (portal SIEMDB)».

El sistema reconocido sustituye a la suposición normal, salvo que lo haya confirmado usted o que el host sea un elemento del inventario ya escaneado. Lo que más cuenta es lo que el dispositivo dice de sí mismo (VMware, SNMP), después los servicios reconocidos y, por último, la huella de la pila de red, que puede engañar (ESXi se parece a FreeBSD).

**SNMP detectado.** Si un host respondió a SNMP v1 / v2c con uno de los nombres de *community* comprobados (`public` de forma predeterminada; la lista se establece en Configuración) y aún no se escanea, en la lista aparece la marca **¿SNMP?**, y la ficha del host pregunta si se quiere añadir a `Agentes de escaneo`. Al hacer clic en «Sí, añadir» se crea un dispositivo escaneado por SNMP (el tipo se elige según la descripción: Cisco, MikroTik, FortiGate u otro dispositivo de red) y se inicia de inmediato el primer escaneo. Sin un clic no se añade nada. Para los hosts que en el inventario son un servidor o una máquina virtual, el portal no lo propone: el escáner SNMP describe dispositivos de red.

**Reconocimiento por certificado y SNMP.** El escaneo profundo lee el nombre del producto del certificado TLS (p. ej. `OU = FortiAnalyzer`) y de la descripción SNMP, así que un dispositivo como FortiAnalyzer obtiene su sistema y tipo sin corrección manual. El fabricante por sí solo (p. ej. «Fortinet»), sin nombre de producto, establece solo el sistema, no el tipo. Una máquina virtual cuyos datos proceden solo del hipervisor (sin escaneo con agente) cede ante el resultado del escaneo profundo; la confirmación manual sigue teniendo prioridad.

**Sobrescribir con datos del escaneo profundo.** Si un host tiene un elemento en el inventario y quiere que el sistema y el tipo procedan del escaneo, en la ficha del host está el botón «Sobrescribir con datos del escaneo profundo» (requiere un resultado de escaneo). Abre una ventana donde solo se ven los campos distintos de los actuales (Sistema, Tipo, Fabricante por SNMP, Nombre de host (SNMP)): el valor actual junto al valor del escaneo. El fabricante (de SNMP o del campo O= del certificado TLS) se rellena solo si la entrada aún no lo tiene; la ficha del host muestra Fabricante y Modelo por separado. Los campos marcados reciben el valor del escaneo y los no marcados no cambian; el inventario ya no revierte estos datos. El botón «Volver a los datos del inventario» restaura los datos del inventario. La sobrescritura afecta solo a la entrada de la lista de hosts descubiertos: el propio elemento del inventario (p. ej. una máquina virtual) no cambia.

El escaneo profundo se ejecuta en procesos aparte, en paralelo con los escaneos normales. El número de procesos, el intervalo de repetición y el límite de tiempo por host se establecen en [Configuración](help:ustawienia). Los hosts con «Sí» se vuelven a escanear cada cierto número de días; los ignorados, nunca.

> El escaneo profundo es claramente visible en la red y en los registros de los dispositivos escaneados (cientos de conexiones en poco tiempo). Actívelo para los dispositivos que administra. Solo funciona con direcciones IPv4 normales de hosts, no cambia nada y no intenta iniciar sesión.

## Lista de hosts descubiertos

La lista se abre en la pestaña **Todos**; las demás la limitan a los hosts nuevos (desconocidos), los que están en el inventario y los ignorados.

Las columnas muestran la dirección, la MAC y el fabricante, el nombre (de DHCP, DNS, comentarios ARP), el tipo y el sistema supuestos, el resultado del ping, los puertos abiertos, qué dispositivo ve el host y la asignación a empresa, proyecto y etiquetas.

Con un host se puede:

| Acción | Efecto |
|---|---|
| Confirmar la suposición | el tipo y el sistema se recuerdan: los siguientes escaneos no los sobrescriben |
| Crear un elemento | se crea un dispositivo de red, un servidor o una VM con los datos del host |
| Vincular a uno existente | el host se vincula a un elemento que ya está en el inventario |
| Ignorar | el host desaparece de la lista de «nuevos» y deja de comprobarse |
| Escanear a fondo ahora | un escaneo único y a fondo del host; véase «Escaneo profundo» |
| Añadir al escaneo | tras introducir el usuario y la contraseña, el host pasa a «Agentes de escaneo» (SSH, Telnet, SNMP o API). El tipo y la conexión se sugieren, y «Quién escanea» y el salto se basan en quién descubrió el host: un host de una red adicional de un Linux / Proxmox se conecta a través de ese dispositivo; un host visto por un agente relay o una sonda, a través del mismo escáner |

- Un doble clic en «suposición» abre una ventana para confirmar o corregir rápidamente el tipo y el sistema.
- Varios hosts a la vez: seleccione filas y use «Cambio masivo». La operación **Acceso de escaneo: añadir** añade todos los hosts seleccionados con el mismo usuario y contraseña; elige el escáner y el salto para cada uno por separado, como el formulario individual. Los hosts que ya se escanean no cambian.

### Después de añadir al escaneo

- Si el escaneo termina bien, el host apunta de inmediato al elemento creado a partir de él (VM, servidor, dispositivo) y pasa a la pestaña «En el inventario». Los puertos y las asignaciones dadas antes pasan a ese elemento.
- La tarjeta «Escaneo de este host» de los detalles muestra el estado del último escaneo. Con el estado **«último escaneo con observaciones»** se ve debajo el texto de las observaciones (p. ej. un escaneo sin permisos de root), y el botón **Registro del último escaneo** abre la ejecución completa en «Agentes de escaneo».
- La columna **CVE** de la lista y la fila «Vulnerabilidades (CVE)» de los detalles muestran el estado del elemento al que pertenece el host; véase [Vulnerabilidades (CVE)](help:podatnosci). El escaneo del entorno por sí solo no conoce las versiones del software, así que un host sin elemento no tiene estado.

## Un host que ya está en el inventario

Si un host descubierto pertenece a un elemento que se ha escaneado (SSH, Telnet, API, SNMP o agente), las suposiciones no hacen falta:

- el sistema, el tipo, **el fabricante y el modelo** proceden del elemento y llevan la marca «seguro» con el origen (p. ej. «escaneo del dispositivo»),
- esos datos sustituyen también a una confirmación manual: son la respuesta del propio dispositivo, actualizada en cada escaneo,
- un host sin nombre recibe el nombre del elemento.
- excepción: una máquina virtual conocida solo por el hipervisor (sin escaneo con agente) no sobrescribe la confirmación manual, p. ej. MikroTik CHR, que ESXi indica como «Other Linux».

**Router en una máquina virtual.** Cuando guarda un host vinculado a una máquina virtual como router, switch o firewall, pasa a **dispositivos de red**: el portal lo vincula al dispositivo con la misma dirección de gestión o crea uno nuevo (con el nombre de la máquina). La máquina se queda en el inventario, porque sigue funcionando en el hipervisor, y ambos elementos reciben en sus notas una referencia mutua. Para un host guardado así antes, use el botón **Mover a dispositivos de red**.

**Eliminar un host junto con el inventario.** Cuando el host tiene un elemento vinculado o en el inventario hay elementos con su dirección IP (máquina virtual, dispositivo de red, servidor, hipervisor), el botón **Eliminar host** abre una ventana con su lista. Los elementos marcados se eliminan de forma permanente junto con el host, cada uno con lo que solo le pertenece; desmarque los que deben quedarse. Una máquina virtual vuelve en el siguiente escaneo del hipervisor si sigue en él.

**Eliminación masiva: borrón y cuenta nueva tras cambiar el direccionamiento.** Seleccione hosts en la lista (incluso todos) y en los cambios masivos elija **Eliminar hosts y todo lo relacionado**. Primero se abre una vista previa y nada desaparece antes de confirmar. Se eliminan: las entradas de los hosts; los elementos del inventario con esas direcciones (dispositivos de red, servidores, hipervisores con sus máquinas, máquinas virtuales; cada uno se puede desmarcar); los accesos de escaneo con usuario y contraseña; los datos de acceso en los agentes relay; los informes de agentes instalados (el agente antiguo queda bloqueado para que no vuelva con el direccionamiento antiguo); los hosts detectados solo por los dispositivos que se eliminan; las entradas de direcciones IP y las redes en las que no queda nada. Un agente relay instalado en un host eliminado solo se propone y está desmarcado por defecto, porque sin él no se puede seguir escaneando. Antes de una eliminación grande haga una copia de la base de datos.

El fabricante y el modelo se ven bajo el tipo y el sistema en la lista y en la ficha del host. El fabricante de la tarjeta de red (por la dirección MAC) se mantiene junto a la dirección MAC.

## Ficha del host

Al hacer clic en un host se abre su ficha en lugar de la lista (vuelva con el botón «Hosts descubiertos»). La primera pestaña, **Host**, contiene los datos de la detección: dirección, MAC, sistema y tipo, puertos, observaciones, confirmación, asignación, escaneo profundo y consola.

Cuando el host está vinculado a un elemento del inventario, a su lado aparecen **las pestañas de ese elemento**, las mismas que en su ficha: datos y edición, proyectos, tareas, documentación, disponibilidad, seguridad, consola, RCE, ubicación, personas y licencias, fotos, monitorización. Algunos datos se repiten en la pestaña «Host»: allí se ve lo que vio el escaneo y en las pestañas del elemento lo que hay en el inventario. Al guardar en las pestañas del elemento se pasa a la ficha del elemento.

Un host sin elemento tiene la pestaña **Inventario**: crear un elemento a partir de este host o vincularlo a uno existente. El elemento no necesita acceso al dispositivo; tras crearlo vuelve a la ficha del host, ya con las pestañas del elemento.

**La misma dirección en segmentos distintos significa dispositivos distintos.** El portal une entradas por dirección IP solo dentro de un mismo segmento de red y cuando las direcciones MAC no se contradicen. La dirección de un contenedor se une con el contenedor solo cuando el host fue visto únicamente por el servidor en el que funciona el contenedor. En caso de duda quedan dos entradas separadas.

## La misma dirección MAC = el mismo host

Las entradas con la misma dirección MAC son un solo dispositivo con varias direcciones IP: un router o servidor en varias redes, o un host que recibió una dirección nueva por DHCP. La lista las marca con «mismo host ×N», y la ficha del host indica las demás direcciones.

- Si una de estas entradas está vinculada a un elemento del inventario, las demás se vinculan a él automáticamente.
- Si ninguna está vinculada y una tiene el tipo y el sistema confirmados manualmente, las demás los heredan.

Una dirección MAC no se tiene en cuenta cuando no demuestra nada: direcciones de puertas de enlace virtuales (VRRP, HSRP, GLBP), direcciones de grupo y una MAC con la que se ven más de 8 direcciones (un router que responde por otras direcciones). La coincidencia por MAC funciona dentro de una misma red: desde detrás de un router se ve la MAC del router, no la del host.

## Unir hosts

`Red → Unir hosts` reúne las entradas que son el mismo dispositivo y las une en una sola.

| Grupo | Cuándo se crea | Valoración |
|---|---|---|
| misma dirección MAC | dos o más entradas con una misma MAC | seguro |
| mismo elemento del inventario | entradas vinculadas a un mismo elemento (un router en varias redes, un servidor con varias tarjetas) | seguro |
| mismo nombre de host | el mismo nombre con distintas MAC | por comprobar; p. ej., varios puntos de acceso con el mismo nombre son dispositivos distintos |

Cómo unir:

1. En un grupo seleccione las entradas que quiere unir y marque la **principal**: su dirección IP será la dirección del host. El sistema sugiere la entrada vinculada a un elemento, que responde al ping y que tiene más datos.
2. **Unir seleccionados** une el grupo; **Unir todos los seguros** lo hace con todos los grupos valorados como seguros.

Qué ocurre con los datos:

- los campos vacíos de la entrada principal (MAC, nombre, descripción, fabricante, modelo, empresa) se completan con las demás entradas; un nombre como «localhost» cede ante uno real,
- el sistema y el tipo proceden de la entrada que más sabe por un escaneo: datos seguros del escaneo de un elemento → escaneo profundo → confirmación manual → suposición; a igual rango gana la descripción más completa,
- se conserva el resultado más reciente del escaneo profundo, las notas se combinan y el ajuste «Escaneo profundo» sigue activado si lo tenía alguna de las entradas,
- los puertos (en sus propias direcciones), las observaciones de los dispositivos, las asignaciones y las conexiones detectadas pasan a la entrada principal,
- bajo cada grupo se ve de antemano qué se completará y desde qué entrada.

Las direcciones de los duplicados eliminados se convierten en **direcciones adicionales** de la entrada principal: se ven en la lista bajo la dirección IP y en la ficha del host, y los siguientes escaneos no crean entradas nuevas para ellas. La tabla «Ya unidos» permite **separar** una dirección: vuelve de inmediato como entrada independiente en la lista de hosts descubiertos (con la MAC y el nombre del momento de la unión) y, si un elemento del inventario tiene esa dirección, vinculada a él. La unión en sí no se puede deshacer: los datos combinados se quedan en la entrada principal.

Un grupo con entradas que pertenecen a **distintos** elementos del inventario se marca como conflicto y no se puede unir hasta que se corrijan los vínculos.

### Fusión manual

Cuando el sistema no ha formado un grupo por sí solo (otra MAC, otro nombre), usa la tarjeta **Fusionar manualmente** en la parte superior de la página:

1. Busca por dirección IP, nombre de host, MAC, descripción o dirección adicional (al menos 2 caracteres).
2. Marca los hosts descubiertos que son el mismo dispositivo e indica el **principal**.
3. Si hace falta, elige el **elemento del inventario** (dispositivo de red, máquina virtual, servidor físico o hipervisor) al que debe vincularse la entrada principal.
4. Haz clic en **Unir seleccionados**.

Bastan dos hosts descubiertos, o un host y un elemento del inventario; en ese caso el host solo se vincula. Los hosts vinculados antes a otro elemento se desvinculan de él; el elemento sigue en el inventario. Los hosts y elementos marcados como **duplicado** no se desvinculan, sino que se fusionan.

**Duplicado en el inventario.** Cuando el mismo dispositivo está dos veces en el inventario (p. ej. dos dispositivos de red), elige el elemento que **se queda** y marca el otro como **duplicado**. El duplicado se elimina y todo lo que apuntaba a él – hosts descubiertos, proyectos, etiquetas, personas, documentos, accesos y escaneos, historial, gráficos, incidentes, elementos dependientes – pasa al elemento que se queda. Los campos vacíos se completan con los del duplicado. Los detalles leídos por los escaneos (interfaces, particiones, cuentas, paquetes) se quedan con el elemento que ya los tiene. La columna **Entradas que pasarán** muestra cuántos datos se trasladarán. Basta con buscar ambos elementos por nombre; entonces no hace falta marcar hosts. Si llegas desde la lista de hosts descubiertos y los hosts marcados estaban vinculados a elementos distintos del mismo tipo, el duplicado ya aparece marcado. La fusión queda en el registro de acciones; no se puede deshacer.

**Los duplicados del inventario se detectan solos.** Cuando la dirección de un elemento ya es una dirección (principal o adicional) de un host descubierto vinculado a otro elemento del mismo tipo – normalmente tras unir hosts que tenían cada uno su propio elemento –, arriba de esta página aparece la tarjeta **Duplicados en el inventario**, y la lista de elementos (p. ej. dispositivos de red) muestra un botón con su número. **Revisar y fusionar** abre «Fusionar manualmente» con ambos elementos y el duplicado ya marcado. También puedes marcar duplicados en la lista de dispositivos de red, servidores físicos o hipervisores y elegir en **Cambios masivos** la operación **Fusionar – es el mismo dispositivo**: el primero marcado se conserva y los demás quedan marcados como duplicados (las máquinas virtuales tienen su propio «Unir: es el mismo host»). El botón **Unir** encima de la lista hace lo mismo: se activa al marcar al menos dos filas.

También puedes marcar varios hosts en la lista de **hosts descubiertos** y elegir en **Cambios masivos** la operación **Unir – es un solo dispositivo**. Se abre la misma tarjeta con los hosts ya marcados y los elementos del inventario sugeridos (vinculados a ellos o que coinciden con su dirección o nombre); el host vinculado al inventario queda preseleccionado como entrada principal. Nada cambia hasta que pulses **Unir seleccionados**.

## Asignación a empresa y proyecto

Un host desconocido recuerda su asignación; cuando se crea un elemento a partir de él o un escaneo lo relaciona con uno existente, la asignación pasa a ese elemento. Un host que ya está en el inventario muestra las asignaciones de su elemento.

## Detectado por

La columna y el campo **Detectado por** (hosts detectados, dispositivos de red, servidores, hipervisores, VM y redes) indican de dónde vienen los datos: **Portal** (escaneo desde el portal), **Sonda** con su nombre, **Relay** con el nombre del agente relay o **Agente** con el nombre del host donde funciona el agente. Al pasar el ratón se ve a través de qué dispositivo u objetivo de escaneo. Una VM recibe también la fuente de su hipervisor y una red las fuentes de los hosts detectados en ella.

## Puertos y puntos de observación

La pestaña **Puertos** de la ficha del elemento y la lista `Aplicaciones → Puertos y servicios detectados` muestran los puertos con la información «visto desde»: desde el portal, desde una sonda concreta o notificado por un agente en el propio host. El mismo puerto puede estar abierto desde una red y no verse desde otra.

## Conexiones detectadas

Cuando un dispositivo de red ve la dirección MAC de un host, el sistema registra por qué puerto y VLAN está conectado el host. Así, los elementos conocidos quedan en las VLAN correctas, en «Conexiones (cables)» aparecen entradas automáticas y el mapa por capas dibuja esas conexiones.
