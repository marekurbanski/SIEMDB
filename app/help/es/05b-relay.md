# Agente relay

<!-- grupa: Agentes | opis: Un agente en Docker en otra red: túnel SSH al portal, escaneos, trabajos y consola a los dispositivos que hay detrás. Dos modos: servidor y cliente. -->

Un agente relay es un contenedor Docker que se instala en una red que el portal no ve. Mantiene un **túnel SSH permanente** con el portal y:

- recibe **registros** (syslog) de los dispositivos de su red y los entrega al portal,
- **escanea** su propia red y sus dispositivos, y envía los resultados al portal por la API a través de este túnel,
- es un **salto**: la consola SSH/Telnet del portal va por el túnel hasta el agente y, desde él, al dispositivo.

Cuando el equipo del agente tiene varias tarjetas de red (p. ej. 10.0.0.5 y 192.168.10.5), el agente recorre **cada red IPv4 en la que tiene una dirección** (también públicas): como máximo 8 redes, cada una hasta /24. Omite las interfaces de Docker y las virtuales. Las direcciones que ve el agente aparecen en la página **Relay**, en la columna «Direcciones IP». También puede escanear dispositivos de una red en la que no tiene dirección (un destino con «Escaneado por: Agente relay»), siempre que tenga ruta hasta ellos.

**Qué recoge el agente.** En sus propias redes, lo mismo que el escaneo del entorno del portal: ping, direcciones MAC de ARP, nombres DNS, puertos TCP habituales con banners y el certificado TLS y la página web en los puertos 443, 8443, 80 y 8080 (de ahí el nombre del host a partir del CN, el fabricante y el tipo, p. ej. FortiGate). Los dispositivos que el agente escanea por SSH o API tienen los mismos datos que al escanearlos desde el portal. Si un dispositivo tiene marcado «Usar este dispositivo para escanear el entorno», el agente comprueba también los hosts de sus tablas ARP y DHCP: les hace ping desde el dispositivo y comprueba él mismo sus puertos. El portal prepara esa lista en un escaneo del dispositivo y el agente la comprueba en el siguiente, así que aparecen en «Hosts descubiertos» un ciclo después.

Los agentes no se comunican entre sí: cada uno está conectado solo al portal.

## Dos modos

| Modo | Quién establece el túnel | Qué abrir en el firewall |
|---|---|---|
| **Servidor** | el portal se conecta al agente | el puerto del agente (se elige al descargarlo, p. ej. 443 o 9443) |
| **Cliente** | el agente se conecta al portal | el puerto del túnel del portal (`SYSMON_TUNNEL_PORT` en el `.env` del portal, 2222 de forma predeterminada) |

El puerto del túnel del portal es distinto del puerto de la página web. Una vez establecido el túnel, ambos modos funcionan igual.
Por el puerto elegido va el protocolo SSH, aunque sea el 443: un firewall que inspeccione el contenido del tráfico puede bloquearlo.

## Descarga e inicio

1. **Configuración → Agentes → Agente relay → Descargar agente**: nombre, modo y dirección. En el modo servidor puede indicar la dirección del agente más tarde en la tabla, como `IP:puerto`.
   En el modo cliente indique la dirección del portal **tal como se ve desde la red del agente**.
2. Opcionalmente, indique las **redes para las que se puede abrir la consola a través del agente**. Campo vacío = todas las que ve el agente.
3. Descomprima el ZIP en una máquina con Docker y ejecute:

```bash
./start.sh     # builds the image and starts the agent (the first time takes a few minutes)
./stop.sh      # stops it
```

En Windows: `start.bat` y `stop.bat`. Registros: `docker logs -f sysmon-relay-NAME`.

**Sin copiar el ZIP:** en lugar de «Descargar ZIP» pulsa **Enlace de instalación**. El portal muestra una orden (versión con `curl` y con `wget`) para pegar en el host del agente:

```bash
curl -fsSk 'http://PORTAL:8080/relay_get.php?t=…&f=tgz' | tar xz && sh sysmon-relay-NAME/install.sh
```

La orden descarga el paquete en el directorio actual y ejecuta `install.sh`. El script pasa solo a `sudo`, comprueba Docker y Docker Compose y, si faltan, los instala (script del fabricante `get.docker.com` y, si falla, los paquetes del sistema; Alpine: `apk`), inicia el servicio Docker y el agente. `install.sh` también está en el ZIP.

- El host debe alcanzar el portal. Si en el campo de dirección aparece `localhost`, escribe la dirección IP o el nombre del portal: la orden se actualiza sola.
- El enlace funciona **una vez** y vale **una hora**; después el paquete desaparece del portal. Contiene las claves del agente: no pegues la orden donde otros puedan verla.
- Generar un enlace (igual que descargar el ZIP) cambia las claves del agente con ese nombre.
- Instalar Docker requiere internet en el host. Funciona en Linux; en Windows y macOS instala Docker Desktop y usa el ZIP.

En Linux el agente funciona en la red del host y ve las direcciones MAC. Docker Desktop (Windows, macOS) no ofrece esa red: los escaneos de dispositivos
y la consola funcionan, pero el descubrimiento de vecinos solo ve la red interna de Docker.

**¿Tiene un agente anterior a la versión 2.0?** En la tabla lleva la nota «agente antiguo: descargue un paquete nuevo». Deténgalo (`./stop.sh` en su directorio
antiguo), descargue un paquete con el mismo nombre e inícielo en un directorio nuevo. Las credenciales y los hosts descubiertos se conservan en el portal.

**Nombre propio.** El identificador del agente (p. ej. `relay-9a1c`) lo asigna el portal y no se puede cambiar. Para saber qué agente es cuál, dele un nombre propio: al descargarlo (campo «Nombre propio (opcional)») o después en la página **Relay**, en la columna «Agente». El nombre aparece en todos los lugares donde elige o ve el agente: «Escaneado por», «Detectado por», la ruta de la consola, la red del agente.

**Redes del agente.** El botón «Redes» junto al agente abre la lista de sus rangos de direcciones. Para cada uno puede establecer la **zona de red** (guardada en la red del inventario: la recibe todo lo de ese rango), la **empresa**, el **proyecto** y la **descripción**. La empresa, el proyecto y la descripción se asignan a los hosts que el agente detecta en esa red (y a sus elementos del inventario) y a los dispositivos que escanea el agente, justo después de guardar y con cada resultado posterior del agente. Se asignan una vez: lo que cambie después a mano no vuelve. Los campos vacíos no cambian nada.

**Redes adicionales (enrutadas).** Por sí mismo, el agente solo explora las redes en las que tiene dirección. Una red alcanzable a través de un router (el agente no tiene dirección en ella, pero sí una ruta) se introduce en la vista «Redes» del agente, en el campo **Redes adicionales (enrutadas)**: una por línea, p. ej. `10.20.0.0/16` y `192.168.10.0/24`. Se admiten redes IPv4 (también direcciones públicas usadas dentro de la red), de /16 a /32, hasta 262 144 direcciones en total (cuatro redes /16); una dirección sin máscara es un único host. El agente recibe la lista en la siguiente detección, hace ping a cada dirección (unas 1000 consultas por segundo, así que una red /16 tarda alrededor de un minuto) y después comprueba los puertos de los hosts que respondieron. Los hosts aparecen en «Hosts detectados» igual que los de su propia red, pero **sin direcciones MAC** (no atraviesan un router). El agente no encontrará los hosts que no responden al ping. Las redes adicionales también aparecen en la tabla de abajo, así que puedes asignarles zona, empresa y proyecto enseguida. El tráfico sale del equipo del agente: el cortafuegos que haya en el camino debe dejar pasar el ping y los puertos comprobados.

## Actualizaciones

El portal recuerda qué scripts tiene cada agente y **envía los nuevos por sí solo** cuando cambian. Si no lo consigue (p. ej. el túnel está caído), lo reintenta cada minuto.
El agente cambia de versión tras terminar los escaneos y trabajos; las consolas abiertas siguen funcionando. Si la nueva versión no se inicia o no puede comunicarse
con el portal, el agente **vuelve a la anterior**, y la tabla muestra el motivo. El portal lo intenta de nuevo al cabo de una hora o cuando haga clic en **Intentar de nuevo**.

- **auto: activado / desactivado** bajo la versión cambia el modo automático; si está desactivado, el envío se inicia con el botón **Actualizar**.
- «descargue un paquete nuevo» significa que ha cambiado el propio contenedor del agente. Ocurre pocas veces, y solo entonces hay que hacer algo en su máquina.

## Ruta al dispositivo (salto)

Los botones de consola (**Hosts descubiertos** → dirección, pestaña **Consola** del dispositivo) indican por dónde irá la conexión: `SSH 22` directamente
desde el portal, `SSH 22 · nombre` a través de un agente. El portal **recuerda la última ruta usada** y la muestra en primer lugar, como botón oscuro.

El campo **Ruta** bajo los botones la fija de forma permanente, p. ej. «siempre a través del agente oficina». Se aplica entonces a la consola y a los scripts RCE.
Si a una dirección llevan varias rutas y aún no se ha elegido ninguna, el script RCE **no se ejecuta** e indica el motivo: la misma dirección en dos
redes puede ser otro dispositivo.

## La misma dirección en dos redes

Cada agente tiene una **red separada**. `192.168.1.1` detrás del agente A y `192.168.1.1` detrás del agente B son dos dispositivos distintos: separados en la lista de hosts
descubiertos, en el inventario, en la consola y en los scripts. Junto a la dirección se ve entonces de qué red procede.

El portal los considera un solo dispositivo únicamente si coincide la dirección MAC o el número de serie.

Si un agente está en la misma red que el portal u otro agente, indíquelo en la columna **Red** de la tabla: «la misma que el portal» o «la misma que el agente X».
Sin esto, los hosts cuya dirección MAC no se ve aparecerán dos veces en la lista. Tras el cambio, el portal une las entradas con las mismas direcciones;
si pertenecen a distintos elementos del inventario, se mantienen separadas.

El escaneo profundo lo hace el portal, así que no funciona para los hosts de la red de un agente. La lista de redes y VLAN es común: la clase `192.168.1.0/24` usada
en dos lugares es allí una sola entrada.

## Registros de los dispositivos

El agente recibe syslog en el puerto 514 (UDP y TCP) y lo pasa por el túnel al portal, que lo envía a rsyslog. El puerto se elige al descargar el paquete; 0 desactiva la recepción. Para cambiarlo después: `SYSMON_SYSLOG_PORT` en el `.env` del agente y, en Docker Desktop, también en `docker-compose.desktop.yml`.

Los comandos listos están en la pestaña **Seguridad** del dispositivo. En Linux el agente comunica su dirección al portal. En Docker Desktop no conoce la dirección del ordenador; indíquela en `Ajustes → SIEM`.

- El puerto 514 puede estar ocupado por el rsyslog de ese ordenador. El agente lo indica en la tabla (columna **Registros**) y lo reintenta cada minuto.
- El puerto debe estar abierto en el cortafuegos del ordenador del agente, pero solo para la red de los dispositivos. Quien pueda enviar a él puede introducir registros falsos.
- Sin túnel, los registros esperan en el disco del agente: hasta 500 000 entradas; después se borran las más antiguas.
- Un agente de un paquete anterior a la versión 2.1 recibe registros en Linux tras la simple actualización de los scripts. En Docker Desktop hay que descargar un paquete nuevo.

## Si se corta el túnel

El agente sigue escaneando con la última lista de dispositivos, y los resultados esperan en su disco (hasta 200 000; después desaparecen los más antiguos). Cuando vuelve el túnel,
llegan al portal con la hora en que se recogieron, así que los gráficos no tienen huecos. La columna **En cola** muestra cuántos resultados esperaban en el último contacto.

## Seguridad

- Inicio de sesión **solo con claves**, sin contraseñas. Cada paquete tiene sus propias claves, y ambas partes conocen de antemano la clave de la otra: nadie puede interponerse.
- Al descargar el paquete de nuevo se cambian las claves: el anterior deja de funcionar.
- La clave del agente abre en el portal únicamente un túnel a tres direcciones de la API: resultados, trabajos y credenciales de **este** agente. No da acceso al shell ni al panel.
- En el agente, el portal solo puede: enviar scripts, preguntar por el estado y abrir una conexión a un dispositivo de las redes permitidas.
- El agente guarda las contraseñas de los dispositivos para los escaneos cifradas en memoria, no en el disco. Una contraseña escrita en la consola SSH pasa cifrada por el agente.
  Sin embargo, el portal no comprueba si ha cambiado la clave SSH del propio dispositivo. **Telnet no está cifrado**: del agente al dispositivo, la contraseña va en texto claro.
- **Bloquear** cierra el túnel de inmediato, junto con las consolas abiertas. **Eliminar** borra además las claves y las credenciales (los hosts descubiertos se conservan).
- Las conexiones de consola quedan en los **Registros** (quién, cuándo, adónde, a través de qué agente) y en el registro del propio agente.

Quien tome el control del portal llegará también a las redes que hay detrás de los agentes. Limítelo con el campo de redes permitidas y con un firewall entre el agente y el resto de la red.

## Configuración del agente (`.env` en el directorio del agente; después `./start.sh`)

| Variable | Significado |
|---|---|
| `SYSMON_ALLOW_NETS` | redes para la consola, p. ej. `192.168.1.0/24,10.0.0.0/8`; vacío = todas |
| `SCAN_INTERVAL_SECONDS` | cada cuánto escanear, en segundos, antes del primer contacto con el portal (después vale el valor del portal) |
| `SYSMON_SCAN_WORKERS` | cuántos dispositivos escanear a la vez antes del primer contacto con el portal (10; después Ajustes o Relay → Redes) |
| `SYSMON_HEALTH_INTERVAL` | cada cuántos segundos hacer la comprobación rápida (ping y puerto) antes del primer contacto con el portal (300, 0 = desactivada; después Ajustes o Relay → Redes) |
| `SYSMON_PORTAL_HOST`, `SYSMON_PORTAL_PORT` | dirección y puerto del túnel del portal (modo cliente) |
| `SYSMON_SSH_PORT` | puerto del agente (modo servidor); en Docker Desktop cámbielo también en `docker-compose.desktop.yml` |

`.env` y el directorio `config` contienen claves: no los comparta. `data` guarda la cola de resultados.

## Credenciales

El usuario y la contraseña de los dispositivos se introducen en **Hosts descubiertos por agentes**. Cada agente recibe solo sus propias entradas.

Un dispositivo que sabe que está detrás del agente también puede añadirlo directamente en `Ajustes → Agentes → Añadir dispositivo`: en **Escaneado por**, elija **Agente relay: nombre**. La dirección debe ser una IP y el tipo uno de los que admite el agente (ESXi, Proxmox, Linux, Windows, Cisco, MikroTik, FortiGate; SSH o API). La contraseña va a las credenciales del agente y el resultado del escaneo a la misma entrada de la lista. Al eliminar la entrada también se eliminan los datos del agente.

## Si algo no funciona

La columna **Túnel** indica el motivo de la falta de conexión:

- **el agente no está conectado** (cliente): compruebe que el contenedor está en ejecución y que desde su red se ve el puerto del túnel del portal.
- **nada escucha / sin respuesta** (servidor): compruebe la dirección, el puerto, el firewall y que el contenedor está en ejecución.
- **responde alguien distinto de este agente**: en esta dirección hay otra máquina o un paquete más antiguo. Inicie el último descargado.
- **el agente rechazó la clave del portal**: el portal tiene claves nuevas (p. ej. se restauró sin copia del directorio `tunnel`). Descargue el paquete de nuevo.
- **el contenedor del túnel no está en ejecución**: ejecute `./run.sh` en el portal y consulte `docker logs sysmon_tunnel`.
