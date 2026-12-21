# Red: dispositivos, direccionamiento, VLAN, WiFi
<!-- grupa: Datos y vistas | opis: Los dispositivos de red y todo lo relacionado con ellos: redes IP, VLAN, redes WiFi y conexiones. -->

Los datos de red proceden sobre todo de los escaneos de routers, switches y firewalls. Lo que el escaneo no ve se añade manualmente.

## Dispositivos de red

La ficha del dispositivo tiene pestañas que dependen de lo que este haya comunicado:

| Pestaña | Contenido |
|---|---|
| Resumen | modelo, sistema, uso de CPU y RAM, gráficos |
| Interfaces | puertos con el modo VLAN (access / trunk), estado del enlace y tráfico |
| Enrutamiento | tabla de rutas y entradas manuales de «acceso entre redes» |
| VPN y túneles | WireGuard, IPsec, túneles punto a punto |
| Dispositivos en la red | hosts que ve el dispositivo: ARP, DHCP, tabla MAC |
| WiFi | redes, transmisores y clientes conectados |
| Servicios de administración | servicios activados (SSH, web, API…) |
| Configuración | último volcado de la configuración (sin contraseñas) |
| VLAN, Puertos, Conexiones detectadas | vínculos con el resto del inventario |

## Redes (direccionamiento IP)

- Cada dirección IP del sistema es un enlace a su red.
- La ficha de la red tiene la pestaña **Direcciones en la red**: todos los dispositivos de esa clase, también los hosts conocidos solo por ARP.
- Una red se puede vincular a una VLAN, una empresa y un centro de datos.
- En una red mayor que /24, la cuadrícula de direcciones muestra un bloque /24 cada vez. La lista de bloques indica cuántas direcciones ocupadas hay en cada bloque (dispositivos, servidores, VM y hosts descubiertos por escaneo). Al elegir un bloque se queda en la misma pestaña.

## Zonas de red

La zona indica para qué sirve una red: LAN, DMZ, WAN, invitados. La lista se cambia en `Ajustes → Diccionarios → Zonas de red`. Una red tiene una sola zona; elíjala en los datos de la red o marque muchas redes a la vez en la ficha de la zona. En la lista de redes también puede seleccionar filas y elegir **Zona de red: establecer** en «Cambio masivo». El campo **Orden** fija el orden de las zonas; vacío = la zona va al final de la lista.

Las zonas de dispositivos, servidores y máquinas **las calcula el portal** y las muestra en la cabecera de la ficha y en una columna de la lista. Un elemento puede estar en varias zonas. Entra en una zona cuando:

- tiene una dirección en una red de esa zona,
- otro dispositivo lo ve en una interfaz de esa zona,
- lo ve un agente relay cuya red está en esa zona.

Haga clic en las zonas de la cabecera para ver el motivo. Si no se sabe por qué interfaz se ve un host, solo transmite su zona un dispositivo que esté en una única zona; de lo contrario, un router pondría cada host en todas las zonas.

**Zona manual.** En las listas de dispositivos, servidores, hipervisores, VM y hosts detectados, marque filas y elija **Zona de red – establecer manualmente** en «Cambios masivos» (una zona concreta o «sin zona»). La zona manual sustituye a la calculada y lleva el icono de una mano. **Zona de red – calcular a partir de la red** vuelve al cálculo automático. Un host detectado que está en el inventario toma la zona de su elemento. Los hosts vistos a través de una interfaz en una red sin zona ya no heredan zonas de otras interfaces del mismo router.

## VLAN

- La lista de VLAN muestra en la columna «Dispositivos» dónde aparece cada VLAN.
- La ficha de la VLAN: pestañas **Dispositivos** (puerto por puerto, modo access / tagged / native) y **Redes y conexiones**.
- La ficha de un dispositivo o de una VM: pestaña **VLAN** con sus VLAN.
- Las asignaciones de un escaneo desaparecen cuando el siguiente no las confirma; las manuales se conservan.

## Redes WiFi

`Red → Redes WiFi` y la pestaña «WiFi» de un dispositivo muestran las redes (SSID) con su banda, seguridad, VLAN, transmisores y clientes.

- El escaneo añade las redes por sí solo (MikroTik, FortiGate, Cisco).
- **El escaneo no obtiene las contraseñas de las redes.** La contraseña se puede introducir manualmente; se cifra y para mostrarla se necesita el permiso de contraseñas.
- Una red que desaparece de la configuración se elimina; si tiene contraseña, nota o etiqueta, se conserva como desactivada.

## Conexiones (cables)

Lista de conexiones entre dispositivos: modo access / trunk, VLAN, tipo de cable. Las entradas se crean manualmente o de forma automática a partir de lo que ven los dispositivos (direcciones MAC, LLDP, CDP). Una entrada manual tiene prioridad sobre una automática.

## Siguiente

- Cómo llegar del dispositivo A al B: [Rutas de acceso y ruta entre dispositivos](help:sciezki).
- Hosts que los dispositivos ven pero que no están en el inventario: [Hosts descubiertos](help:otoczenie).
