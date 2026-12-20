# Rutas de acceso y ruta entre dispositivos
<!-- grupa: Datos y vistas | opis: Cómo llegar de A a B: rutas descritas, rutas calculadas a partir del direccionamiento y el enrutamiento, y entradas manuales sobre el acceso entre redes. -->

`Proyectos → Rutas de acceso` tiene tres pestañas.

## Rutas descritas

Secuencias de pasos («saltos») creadas manualmente, con la descripción del método: enrutamiento, túnel SSH, servidor de salto, menú de acceso. La búsqueda de la parte superior encuentra rutas de un proyecto a otro y el editor gráfico permite reordenar los pasos. Las rutas se ven en las fichas de los elementos que aparecen en ellas.

## Ruta entre dispositivos

Se introducen dos dispositivos (nombre o dirección IP, también ajenos al inventario) y se obtienen todas las rutas que se deducen de los datos de la base. **No se comprueba nada en vivo.**

- **Directamente**: ambos dispositivos tienen direcciones en la misma red. Aparte se muestran la VLAN común y los puertos de switch en los que se ven las direcciones.
- **A través de dispositivos intermedios**: routers, firewalls, switches L3, túneles punto a punto, así como servidores y VM con direcciones en varias redes.

Cada dispositivo del camino recibe una valoración según su tabla de enrutamiento:

| Estado de la ruta | Significado |
|---|---|
| directamente | ambos dispositivos en la misma red |
| coincide con el enrutamiento | cada dispositivo tiene conectada la red de destino o una ruta que lleva exactamente por ahí |
| posible – por confirmar | las redes se encuentran, pero faltan datos (dispositivo sin escanear, host con dos tarjetas, la ruta no empieza en la puerta de enlace) |
| no coincide con el enrutamiento | la tabla de enrutamiento envía el tráfico a otro sitio o no tiene ruta |
| bloqueada manualmente | un dispositivo del camino tiene una entrada «sin acceso» |

- También se calcula la **ruta de vuelta**: el enrutamiento puede ser asimétrico.
- Cuando no hay ruta, la página explica por qué: en qué redes están ambos extremos y dónde se pierde el rastro.
- La ruta encontrada se puede **guardar como ruta descrita** con un botón y añadirle los protocolos.

## Acceso entre redes

Lo que los escaneos no muestran (una regla de firewall, NAT, un servidor que reenvía tráfico) se registra como entrada en un dispositivo: **desde la red → a la red**, sentido (en un sentido o en ambos sentidos), **hay acceso / sin acceso**, protocolo, puerto y notas.

- «Hay acceso» confirma el paso por el dispositivo, «sin acceso» cierra la ruta.
- El protocolo y el puerto son información que se muestra junto a la ruta; el buscador de rutas no filtra por protocolo.
- La entrada se añade en esta pestaña, desde el enlace «marcar acceso manualmente» junto a un paso de la ruta encontrada o desde la pestaña «Enrutamiento» de un dispositivo de red.

## Limitaciones

- Las tablas de enrutamiento proceden solo de los dispositivos de red escaneados; los servidores y las VM no las proporcionan.
- Cuenta la tabla de enrutamiento principal; una ruta de una tabla adicional se describe como enrutamiento por políticas.
- Solo IPv4.
