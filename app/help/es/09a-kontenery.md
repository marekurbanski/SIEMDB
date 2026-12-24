# Contenedores (Docker)
<!-- grupa: Datos y vistas | opis: Contenedores Docker en hosts: cómo los conoce el portal, vínculo con el host, puertos, evaluación de seguridad, historial y registros al SIEM. -->

Un contenedor no es un dispositivo aparte: funciona en un host (máquina virtual, servidor, router con soporte de contenedores) y usa su núcleo, su red y sus discos. Por eso en SIEMDB cada contenedor está **vinculado a un host**, y la lista `Virtualización → Contenedores` los reúne de todos los hosts.

## Cómo conoce el portal los contenedores

| Fuente | Qué aporta |
|---|---|
| el agente `sysmon-agent.sh` en un host con Docker | la lista completa: nombre, imagen, estado, salud, número de reinicios, proyecto compose, redes con direcciones IP y MAC, puertos publicados, montajes, CPU y RAM |
| escaneo SSH del host (cuenta root o sudo) | lo mismo: el escaneo ejecuta en el host el mismo código que el agente |
| hosts descubiertos | un contenedor con dirección propia en la red (macvlan, ipvlan) aparece en `Red → Hosts descubiertos` como un host normal |

Funciona con Docker y con Podman compatible con el comando `docker`. Un contenedor que el informe del host ya no incluye se elimina del portal junto con las entradas de hosts descubiertos de sus direcciones; en el historial del host (pestaña «Contenedores») queda el evento «eliminado». Un contenedor recreado con el mismo nombre (`docker compose up`, imagen nueva) recibe un ID nuevo y normalmente una MAC nueva: el portal lo reconoce por el nombre y actualiza la entrada existente, así que la aplicación, los logs al SIEM y los vínculos se mantienen, y el host descubierto con la misma IP recibe la MAC nueva. Las entradas de hosts descubiertos de las redes internas de Docker de este host que ya no usa ningún contenedor se eliminan (solo con MAC administrada localmente, sin la puerta de enlace `.1` y sin elementos del inventario). Un informe vacío no elimina nada.

En la lista de hosts descubiertos, un contenedor vinculado manualmente o por MAC se llama «Docker: nombre del contenedor» (el nombre DNS, si lo hay, queda debajo) y muestra los proyectos y etiquetas del host en el que se ejecuta, con la nota «del host». Estas asignaciones solo se muestran y funcionan en el filtro de ámbito: el formulario de asignación de la ficha del host descubierto cambia solo las suyas propias.

## La pestaña «Contenedores» de un host

En la ficha del host, la pestaña **Contenedores** muestra los contenedores agrupados por proyecto compose:

- estado y salud (`healthcheck`), hora de inicio, número de reinicios y política de reinicio,
- **puertos del host**: solo los publicados en el host; los puertos visibles solo en la red de Docker se cuentan aparte,
- redes con direcciones IP y MAC, uso de CPU y memoria en el momento del informe,
- **Aplicación**: elige la aplicación del inventario que presta este contenedor; el botón **vincular** sugiere una aplicación por el nombre de la imagen o el servicio reconocido,
- **Registros al SIEM**: ver más abajo.

Debajo de la tabla está el historial de cambios: contenedor nuevo, vuelta, cambio de imagen, cambio de estado, reinicios, eliminación.

En la tabla de puertos abiertos del host, un puerto publicado por un contenedor lleva una etiqueta con el nombre del contenedor y la imagen, así se ve enseguida qué contenedor lo abre.

## Evaluación de seguridad

El portal evalúa cada contenedor por sí solo:

| Qué | Evaluación |
|---|---|
| puerto de un servicio sensible (base de datos, Redis, Elasticsearch/OpenSearch, Docker API, panel de administración) publicado en todas las direcciones del host (`0.0.0.0`) | advertencia: si solo lo usan otros contenedores, publícalo en `127.0.0.1` o no lo publiques |
| contenedor privilegiado (`--privileged`) | peligro |
| socket de Docker montado (`/var/run/docker.sock`) | peligro: en la práctica es root en el host |
| red del host (`network_mode: host`) | información: los puertos del contenedor son los puertos del host |
| terminado por falta de memoria (OOM) | advertencia |

Cuando un contenedor que estaba en marcha se detiene con un código distinto de 0, o se reinicia al menos 3 veces entre informes, el portal crea un **incidente** en `Seguridad → Incidentes`.

## Contenedor con dirección propia en la red

Un contenedor en una red macvlan tiene su propia dirección IP y MAC, así que el escaneo del entorno lo encuentra como cualquier otro host. El portal lo reconoce así:

- **una MAC que empieza por `02:42`** la asignan las versiones antiguas de Docker (las nuevas eligen una dirección aleatoria administrada localmente): en la lista de hosts descubiertos esa entrada lleva la nota «probablemente un contenedor»,
- **una MAC administrada localmente** (segundo bit del primer byte) la tienen contenedores y máquinas virtuales, pero también teléfonos con MAC aleatoria: es solo una pista,
- cuando el agente del host notifica un contenedor con **la misma MAC**, el host descubierto se vincula a él automáticamente,
- cuando la MAC no coincide, pero un contenedor de un host con agente tiene ahora **la misma dirección IP** (contenedor recreado: Docker le asigna entonces una MAC nueva), o la dirección está en una **red de Docker** de un único host (subred sin routers ni servidores del inventario), la lista muestra «probablemente un contenedor en» con el nombre del host y la ficha del host descubierto lo sugiere en el campo de asignación,
- cuando un switch ve esa MAC en el mismo puerto que un único host conocido, la ficha del host descubierto sugiere ese host («Probablemente funciona en»).

Sin agente lo asignas manualmente: en la ficha del host descubierto, en la sección **Contenedor**, elige el host en el campo «Asignar como contenedor en el host», escribe el nombre del contenedor y guarda. Ahí también puedes moverlo a otro host o desvincularlo. Requiere el permiso para gestionar el inventario.

## Registros de contenedores al SIEM

Marca **Registros al SIEM** en los contenedores elegidos y guarda. Los registros los recoge:

- el modo de seguridad del agente (`sysmon-agent.sh --security-install`), cada 5 minutos,
- o un escaneo SSH con root.

El primer envío empieza desde el momento actual; los siguientes toman solo líneas nuevas (como máximo 3000 líneas por pasada). En el SIEM tienen la herramienta `docker` y el campo `container` con el nombre del contenedor. Sin un SIEM configurado (`Configuración → SIEM`) no tienen adónde ir.

## Lo que aún no hay

- los registros de contenedores no se recogen a través del agente relay ni de la sonda, solo mediante el agente en el host o un escaneo SSH desde el portal,
- las imágenes no se comprueban en busca de vulnerabilidades (CVE),
- Kubernetes y otros orquestadores no se tratan por separado: solo se ven los contenedores de cada host.
