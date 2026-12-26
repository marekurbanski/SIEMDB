# Vulnerabilidades (CVE): Alerta, Advertencia, OK
<!-- grupa: Datos y vistas | opis: Si las versiones de los sistemas, programas y paquetes (Debian, Ubuntu, RHEL, CentOS, AlmaLinux, Rocky Linux) tienen vulnerabilidades conocidas, si el sistema aún tiene soporte del fabricante, cuál es el riesgo y cómo eliminarlo. -->

La columna **CVE** de las listas de dispositivos de red, servidores, hipervisores y VM muestra si hay vulnerabilidades conocidas para las versiones del sistema y del software de un dispositivo. Al hacer clic en el distintivo se abre una ventana con los detalles.

## Qué significan los estados

| Estado | Significado |
|---|---|
| **Alerta** (rojo) | una vulnerabilidad confirmada de gravedad alta o crítica, o una que se explota activamente en ataques |
| **Advertencia** (amarillo) | vulnerabilidades menos graves o «por verificar»: la coincidencia no es segura; también un **sistema sin soporte del fabricante** (un reloj de arena junto al estado) |
| **OK** (verde) | comprobado: la base no contiene vulnerabilidades para esta versión y un host con Debian, Ubuntu, RHEL, CentOS, AlmaLinux o Rocky Linux tiene instaladas todas las correcciones de seguridad publicadas |
| a la espera de la base | la base de este producto aún no se ha descargado |
| sin comprobar | no hay nada que comprobar: versión desconocida o producto que la base no incluye |

El número del distintivo es la cantidad de vulnerabilidades de ese nivel. Las vulnerabilidades revisadas por una persona no se cuentan.

> «OK» solo significa que las bases descargadas no contienen vulnerabilidades para los componentes comprobados. Las vulnerabilidades nuevas se describen con retraso y el estado no evalúa la configuración del dispositivo.

## De dónde proceden los datos

El sistema descarga de la base **NVD** (del NIST estadounidense) solo las vulnerabilidades de los productos que hay en el inventario: por ejemplo, si tiene un MikroTik, se descarga la base de RouterOS.

- A NVD se envía únicamente el **nombre del producto**. Las versiones y los datos de los dispositivos no salen del sistema; las versiones se comparan localmente.
- La base se actualiza sola (cada 24 horas de forma predeterminada). El botón «Descargar ahora» de `Aplicaciones → Versiones y software → Vulnerabilidades (CVE)` solicita la descarga de inmediato.
- Cuando un producto desaparece del inventario, su base se elimina.
- Un administrador puede desactivar allí la descarga, cambiar el intervalo e introducir una clave de API de NVD (sin clave la descarga es más lenta, pero funciona).

## Paquetes del sistema: Debian, Ubuntu, RHEL, CentOS, AlmaLinux y Rocky Linux

Las distribuciones corrigen errores sin cambiar el número de versión del programa (el Apache 2.4.62 de Debian incluye correcciones de versiones más recientes), por lo que compararlo con NVD daría falsas alarmas. Por eso los hosts con estas distribuciones se comprueban de otra manera: **la lista de paquetes instalados se compara con la base de correcciones de la propia distribución**. El resultado son las vulnerabilidades para las que la distribución ya ha publicado una corrección que el host no ha instalado; es decir, exactamente lo que elimina una actualización del sistema.

| Distribución | Origen | Observaciones |
|---|---|---|
| Debian (versiones presentes en el Security Tracker: stable, oldstable, testing) | Debian Security Tracker | comparación por paquete fuente; el kernel se evalúa por el paquete `linux-image-…` más reciente instalado |
| Ubuntu (versiones para las que Canonical publica datos OVAL) | Ubuntu Security (OVAL) | la puntuación CVSS está en la base; las correcciones marcadas como «Ubuntu Pro (ESM)» requieren una suscripción Pro; **el kernel no se evalúa** |
| RHEL y CentOS (sin CentOS Stream), versiones 5–10 | Red Hat Security (OVAL): boletines RHSA | la puntuación CVSS y el número de boletín están en la base; el kernel se evalúa por el paquete `kernel` más reciente instalado; los paquetes de módulos (AppStream) se comparan solo con las correcciones de su propio stream |
| Rocky Linux, versiones 8–10 | Red Hat Security (OVAL): la misma base que RHEL | Rocky es un RHEL recompilado con las mismas versiones de paquetes; sus propias bases están incompletas o no se actualizan (véase más abajo). Una corrección suele llegar a Rocky unos días después que a Red Hat |
| AlmaLinux, versiones 8–10 | AlmaLinux Errata (OVAL): boletines ALSA | base propia de AlmaLinux, con el número de boletín y la gravedad; la puntuación numérica CVSS la añade la opción de obtenerla de NVD |

- Las bases se descargan **completas** y se comparan localmente; la lista de paquetes del host no se envía a ningún sitio.
- Se necesita la lista de paquetes de un escaneo (agente o SSH). La versión se reconoce por el nombre en clave (`trixie`, `jammy`) que comunica el agente.
- **Un agente antiguo** no comunica los paquetes fuente (Debian) ni los módulos de paquetes (RHEL, AlmaLinux y Rocky Linux 8 y posteriores); en ese caso el resultado es incompleto y la ventana lo indica. Descargue el agente actual en `Agentes de escaneo`. El escaneo por SSH usa siempre el actual.
- La ventana ofrece un comando listo para usar: `sudo apt update && sudo apt upgrade` (RHEL / CentOS: `sudo yum update`; desde la versión 8 y en AlmaLinux y Rocky Linux: `sudo dnf upgrade`) o la actualización de los paquetes seleccionados. Tras actualizar el kernel o las bibliotecas hay que reiniciar los servicios o el host. La lista se actualiza tras el próximo escaneo.
- Un host cuyo kernel no se ha actualizado en mucho tiempo tiene miles de entradas (cada corrección del kernel es un número CVE distinto). La ventana muestra las 150 más graves y la vista general, 600; el conjunto completo está en la API.
- Un contenedor sin kernel propio no recibe vulnerabilidades del kernel, aunque tenga instaladas las cabeceras (`linux-libc-dev`).

### RHEL y CentOS tras el fin del soporte

CentOS es un RHEL recompilado con las mismas versiones de paquetes, por lo que los boletines de Red Hat también se le aplican. Para una versión cuyo soporte ha terminado (p. ej. CentOS 7 y RHEL 7 desde el 30 de junio de 2024) se descarga una base que incluye también las correcciones publicadas solo en el **complemento de pago ELS**. Así se ven las vulnerabilidades que una actualización normal no elimina:

- vulnerabilidad marcada como **«sin corrección para CentOS»**: Red Hat la corrigió, pero solo en ELS; CentOS no recibió esa corrección. Cuenta para el estado, porque el host es vulnerable. Solo la eliminan la migración del sistema o las correcciones de pago.
- vulnerabilidad marcada como **«corrección solo en ELS»** (RHEL): para instalarla se necesita una suscripción a ELS.
- la ventana indica cuántas vulnerabilidades elimina `sudo yum update` y cuántas quedan.

Los paquetes que CentOS recompila con `.centos` en el número de compilación (p. ej. `httpd`, `dhcp`) se comparan tras ajustar la numeración a la de RHEL. Cuando la numeración difiere más, la vulnerabilidad pasa a «por verificar».

### AlmaLinux y Rocky Linux

Ambos sistemas son un RHEL recompilado, pero se comprueban con fuentes distintas:

- **AlmaLinux** tiene su propia base completa de boletines (ALSA) en el mismo formato que Red Hat; el host se compara directamente con ella y la ventana enlaza a `errata.almalinux.org`.
- **Rocky Linux** se evalúa con la **base de Red Hat**. El archivo OVAL propio del proyecto Rocky no se actualiza desde marzo de 2025 y su exportación de boletines omite parte de los paquetes: en una prueba con la misma lista de paquetes encontró 266 vulnerabilidades donde la base de Red Hat encontró 373. La base de Red Hat es completa y las versiones de los paquetes son las mismas.
- Consecuencia para Rocky: durante unos días tras la publicación de un boletín de Red Hat, la ventana puede mostrar una corrección que Rocky aún no ha publicado. Si `sudo dnf upgrade` no encuentra una versión más reciente, espere y vuelva a intentarlo.
- Los paquetes de módulos (AppStream) tienen en Rocky un número de compilación distinto que en RHEL (`…module+el8.10.0+1234+abcd`). Ese número se ignora en la comparación; cuentan la versión y la revisión del paquete.
- CentOS Stream no se comprueba: no tiene boletines propios y sus paquetes van por delante de RHEL.

### Gravedad de las vulnerabilidades en paquetes

Ubuntu y Red Hat indican en sus bases la puntuación CVSS; AlmaLinux, la gravedad (crítica / alta / media / baja) sin puntuación numérica. **Debian no da puntuaciones**, por lo que sus vulnerabilidades tienen el estado Advertencia, y Alerta solo cuando figuran en la lista CISA KEV (explotadas en ataques reales; la lista se descarga junto con las bases).

Un administrador puede activar la opción **«Obtener de NVD la puntuación (CVSS) y la descripción completa de las vulnerabilidades encontradas en paquetes»** (`Versiones y software → Vulnerabilidades (CVE)`). Entonces, para cada vulnerabilidad encontrada, el sistema consulta su número en NVD y obtiene la puntuación, la descripción y los enlaces; las vulnerabilidades altas y críticas pasan a ser Alertas.

> Con esta opción activada, se envía a NVD el **número CVE** de cada vulnerabilidad encontrada (sin nombres de host, paquetes ni versiones). La opción está desactivada de forma predeterminada. Sin clave de API de NVD se obtienen hasta 60 entradas por hora; con clave, hasta 300; primero los programas y bibliotecas, el kernel al final.

## Sistema sin soporte del fabricante

Un sistema para el que el fabricante ya no publica correcciones de seguridad es un riesgo con independencia de la lista de vulnerabilidades: los errores nuevos simplemente no se corrigen. Por eso:

- **tras el fin del soporte** el dispositivo recibe una advertencia (estado mínimo Advertencia) y un reloj de arena junto al distintivo CVE;
- **hasta medio año antes del fin** la ventana muestra la información con la fecha, sin afectar al estado;
- la ventana indica la fecha en que terminan las correcciones, cuál es el riesgo y qué hacer (migración, soporte ampliado de pago y hasta cuándo está disponible);
- la advertencia se puede revisar igual que una vulnerabilidad («Mitigada de otra forma», «Riesgo aceptado»), siempre para un solo dispositivo;
- la vista general de vulnerabilidades tiene la tarjeta **Sistemas sin soporte del fabricante** con la lista de esos dispositivos.

El calendario está integrado e incluye: CentOS, CentOS Stream, RHEL, AlmaLinux, Rocky Linux, Debian, Ubuntu, Windows Server, Windows 7–10 y VMware ESXi. Cuenta el sistema confirmado por un escaneo o introducido manualmente; la etiqueta del sistema invitado que da el hipervisor no basta. Las ediciones LTSC / IoT de Windows tienen sus propias fechas y no se evalúan.

## Ventana de detalles

Para cada componente comprobado (sistema, programa), la ventana enumera las vulnerabilidades empezando por las más graves. Una vulnerabilidad desplegada tiene tres partes:

- **Qué es esta vulnerabilidad**: descripción de NVD, de la base de Debian o de un boletín de Red Hat o AlmaLinux, el tipo de error y enlaces a la entrada completa (NVD, Debian Security Tracker, Ubuntu Security, base de Red Hat).
- **Cuál es el riesgo**: gravedad en una escala de 0 a 10, información sobre la explotación activa (lista CISA KEV) y una descripción sencilla: desde dónde puede venir el ataque, si requiere iniciar sesión y la intervención del usuario y cuáles son las consecuencias.
- **Cómo eliminarla**: versión a la que actualizar (en los paquetes: nombre del paquete, versión con la corrección, comando `apt`, `yum` o `dnf` y número de boletín de Red Hat o AlmaLinux), recomendación de CISA y enlaces al boletín, la corrección o la solución alternativa del fabricante.

## «Por verificar»

Algunas coincidencias no son seguras y reciben la marca «por verificar» con el motivo:

- la entrada de NVD dice «todas las versiones» y lleva años sin versión corregida; suele ser una entrada que nunca se completó,
- NVD indica una fecha en lugar de un número de versión,
- la vulnerabilidad afecta solo a determinados modelos o configuraciones,
- solo se conoce la rama de la versión, sin el nivel de parches (p. ej. ESXi con parches: NVD los describe por los nombres de los boletines, no por los números de compilación).

Estas entradas dan el estado Advertencia hasta que se revisen.

## Revisión de una vulnerabilidad

Tras comprobarla, una vulnerabilidad se puede marcar como **No afecta a este dispositivo**, **Mitigada de otra forma** o **Riesgo aceptado**, con una breve justificación. Entonces deja de afectar al estado, pero sigue visible con la decisión, el autor y la fecha.

- Al marcar **para todos los dispositivos** se guarda una sola decisión para todo el inventario; es útil cuando la entrada de NVD está obsoleta.
- Al elegir la opción vacía se deshace la decisión.

## Qué no incluye el estado

| Qué | Por qué |
|---|---|
| Paquetes de otras distribuciones (CentOS Stream, Oracle Linux, Fedora, SUSE, Alpine…) | las distribuciones corrigen errores sin cambiar el número de versión del programa, por lo que compararlos con NVD daría falsas alarmas; sus bases de correcciones aún no son compatibles (el fin del soporte del sistema sí se comprueba) |
| Vulnerabilidades sin corrección publicada | el estado muestra lo que el proveedor de la distribución ya ha corregido; no se cuentan las vulnerabilidades para las que aún no hay corrección (o que se consideraron poco importantes) |
| Versiones de RHEL con ciclo ampliado (EUS, E4S, AUS) | la comparación se refiere a la línea principal de la versión; un host mantenido en una rama lateral antigua puede tener un resultado inflado |
| El kernel de Ubuntu | Canonical lo describe con una prueba del kernel en ejecución, que el escaneo no recoge |
| Paquetes ajenos a la distribución (repositorios de terceros, EPEL, archivos .deb / .rpm del fabricante) | la base de la distribución no los conoce |
| El sistema Windows | la evaluación requiere el nivel de correcciones instaladas, que el escaneo no recoge (los programas instalados en Windows sí se comprueban) |
| VM conocidas solo por el hipervisor | no hay versión del sistema; es necesario escanear la propia VM |
| Productos fuera de la lista | se comprueban: RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, FortiManager, FortiAnalyzer, Junos, ESXi, Proxmox VE y programas como Apache, nginx, PHP, MySQL, MariaDB, PostgreSQL, OpenSSL, OpenSSH, Docker, VMware Tools |

Los programas de Linux se comprueban en NVD cuando no proceden de un paquete de la distribución (compilados desde el código fuente, imagen del fabricante); los paquetes de Debian, Ubuntu, RHEL, CentOS, AlmaLinux y Rocky Linux los evalúa la base de correcciones de la distribución.

## El menú «Vulnerabilidades»

El menú **Vulnerabilidades** reúne las vulnerabilidades de todos los dispositivos que usted ve. El icono del insecto en la barra superior muestra el número de elementos graves (Alert) sin gestionar; se actualiza cada pocos minutos.

- **Sin gestionar** – elementos sin decisión y los marcados «En corrección». Cada fila es una vulnerabilidad en un producto y versión, con los dispositivos afectados.
- **Gestionadas** – elementos con decisión: estado, comentario, quién y cuándo.
- Filtros: búsqueda por CVE, producto y dispositivo, gravedad, tipo de dispositivo, dispositivo y «solo KEV».

Con filas seleccionadas puede, en bloque:

- **establecer un estado**: En corrección, Corregido manualmente, No le afecta, Protegido de otra forma, Riesgo aceptado (salvo el primero, requieren comentario),
- **crear una tarea de corrección** con proyecto, persona y plazo, vinculada a los dispositivos,
- **devolver** elementos a sin gestionar.

El cambio se aplica a los dispositivos de las filas seleccionadas que puede editar. Cuando un escaneo deja de detectar una vulnerabilidad (tras una actualización), el elemento desaparece de ambas listas. «En corrección» no cambia el estado del dispositivo.

**Corregido manualmente** vale hasta el próximo escaneo del dispositivo. Si un escaneo más reciente sigue detectando la vulnerabilidad, el elemento vuelve a sin gestionar con la indicación «sigue detectándose tras la corrección». Si es una detección falsa (por ejemplo, un parche sin cambio de versión), elija «No le afecta» o «Protegido de otra forma»: esas decisiones se mantienen tras otros escaneos.

Las bases descargadas y los ajustes están en `Aplicaciones → Versiones y software → Vulnerabilidades (CVE)`. Los mismos datos están en la [API](help:api): `GET /vulnerabilities`.

Un servidor físico con hipervisor no tiene evaluación propia del sistema: consulte el hipervisor.

## Correcciones de pago y Proxmox

Las vulnerabilidades corregidas solo en el soporte de pago (Ubuntu Pro, ELS) se pueden ocultar: **Versiones y software → Vulnerabilidades**, interruptor «Mostrar vulnerabilidades corregidas solo en el soporte de pago». Un host que ya tiene paquetes de Ubuntu Pro las muestra siempre.

Los paquetes de Debian de un host Proxmox VE se comprueban en el servidor físico (hace falta un escaneo con la lista de paquetes). El kernel de Proxmox (pve-kernel) no se evalúa.

En un hipervisor Proxmox VE solo se evalúa el propio Proxmox; los programas de paquetes Debian (p. ej. OpenSSH) se evalúan en el servidor físico, si ha enviado la lista de paquetes.
