# Versiones, firmware, software y responsable
<!-- grupa: Datos y vistas | opis: Qué sistema, firmware y programas tiene cada dispositivo, y a quién avisar de una vulnerabilidad. -->

El objetivo: cuando aparece un aviso de vulnerabilidad, filtrar en unos instantes los dispositivos con una versión determinada y saber quién es su responsable.

## Qué se registra

| Datos | De dónde proceden |
|---|---|
| Sistema y versión del sistema | Linux (número de versión completo), Windows (edición y número de compilación), RouterOS, Cisco IOS / IOS XE / NX-OS / ASA, FortiOS, ESXi y Proxmox (versión con compilación) |
| Firmware | BIOS / UEFI del servidor con su fecha, RouterBOOT en MikroTik, bootloader de Cisco, BIOS de FortiGate |
| Versión de hardware | placa base con su revisión, revisión y arquitectura de MikroTik, Version ID de Cisco, versión del hardware virtual de la VM |
| Software | Linux: paquetes reconocidos como programas y versiones indicadas por los propios programas; Windows: «Programas y características»; MikroTik: paquetes adicionales; VM en ESXi: VMware Tools |
| Cambios de versión | comparación de escaneos consecutivos y cambios manuales en el formulario |

Un escaneo sobrescribe el sistema y la versión. En los dispositivos sin escaneo se introducen manualmente, en el formulario o de forma masiva («Cambio masivo → Establecer el valor de un campo»).

> Una VM conocida solo por el hipervisor muestra en gris el nombre del sistema invitado, sin versión. El sistema exacto, la versión y los programas solo los registra un escaneo de la propia VM, por SSH o con un agente.

## Página «Versiones y software»

`Aplicaciones → Versiones y software` tiene estas pestañas:

- **Sistemas, firmware y hardware** – una fila por dispositivo: fabricante, modelo, versión de hardware, sistema, versión, firmware, número de serie, responsable con sus datos de contacto.
- **Software** – una fila por programa en un dispositivo: producto, versión, paquete, si el servicio está en ejecución.
- **Resumen de versiones** – cuántos dispositivos tienen un sistema, un hardware con firmware o un programa en una versión determinada. El número lleva a la lista de esos dispositivos.
- **Buscar en paquetes** – búsqueda por nombre y parte de la versión en todos los paquetes de todos los hosts, también fuera de los programas reconocidos (p. ej. `libwebp`, `log4j`).
- **Cambios de versión** – qué se actualizó, se añadió o se eliminó, y cuándo.

### Ejemplo: una vulnerabilidad en Cisco IOS 15.2

1. Abra la pestaña «Sistemas, firmware y hardware».
2. En el filtro de la columna «Fabricante» escriba `cisco` y, en «Versión del sistema», `15.2`.
3. Las columnas «Responsable» y «Contacto» muestran a quién escribir. «Exportar» guarda la lista en Excel.

## Ficha del dispositivo

La pestaña **Versiones y software** muestra el sistema, el firmware, la versión de hardware, los programas detectados (con la fecha de la primera detección) y el historial de cambios de versión de ese dispositivo. En las listas de VM y servidores, la columna **Software** indica los programas más importantes, p. ej. «Apache HTTP Server 2.4.58 · PHP 8.2.7».

## Responsable

El campo **Responsable** indica la persona de la lista «Contactos» a la que se comunican los asuntos del dispositivo. Lo tienen los dispositivos de red, los servidores, los hipervisores y las VM.

- Se ve en una columna de la lista, en la cabecera de la ficha («Responsable: …» con correo y teléfono) y en cada fila de la página de versiones.
- **De forma masiva en una lista de un solo tipo**: seleccione filas → «Cambio masivo» → «Responsable – establecer».
- **De forma masiva para distintos tipos a la vez**: en la página de versiones filtre los dispositivos, seleccione filas y elija «Cambio masivo».
- Un hipervisor sin persona propia muestra la del servidor en el que funciona.
- La ficha de la persona tiene la pestaña «Responsable del mantenimiento» con sus dispositivos.

## Conviene saber

- En Linux se reconocen unos 85 programas: servidores web, bases de datos, entornos de ejecución, contenedores, correo, DNS/DHCP, VPN, monitorización y bibliotecas importantes para las vulnerabilidades (OpenSSL, glibc, curl, xz, Log4j, sudo, polkit). Los demás paquetes se encuentran en «Buscar en paquetes».
- La versión del programa es la versión sin los sufijos de la distribución; la versión completa del paquete está en la columna «Paquete / detalles». Las distribuciones suelen corregir errores sin cambiar el número del programa: al evaluar una vulnerabilidad, fíjese en la versión del paquete.
- Un escaneo que no leyó la lista de paquetes no borra la última conocida.
- Los mismos datos están disponibles por la [API](help:api): «quién tiene OpenSSL 3.0.x» es una sola solicitud.
- La columna CVE muestra si una versión determinada tiene vulnerabilidades conocidas; véase [Vulnerabilidades (CVE)](help:podatnosci).
