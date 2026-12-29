# Configuración, historial y mantenimiento
<!-- grupa: Administración | opis: Cuánto tiempo conservar el historial, qué ocurre al eliminar elementos y cómo mantener la base de datos bajo control. -->

## Actualización

La tarjeta de la parte superior de `Configuración` muestra la versión y los cambios disponibles (se comprueban automáticamente cada 12 horas o con el botón «Buscar actualizaciones»). **Actualizar** descarga la versión nueva del repositorio:

- durante un momento se muestra la página «Actualización en curso» en lugar del portal y los escaneos esperan,
- antes del cambio se crea una copia de la base de datos; los datos, adjuntos y contraseñas se conservan,
- si algo falla, se restaura la versión anterior junto con la base de datos y el motivo se muestra en esta tarjeta.

No importa cuántas versiones se hayan saltado. Lo mismo desde el servidor: `./run.sh update`.

## Conservación del historial

`Configuración` (solo administrador):

- **Valores predeterminados** en días (0 = sin límite) para los gráficos de uso, el historial de disponibilidad y el registro de acciones.
- **Excepciones para proyectos y etiquetas**: p. ej. el proyecto «Producción» 730 días, la etiqueta «test» 14 días. La excepción sustituye el valor predeterminado; si coinciden varias, se aplica el periodo más largo.
- **Reducción de los gráficos**: pasado un número de días definido queda una muestra por hora.
- **Número de ejecuciones de escaneos** (con el registro) que se conservan por dispositivo.
- **Ocupación**: número de filas, tamaño, crecimiento por día; botón «Limpiar ahora».

La limpieza se inicia sola una vez al día.

## Eliminación de elementos

Al eliminar un elemento se elimina todo lo que pertenecía solo a él, también en los elementos secundarios que se eliminan con él (servidor → hipervisores → VM → aplicaciones; dispositivo de red → interfaces y redes WiFi):

- gráficos de uso, historial de disponibilidad, software detectado e historial de versiones,
- fotos, acceso de administración, nombres propios,
- asignaciones a proyectos, etiquetas, personas y VLAN.

Los recursos compartidos **se conservan** (VLAN, redes, proyectos, etiquetas, personas, licencias), igual que las entradas del registro de acciones y, como descripción, los saltos de las rutas de acceso. El acceso de escaneo del elemento eliminado **se desactiva** para que el próximo escaneo no vuelva a crearlo.

### Empresa y proyecto

Antes de eliminar se muestra una vista previa: qué desaparecerá junto con la entrada y qué se conservará y por qué. Los elementos que pertenecen **solo** a los proyectos eliminados se eliminan con ellos; un elemento asignado también a otro lugar se conserva y pierde únicamente esa asignación. Para un proyecto existe la variante «eliminar solo la entrada, conservar los elementos».

## Escaneo de dispositivos

**Escaneos a la vez**: cuántos dispositivos de «Agentes de escaneo» escanea el portal a la vez (1–500, 4 por defecto; a la vez arrancan como máximo los que permite la base de datos: `max_connections` menos 40, y solo con memoria libre en el servidor: al menos un 10 % y 512 MB). Cada uno es un proceso aparte con su propia conexión a la base de datos, unos 30 MB de memoria. Las sondas y los agentes relay escanean a su propio ritmo. En la misma tarjeta: **Pasada completa cada** (portal, 15 min por defecto), valores por defecto para **agentes relay** (dispositivos a la vez, escaneo completo cada; el agente los obtiene al contactar con el portal; para un agente se cambian en la página Relay → Redes), para el **barrido de redes adicionales** desde Linux y Proxmox (procesos a la vez, como máximo cada; cada dispositivo puede tener los suyos) y para **agentes en hosts** (informe como máximo cada). **Comprobación rápida cada** (portal y valor por defecto de los agentes relay, 0–60 min, por defecto 5, 0 = desactivada): prueba ligera de si un dispositivo está vivo, aparte del escaneo completo (ver [Disponibilidad](help:dostepnosc)); en una red grande, programa entonces el ciclo completo con menos frecuencia, p. ej. cada pocas horas.

**Intervalo mínimo entre escaneos**: el escaneo automático omite un dispositivo escaneado hace menos de esos minutos (0–1440, 10 por defecto, 0 = sin límite). «Actualizar» manual escanea siempre al instante.

## Escaneo del entorno y escaneo profundo

La tarjeta configura el [escaneo profundo](help:otoczenie) de los hosts descubiertos:

| Ajuste | Significado |
|---|---|
| Procesos simultáneos | cuántos hosts se escanean a la vez (1–16, 3 de forma predeterminada) |
| Repetir cada (días) | cada cuánto se vuelve a los hosts con «Escaneo profundo: Sí» (7 de forma predeterminada; 0 = solo una vez y a petición) |
| Límite de tiempo por host | pasados estos segundos se guarda un resultado parcial (180 de forma predeterminada) |
| Communities SNMP que se prueban | como máximo 5 nombres; campo vacío = solo se detecta SNMP v3 |
| Usar nmap | reconocimiento de las versiones de los servicios si nmap está en la imagen; sin él funcionan las pruebas integradas |
| Intentar reconocer el sistema (`-O`) | requiere permisos para paquetes sin procesar (raw); si faltan, se omite el paso |
| Ping a broadcast | si el escaneo normal del entorno debe hacer ping a la dirección de broadcast antes de leer ARP |

Los cambios se aplican desde el próximo escaneo, sin reiniciar. Los indicadores sobre el formulario muestran cuántos hosts tienen el escaneo activado, cuántos están en espera y si nmap está instalado.

> En Docker Desktop (macOS, Windows) el contenedor ve la red a través de la traducción de direcciones: el reconocimiento de las versiones de los servicios funciona, pero la huella del sistema (`-O`) describe entonces el intermediario y no el host. En un servidor Linux esta limitación no existe cuando el portal trabaja en la red del host: `./install.sh --network host` (valor predeterminado en las instalaciones nuevas en Linux).

## Limpieza tras eliminar elementos

En `Configuración` se pueden comprobar (como prueba) y eliminar las entradas huérfanas, es decir, las que apuntan a elementos que ya no existen. Lo mismo se ejecuta automáticamente una vez al día.

## Copias de seguridad

- `Configuración → Exportar y vaciar` crea un archivo con toda la base de datos, la clave de cifrado y los adjuntos. Para descargarlo hace falta su contraseña.
- El archivo se carga con `./run.sh import archivo.tar.gz`. **La importación sustituye la base de datos actual.**
- Las casillas **Qué se incluye en el archivo** permiten hacer una copia de parte de los datos: cuentas y ajustes (con claves API), automatizaciones y RCE, dispositivos, catálogo CVE, resto del inventario. Todo marcado es una copia completa. La importación de una copia parcial sustituye solo las tablas del archivo, deja intactos el resto de la base y la clave de cifrado, y vuelve a cifrar las contraseñas del archivo con la clave del portal de destino. Ambos portales deben tener la misma versión. Los vínculos con datos que no están en el archivo no llevarán a nada o llevarán a otra entrada: para trasladarlo todo use la copia completa.
- `./run.sh export` hace una copia más completa: incluye también el archivo `.env` y las claves del túnel de los agentes relay.
- De una copia se pueden leer todas las contraseñas guardadas. Guárdela en un lugar seguro.
- **La clave de cifrado de las contraseñas** es el archivo `app/storage/scan_secret.key`. Sin ella no se pueden leer las contraseñas guardadas.

## Vaciar toda la base de datos

En la misma página, solo para administradores:

| Modo | Qué se conserva |
|---|---|
| Solo los dispositivos | accesos de escaneo, RCE, automatizaciones y exclusiones, proyectos, tareas, documentos, redes, VLAN, incidentes, cuentas y configuración; se eliminan los dispositivos, todo lo recogido sobre ellos y las contraseñas guardadas en ellos |
| Solo los datos | usuarios, perfiles, configuración, notificaciones, horarios, traducciones, tokens de API, agentes relay |
| Todo | solo su cuenta, los diccionarios y el catálogo CVE |

1. Elija el modo e introduzca su contraseña.
2. En la segunda pantalla compruebe cuántos datos desaparecerán, marque la confirmación y escriba la frase indicada. Tiene 5 minutos.

El portal guarda primero una copia completa en el servidor. Si la copia falla, no elimina nada. Los escaneos en curso y otras tareas en segundo plano se interrumpen: no hace falta esperarlos.
