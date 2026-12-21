# Listas: filtros, columnas, cambios masivos, exportación
<!-- grupa: Primeros pasos | opis: Herramientas comunes a todas las listas: filtrado, disposición propia de columnas, cambio de muchas filas a la vez y exportación. -->

Todas las listas del sistema funcionan igual. Sobre la tabla hay una barra de herramientas y, bajo los encabezados, campos de filtro.

## Filtrado y páginas

- Bajo el encabezado de cada columna hay un campo de filtro. El texto escrito limita la lista a las filas que lo contienen en esa columna; los filtros de varias columnas actúan juntos.
- Ejemplo: en la lista de dispositivos de red escriba `cisco` en «Fabricante» y `15.2` en «Versión del sistema».
- Encima y debajo de la tabla hay botones con los números de página y la información «Filas a–b de N».

## Ordenación

- Un clic en el encabezado de una columna ordena la lista de forma ascendente; el segundo, descendente; el tercero restaura el orden original. Una flecha en el encabezado indica el sentido.
- Las direcciones IP, los números y las fechas se comparan como valores, no como texto (10.0.0.9 va antes que 10.0.0.10). Las celdas vacías van siempre al final.
- La ordenación abarca toda la lista filtrada, no solo la página actual.

## Columnas

El botón **Columnas** permite a cada usuario ajustar la lista a su manera:

- marcar qué columnas deben verse,
- cambiar el orden arrastrando o con las flechas,
- elegir el número de filas por página.

Los ajustes se guardan en su cuenta, por separado para cada lista, y se recuperan al iniciar sesión en otro ordenador. El botón «Predeterminadas» deshace los cambios.

## Selección

- La casilla de una fila selecciona esa fila; la casilla del encabezado selecciona todas las filas filtradas.
- Un clic con la tecla `Shift` selecciona un rango.

## Cambio masivo

Tras seleccionar filas, el botón **Cambio masivo** abre una ventana con una lista de operaciones:

| Operación | Qué hace |
|---|---|
| Responsable – establecer / borrar | indica quién es el responsable del mantenimiento de los dispositivos seleccionados |
| Etiquetas – añadir / quitar | asigna o quita las etiquetas elegidas |
| Proyecto – cambiar / añadir / quitar | «cambiar» sustituye el proyecto actual (todos o uno concreto que se indique) |
| Persona de contacto – añadir / quitar | con un rol, p. ej. Administrador técnico |
| Establecer el valor de un campo | cualquier campo del formulario excepto nombres, direcciones IP, números de serie y contraseñas; también se puede vaciar un campo |
| Zona de red: establecer | dispositivos, servidores, hipervisores y VM: zona manual; redes: zona de la red, que reciben al instante los elementos con direcciones en esa red |
| Acceso de escaneo: añadir | dispositivos de red, servidores, hipervisores y VM: la dirección de gestión pasa a «Agentes de escaneo» con un mismo usuario y contraseña (SSH, Telnet, SNMP o API); el escáner y el salto se eligen automáticamente; consulte [Entorno](help:otoczenie) |

Cada fila se comprueba por separado: el cambio afecta solo a las que tiene permiso para editar, y el mensaje indica cuántas se han modificado, cuántas se han omitido y cuántas no necesitaban cambios.

## Unir: es el mismo host

A veces la misma máquina virtual aparece dos veces: una del agente y otra de la lista de máquinas del hipervisor. Si las entradas comparten dirección MAC, el portal lo indica encima de la lista y en la página de la máquina: pulse **Unir entradas**. Para otras entradas, selecciónelas en la lista y elija **Cambio masivo → Unir: es el mismo host**. Verá una comparación: elija la entrada que se conserva y, para cada valor (nombre, sistema, notas…) y grupo de datos (proyectos, puertos, cuentas…), de qué entrada conservarlo. Hace falta permiso de edición y eliminación en ambas; no se puede deshacer.

## Exportación

El botón **Exportar** guarda la lista en Excel (`.xlsx`), CSV (separado por punto y coma, se abre correctamente en Excel en polaco) o PDF.

- Se exportan las filas seleccionadas y, si no hay ninguna, todas las filas filtradas.
- La disposición del archivo corresponde a su disposición de columnas.

## Columnas especiales

- **Estado** – si el elemento responde, con una barra de las últimas 24 horas ([Disponibilidad](help:dostepnosc)).
- **Administración** – una marca verde si hay un acceso SSH / API / Telnet guardado; una advertencia si falló la última conexión de escaneo.
- **Software** (VM, servidores) – los programas detectados más importantes, con sus versiones.
- **Proyectos, Etiquetas** – las asignaciones del elemento.
