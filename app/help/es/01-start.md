# Primeros pasos
<!-- grupa: Primeros pasos | opis: Distribución de la pantalla, búsqueda, filtro global y ficha del elemento. -->

SIEMDB es un inventario de infraestructura: empresas, centros de datos, hardware, máquinas virtuales, redes, proyectos y aplicaciones, vinculados entre sí y rellenados en gran parte automáticamente por los escaneos. Este tema explica cómo orientarse.

## Distribución de la pantalla

- **Menú de la izquierda** – listas de elementos agrupadas por temas (Proyectos, Organización, Ubicaciones, Servidores físicos, Virtualización, Red, Aplicaciones, Mapas) y Configuración con sus submenús (agentes, usuarios, diccionarios, API).
- **Barra superior** – búsqueda, filtro global (Empresa, Proyecto, Etiquetas), botones `A-` / `A+` que cambian el tamaño del texto, selección de idioma con banderas, icono `?` que abre la ayuda de la página actual y cierre de sesión.
- **Panel** – número de elementos y accesos directos a las listas.

## Búsqueda

El campo de arriba (atajo de teclado `/`) busca en todo a la vez: nombres, direcciones IP y MAC, números de serie, VLAN, hosts descubiertos, rutas de acceso, datos de los escaneos (vSwitches, datastores, rutas, concesiones DHCP), tareas, documentos (incluidos su contenido y los nombres de los adjuntos), tarjetas SIM, y también en esta Ayuda y en la descripción de la API.

- Mientras escribe aparecen sugerencias con la forma «nombre :: tipo» y la ruta del menú.
- `Enter` sin elegir una sugerencia abre una página de resultados con el lugar en el menú, el campo coincidente y enlaces a las pestañas del elemento.
- Los resultados respetan sus permisos y el filtro global.

## Filtro global

Tres campos de la barra superior limitan **todas** las listas, el panel, los mapas, los hosts descubiertos y la búsqueda a la empresa, el proyecto o las etiquetas elegidos.

- Dentro de un campo basta con que coincida cualquiera de las entradas elegidas; entre campos deben coincidir todos.
- La empresa y el proyecto abarcan también la infraestructura en la que funcionan sus elementos (el hipervisor y el servidor de la VM, redes, VLAN, rack, centro de datos). Una etiqueta abarca exactamente los elementos etiquetados.
- Sobre el contenido de la página se ve la barra «Vista limitada a: …». Al hacer clic en una entrada se quita; «mostrar todo» desactiva el filtro.

> El filtro es solo una vista de la sesión actual, no un permiso. La ficha de un elemento fuera del filtro se sigue abriendo, y las licencias, las rutas de acceso, el registro de acciones y los usuarios no se filtran.

## Ficha del elemento

Al hacer clic en un nombre de una lista se abre una ficha con pestañas. El conjunto de pestañas depende del tipo de elemento:

| Pestaña | Qué contiene |
|---|---|
| Resumen | uso actual, gráficos y los datos más importantes (hipervisores, VM, servidores, dispositivos de red) |
| Datos y edición | nombre propio, etiquetas, acceso de administración y un formulario con todos los campos |
| Proyectos | proyectos a los que pertenece el elemento (puede haber varios) |
| Documentación | documentos asignados al elemento, a su proyecto o a su modelo |
| Disponibilidad | historial «activo / no responde» |
| Versiones y software | sistema, firmware, programas detectados e historial de cambios de versión |
| Personas, licencias | contactos; las licencias tienen una pestaña propia «Licencias» |
| Fotos | fotos del hardware (servidores, dispositivos, racks, centros de datos) |
| Cuentas y accesos | cuentas de usuario en el elemento |

- **Nombre propio** (arriba en la pestaña «Datos») – un nombre puesto por usted. Los escaneos no lo sobrescriben, y el nombre del escaneo se conserva como nota.
- **Vista rápida** – el icono del ojo junto a cada enlace a un elemento muestra sus datos más importantes sin salir de la página (se cierra con `Esc`).
- **La cabecera de la ficha** muestra si hay un acceso de administración guardado, quién es el responsable del mantenimiento y los botones de las acciones de energía.

## Por dónde empezar

1. Añada una empresa y, si quiere dividir los datos, proyectos ([Inventario](help:ewidencja)).
2. Añada los primeros dispositivos que se van a escanear: un router, un hipervisor, un servidor ([Escaneo de dispositivos](help:skanowanie)). Los escaneos añadirán el resto por sí solos.
3. Revise los [Hosts descubiertos](help:otoczenie) y convierta los importantes en elementos del inventario.
4. Establezca los responsables de los dispositivos ([Versiones y software](help:wersje)).
