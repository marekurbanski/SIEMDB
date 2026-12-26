# Inventario: qué hay y dónde
<!-- grupa: Primeros pasos | opis: Tipos de elementos, cómo se vinculan y dónde están en el menú. -->

Cada entrada del menú es una lista de un tipo de elementos. Los elementos apuntan unos a otros, así que desde cualquier punto se puede llegar a los demás: VM → hipervisor → servidor → rack → centro de datos.

## Tipos de elementos

| Menú | Elementos | Para qué sirven |
|---|---|---|
| Organización | Empresas (con tipo: Proveedor, Cliente…), Contactos | quién es el propietario y a quién llamar |
| Licencias | Licencias, Por renovar | licencias, claves, fechas de validez y avisos antes del vencimiento |
| Ubicaciones | Centros de datos, Racks | dónde está físicamente el hardware |
| Servidores físicos | Servidores, Interfaces (IP), Particiones | hardware de servidores |
| Componentes de dispositivos | Tarjetas, controladoras RAID, RAM, fuentes de alimentación, ventiladores, módulos SFP, tarjetas SIM, sensores (temperatura) - de servidores y dispositivos de red | piezas extraíbles y añadidas, con sus números de serie |
| Virtualización | Hipervisores, Máquinas virtuales, Interfaces de VM, Particiones de VM | ESXi, Proxmox, Hyper-V y sus VM |
| Red | Dispositivos de red, Interfaces, Redes (direccionamiento IP), VLAN, Redes WiFi, Tarjetas SIM, Conexiones (cables), Hosts descubiertos | véase [Red](help:siec) |
| Proyectos | Proyectos, Tareas, Diagrama de Gantt, Documentación, Rutas de acceso | para qué trabajan los elementos, quién participa y qué hay que hacer |
| Aplicaciones | Aplicaciones, Versiones y software, Puertos y servicios detectados | qué se ejecuta en las máquinas |
| Configuración → Diccionarios | Etiquetas, Funciones de las personas, Tipos de documentos | sus propias etiquetas y listas de selección |

## Añadir y editar

- El botón **Añadir** sobre una lista abre un formulario vacío; al hacer clic en un nombre se abre la ficha con el formulario en la pestaña «Datos y edición».
- La mayoría de los dispositivos no necesita introducirse a mano: los crea un escaneo. Manualmente se añade lo que el escaneo no ve: empresas, proyectos, personas, racks, dispositivos sin acceso.
- Los campos que rellena un escaneo (sistema, versión, número de CPU, uso) se sobrescriben en el siguiente escaneo. El nombre propio, las notas, las etiquetas y las asignaciones se conservan.

## Empresa y proyecto

- **Empresa** – el propietario. Los elementos no tienen un campo «empresa» propio: pertenecen a una empresa a través de un proyecto.
- El **Tipo de empresa** se elige en los datos de la empresa. Proveedor y Cliente son fijos; los demás tipos se añaden en `Configuración → Diccionarios → Tipos de empresa`.
- **Proyecto** – aquello para lo que trabajan los elementos (p. ej. ERP, Helpdesk, una implantación para un cliente). Abarca los dispositivos, servidores, VM y aplicaciones asignados, junto con la infraestructura en la que funcionan.
- Un elemento puede pertenecer a **muchos proyectos**.

> Los antiguos «Sistemas» se han unido con los proyectos. Cada sistema antiguo es ahora un proyecto con los mismos vínculos, y los enlaces antiguos llevan a él.

Un elemento se añade a un proyecto desde la ficha del proyecto (pestaña «Elementos»), desde la ficha del elemento (pestaña «Proyectos»), de forma masiva desde una lista o automáticamente, estableciendo un proyecto en un dispositivo escaneado ([Escaneo](help:skanowanie)).

## Participantes y funciones del proyecto

La pestaña **Participantes** de la ficha del proyecto reúne en una tabla a las personas de las cuentas en los servidores, hipervisores, VM, dispositivos y aplicaciones del proyecto, de las cuentas del propio proyecto, de los contactos y de las asignaciones a tareas. Junto a cada persona se ven su función y los lugares de los que procede.

- La **función** (p. ej. administrador, desarrollador, jefe de proyecto) es un campo de la cuenta, del contacto y del usuario del portal.
- La lista de funciones se gestiona en `Configuración → Diccionarios → Funciones de las personas`. Al eliminar una función, las personas se conservan, solo que sin ella.

## Tareas

`Proyectos → Tareas` es la lista de tareas de todos los proyectos; las tareas de un proyecto también están en su ficha.

- Una tarea tiene asunto, descripción, proyecto, estado (idea, planificada, en curso, terminada), prioridad y fecha de inicio.
- Las horas de inicio y fin son opcionales (cada media hora). Sin ellas, la tarea dura días completos.
- El **Progreso** se elige en pasos del 10 %. Una tarea con el estado «Terminada» tiene siempre el 100 %.
- Una fecha de fin vacía significa una tarea **sin fecha límite**. Las tareas vencidas están marcadas en la lista.
- Se pueden asignar muchas personas a una tarea, cada una con su rol en ella.
- Una tarea puede referirse a muchos dispositivos: elija un tipo (router, switch, servidor, VM, aplicación…) y después dispositivos concretos. La tarea se ve entonces también en la pestaña «Tareas» de la ficha del dispositivo. Un servidor físico y el hipervisor que funciona en él son una sola máquina, por lo que muestran las mismas tareas.
- Una tarea puede tener varias **tareas principales**, también de otros proyectos. El portal no permite formar un bucle con ellas.

### Diagrama de Gantt

`Proyectos → Diagrama de Gantt` muestra las tareas de todos los proyectos en una línea de tiempo; el diagrama de un proyecto está en su pestaña «Tareas».

- La escala se cambia con los botones **Horas / Días / Semanas / Meses**. La escala de horas está dividida en medias horas y muestra una semana cada vez; el día se elige con flechas o en un calendario. La línea vertical roja es el momento actual. El eje de tiempo es varias veces más ancho que la pantalla: se desplaza a izquierda y derecha con dos dedos en el touchpad, Mayús + rueda del ratón o la barra de desplazamiento; al llegar al borde se añade más tiempo.
- **Mover una tarea**: agarre la barra y arrástrela a la izquierda o a la derecha. **Alargarla o acortarla**: agarre el borde izquierdo o derecho de la barra. En la escala de horas el cambio va en pasos de media hora; en las demás, en días completos. Se guarda al instante, y el botón **Deshacer** bajo el diagrama restaura las fechas anteriores. `Esc` cancela el arrastre.
- **Orden**: agarre los puntos a la izquierda de una tarea y arrastre hacia arriba o hacia abajo (o use las teclas de flecha). El orden es independiente en cada proyecto, y una tarea nueva va al final.
- El texto «sin fechas» se puede arrastrar al lugar elegido; la tarea recibe entonces sus fechas.
- La parte más oscura de la barra es el porcentaje realizado.
- El color de la barra indica el estado. Una barra que se difumina hacia la derecha es una tarea sin fecha límite, y una línea roja tras la barra es un retraso.
- Una flecha va de la tarea principal a la dependiente. Si es roja y discontinua, la tarea empieza antes de que termine la principal.
- Las flechas solo se ven entre tareas que están en el diagrama. Las dependencias entre proyectos se ven en el diagrama de todos los proyectos.
- El campo de búsqueda limita el diagrama por asunto, persona y dispositivo. Al hacer clic en una barra se abre la tarea.

Las tareas se pueden eliminar de forma masiva: marque las filas de la lista y elija **Cambio masivo → Eliminar tareas**. Se eliminan definitivamente con adjuntos e historial; se necesita permiso de eliminación (las demás filas se omiten).

## Documentación

`Proyectos → Documentación` guarda instrucciones, manuales y soluciones a problemas.

- El **Contenido** se escribe en un editor con encabezados, listas, tablas, enlaces y fotos. Una foto se puede insertar con un botón o pegar desde el portapapeles.
- Los **Adjuntos** son archivos de cualquier tipo de hasta 100 MB cada uno. Las fotos tienen miniaturas y vista previa al hacer clic; los demás archivos se descargan.
- El **Tipo de documento** se elige de una lista que se gestiona en `Configuración → Diccionarios → Tipos de documentos`. También se puede escribir un tipo nuevo directamente en el formulario del documento: se añade al diccionario.
- Un documento se puede asignar a proyectos, a dispositivos concretos o a **todos los dispositivos de un tipo y modelo determinados**; p. ej., el manual de un modelo de switch aparece en la pestaña «Documentación» de cada uno de esos switches. Un servidor físico y el hipervisor que funciona en él muestran los mismos documentos.

## Tarjetas SIM

`Red → Tarjetas SIM` es un registro de tarjetas: número ID (ICCID), número de teléfono, IMSI, operador, APN, dirección IP fija, plan, propietario, fechas y comentario.

- Una tarjeta está en **un** solo dispositivo, y un dispositivo tiene como máximo una tarjeta del registro.
- Una tarjeta detectada por un escaneo (módem LTE en el dispositivo, p. ej. MikroTik) se añade sola: con su número de ID, IMSI y operador, asignada a ese dispositivo. En una tarjeta introducida a mano, el escaneo solo completa los números que faltan; el estado, el número de teléfono y los PIN se mantienen. Si el dispositivo ya tiene otra tarjeta en el registro, el escaneo no la sustituye.
- Una tarjeta en un dispositivo hereda sus proyectos. En una tarjeta sin dispositivo, los proyectos se indican aparte.
- El PIN, el PUK y la contraseña del APN están cifrados. El botón **Mostrar** los revela, para lo que se necesita el permiso de ver contraseñas. No aparecen en la búsqueda ni en los registros.

## Personas, etiquetas

- Los **Contactos** se asignan a los elementos con un rol (propietario de negocio, administrador técnico, soporte…). Aparte está el campo **Responsable** para el mantenimiento del dispositivo; véase [Versiones y software](help:wersje).
- Las **Licencias** tienen su propio módulo; véase [Licencias](help:ewidencja#licencias) más abajo. En la ficha de un dispositivo, empresa o proyecto están en la pestaña «Licencias».
- Las **Etiquetas** se definen en `Configuración → Diccionarios → Etiquetas` y se asignan en la parte superior de la pestaña «Datos» o de forma masiva. Sirven para filtrar, para los permisos y para las excepciones de conservación del historial.

## Licencias

`Licencias → Licencias` es el registro de licencias: nombre, descripción, nombre y versión de la aplicación, número de serie, número de licencia, serial / clave o usuario y contraseña, periodo de validez (activa desde / hasta, en formato AAAA-MM-DD) y si la licencia está activa.

- **El serial / clave y la contraseña** se cifran. En la ficha de la licencia los muestra el botón **Mostrar**, que requiere el permiso de ver contraseñas.
- **Vínculos (varios en cada campo):** empresas, proyectos y dispositivos concretos de cualquier tipo. La licencia aparece en la pestaña «Licencias» de cada uno de ellos, y desde allí también se puede asignar o desvincular.
- **Proveedor** es una empresa (mejor del tipo Proveedor); al lado se puede guardar la dirección del portal del proveedor.
- **Documentos:** en el formulario de la licencia se pueden añadir archivos directamente con un tipo de documento de la lista (o escribir un tipo nuevo). Se guardan como documento en Documentación vinculado a la licencia; todos están en la pestaña «Documentación».
- **Aviso:** «Iniciar el aviso X días antes del vencimiento» más los avisos elegidos en `Configuración → Notificaciones`. El mensaje se envía una vez X días antes del final y otra vez el día del vencimiento, dentro del horario de la notificación. Cambiar la fecha «activa hasta» lo inicia de nuevo.
- **Usuarios y sus roles:** los usuarios del portal elegidos reciben este aviso **además** de los destinatarios configurados en la notificación (por correo o SMS, según el modo de envío). Sin una notificación elegida no se envía nada.
- El **Historial de renovaciones** guarda cada cambio del periodo de validez: cuándo, quién, antes y después.
- `Licencias → Por renovar` muestra las licencias activas vencidas o dentro de la ventana del aviso (sin aviso configurado: 30 días). Las mismas licencias aparecen en el Dashboard y en un mosaico del Monitor.
- Los campos anteriores (fabricante, tipo, número de puestos, soporte, contacto de soporte, coste, notas) están en la sección plegable **Adicional**.

## Racks y centros de datos

- Un centro de datos tiene una dirección y un mapa con su ubicación (haga clic en el mapa o busque por dirección).
- La pestaña **Distribución del rack (U)** dibuja el rack con los dispositivos en sus posiciones U: rellene «Posición U» y «Altura en U» en los datos del servidor o del dispositivo.
- Las fotos del hardware (pestaña «Fotos») se muestran en la distribución del rack.

## Eliminación

Al eliminar un elemento se elimina lo que solo le pertenecía a él (gráficos, historial, fotos, asignaciones) y se conservan los recursos compartidos. En el caso de una empresa o un proyecto aparece antes una vista previa: qué desaparecerá y qué se conservará. Más detalles: [Configuración y mantenimiento](help:ustawienia#usuwanie-elementow).

## Un dispositivo, varios registros

Desde la versión 4.0 el nombre, el fabricante, el modelo, el sistema, el tipo, la persona responsable y la ubicación de un dispositivo se guardan **una sola vez** y se ven igual en todos sus registros (servidor, hipervisor, máquina virtual, dispositivo de red, contenedor, host detectado). En la pestaña **Resumen**, la sección **Un solo dispositivo** muestra los registros, **en qué se ejecuta** y **qué se ejecuta en él**. Un campo corregido a mano se conserva: los escaneos no lo sobrescriben y el barrido de red solo rellena campos vacíos. Cada registro tiene sus propias direcciones IP. Una máquina virtual renombrada se sigue reconociendo por su nombre en el hipervisor.

**Paso al esquema 4.0.** Una instalación nueva lo tiene desde el principio. Una instalación con datos pasa a él solo cuando no tiene ningún dispositivo, después de borrar los datos; luego hay que volver a escanearlos.
