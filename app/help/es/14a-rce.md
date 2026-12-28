# RCE – scripts

<!-- grupa: Scripts | opis: Scripts ejecutados en dispositivos: elección de dispositivos y credenciales, historial de ejecuciones, conjuntos de credenciales. -->

El menú **RCE** tiene las subpáginas **Scripts**, **Historial de ejecuciones**, **Añadir script**, **Variables** y **Credenciales**. RCE requiere el permiso «gestionar inventario».

## Scripts

La tabla de scripts tiene búsqueda, filtros de columna y exportación como otras listas. El número de la columna **Ejecuciones** lleva al historial de ese script.

Ejecución:

1. Marca los scripts con la casilla al inicio de la fila.
2. En la tarjeta **Ejecutar los scripts seleccionados** elige los dispositivos: hipervisores, máquinas VM, dispositivos de red, servidores físicos y hosts detectados. Varios a la vez con Ctrl / Cmd o Mayús; el campo sobre la lista la acota (p. ej. 192.168.10.). Búsqueda: el punto es un punto normal, `*` es cualquier cadena y `_` un carácter. Una dirección IP completa solo coincide entera (192.168.10.1 no encuentra 192.168.10.15); una incompleta coincide con el inicio de la dirección. Cambiar la búsqueda borra la selección de esa lista, para no añadir elementos de la búsqueda anterior.
3. Opcionalmente elige **Credenciales de acceso**: un conjunto de Credenciales.
4. Pulsa **Comprobar y ejecutar**. La siguiente pantalla muestra cuántos dispositivos coinciden con cada script y por qué se descarta el resto (tipo, versión, sin ruta, variables). La orden entra en la cola solo tras **Añadir a la cola**.

La misma pantalla se abre con el botón **RCE** de las listas de dispositivos (para las filas marcadas) y con la pestaña **RCE** de la ficha del dispositivo.

## Credenciales

Un conjunto es un nombre, login, contraseña y un puerto opcional. La contraseña está cifrada en la base de datos y nunca se muestra; al editar, un campo vacío conserva la actual.

El conjunto elegido al ejecutar **sustituye** el login y la contraseña asignados al dispositivo (y el puerto, si el conjunto lo indica). La ruta no cambia: objetivo de escaneo del portal (también a través de un hop) o agente relay. Un dispositivo sin ningún dato de acceso recibe una conexión directa desde el portal. Los agentes relay aceptan un conjunto desde la versión 2.1.7; un agente más antiguo se omite con el motivo.

## Historial de ejecuciones

Tabla de todas las órdenes: cuándo, script, elemento, ruta (con el nombre del conjunto de credenciales, si se usó), estado y resultado. **ver resultado** despliega la salida del script. La página se actualiza sola mientras algo está en cola o en ejecución.

El mismo script no entra por segunda vez en la cola mientras su orden anterior en ese elemento espera o se ejecuta. Un script iniciado por una automatización con otras variables (por ejemplo, otra dirección IP que bloquear) es una orden aparte y se pone en la cola junto a ella.
