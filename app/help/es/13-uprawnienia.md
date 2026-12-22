# Usuarios, permisos, contraseñas
<!-- grupa: Administración | opis: Perfiles de permisos, restricción del ámbito a proyectos y etiquetas, y protección de las contraseñas. -->

## Perfiles de permisos

Un perfil es un conjunto de permisos con nombre. Cada cuenta tiene un solo perfil. Los perfiles los crea un administrador en `Configuración → Perfiles de permisos`.

| Perfil integrado | Qué puede hacer |
|---|---|
| Administrador | todo, incluidos la configuración, los tokens de API y los perfiles; no se puede cambiar |
| Editor | añadir, editar y eliminar elementos |
| Lectura | solo lectura |

En un perfil se definen tres cosas:

- **Qué puede hacer**: por separado para cada tipo de elemento: ver, añadir, editar, eliminar, contraseñas, energía. Un clic en la cabecera marca toda la columna.
- **Qué menús ve**: una entrada oculta desaparece del menú y tampoco se puede abrir desde la barra de direcciones.
- **Permisos globales**: gestionar escaneos, usuarios y textos del portal.

Lo más rápido es empezar con «Crear similar» junto a un perfil existente. Un cambio en el perfil se aplica al instante a todas las cuentas que lo tienen.

## Permisos adicionales

En la página `Usuarios` se puede dar a una sola cuenta, además de su perfil:

- **Ve las contraseñas**: puede mostrar las contraseñas guardadas con el botón «Mostrar»,
- **Acciones de energía**: reiniciar, apagar y encender máquinas,
- **Gestiona escaneos**: añadir dispositivos al escaneo e iniciar escaneos,
- **Gestiona usuarios**: salvo las cuentas de administrador y sin cambiar sus propios permisos,
- **Corrige los textos del portal**.

Cada cuenta tiene los botones «Editar», «Desactivar cuenta» y «Eliminar». La eliminación es definitiva; una cuenta desactivada se puede volver a activar. No se puede eliminar la cuenta propia.

## Usuario restringido

Una cuenta marcada como restringida solo ve los elementos de los proyectos y etiquetas que se le han concedido. Cada concesión tiene permisos separados: ver, editar, eliminar, contraseñas, energía.

- **Un proyecto** incluye las aplicaciones, VM y dispositivos asignados (también los añadidos después), sus hipervisores, servidores, redes, VLAN y los dispositivos de las rutas, así como las tareas y los documentos del proyecto.
- **Una etiqueta** incluye los elementos que la llevan.

Las vistas transversales (mapas, rutas de acceso, acceso a recursos, agentes de escaneo, hosts descubiertos) no están disponibles para las cuentas restringidas.

> **Clonar permisos**: elija la persona de origen y marque a quién se copia su ámbito; es más rápido que definirlo desde cero.

## Contraseñas y accesos

- En el código de la página las contraseñas siempre se sustituyen por asteriscos. El botón **Mostrar** obtiene la contraseña con una solicitud aparte y exige el permiso sobre las contraseñas de ese elemento.
- Las contraseñas de las cuentas, del acceso de administración, de los dispositivos escaneados y de las redes WiFi, así como el PIN, el PUK y la contraseña APN de las tarjetas SIM, están cifrados en la base de datos.
- **Acceso de administración** (pestaña «Datos» de un servidor, hipervisor, dispositivo o VM): dirección del panel (iDRAC, iLO, web), protocolo, usuario y contraseña; un elemento puede tener varios.
- **Cuentas y accesos** (pestaña de la ficha): cuentas de usuario que existen en el elemento. El agente importa las cuentas locales de Linux y Windows sin contraseñas. El escaneo de routers, switches y firewalls añade las cuentas de administrador (MikroTik, FortiGate, FortiManager, FortiAnalyzer, Cisco) con su rol, direcciones de confianza y 2FA. La contraseña no se puede leer, así que la columna de contraseña muestra «NO DISPONIBLE». Una cuenta que el siguiente escaneo ya no encuentra se desactiva, no se borra.
- `Acceso a recursos` en el menú es una tabla transversal: quién tiene cuenta en qué. Todos los accesos están en una tabla con la columna **Tipo** (switches, routers, hipervisores, servidores, VM, aplicaciones, proyectos). El campo **Buscar** busca en todas las columnas a la vez (p. ej., «marek» encuentra el login, la persona y el recurso), los campos bajo los encabezados filtran una columna y los mosaicos sobre la tabla muestran solo un tipo.

## Tokens de API y cuentas

Un token de API no es una cuenta de usuario: no está sujeto a las restricciones de ámbito ni al filtro global y ve todo el inventario (sin contraseñas). Por eso solo un administrador crea tokens; véase [API](help:api).
