# Acciones de energía y registro
<!-- grupa: Administración | opis: Reiniciar, apagar y encender desde el panel, con confirmación, registro y modo de simulación. -->

## Botones en el encabezado de la ficha

Las fichas de servidores, hipervisores, VM y dispositivos de red tienen en el encabezado botones de acción: reiniciar, apagar y, en las VM, también encender. Solo los ve un usuario con el permiso «Acciones de energía».

- Cada acción requiere **confirmación escribiendo el nombre** del elemento.
- La acción se ejecuta mediante el acceso de escaneo guardado o el acceso de administración (SSH / API) de ese elemento.

## Modo de simulación

De forma predeterminada las acciones funcionan en **modo de simulación**: el panel muestra lo que ejecutaría y añade una entrada al registro, pero **no envía nada a los dispositivos**. El encabezado de la ficha lo indica con el distintivo «simulación».

La ejecución real la activa el administrador del servidor con la línea `SYSMON_POWER_ENABLED=1` en el archivo `.env` y el comando `./run.sh`.

> Antes de activar la ejecución real, revise algunas simulaciones en el registro: verá exactamente qué comando llegaría al dispositivo.

## Registro de acciones

`Registro de acciones` en el menú muestra cada acción: quién, cuándo, en qué, qué comando, en qué modo y con qué resultado. Las entradas se conservan incluso tras eliminar el elemento, como rastro de auditoría. El periodo de conservación se define en [Configuración](help:ustawienia).

## Limitaciones

- Las acciones las ejecuta el portal. Los dispositivos accesibles solo a través de una [sonda](help:sondy) no admiten acciones de energía.
