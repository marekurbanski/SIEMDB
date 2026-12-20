# Acciones de energía y registro
<!-- grupa: Administración | opis: Reiniciar, apagar y encender desde el panel, con confirmación y registro. -->

## Botones en el encabezado de la ficha

Las fichas de servidores, hipervisores, VM y dispositivos de red tienen en el encabezado botones de acción: reiniciar, apagar y, en las VM, también encender. Solo los ve un usuario con el permiso «Acciones de energía».

- Cada acción requiere **confirmación escribiendo el nombre** del elemento.
- La acción se ejecuta mediante el acceso de escaneo guardado o el acceso de administración (SSH / API) de ese elemento.

## Ejecución

La acción se ejecuta justo después de la confirmación. El antiguo modo de simulación se ha eliminado: quien tiene el permiso reinicia y apaga de verdad. Las simulaciones anteriores quedan en el registro como «simulación».

## Registro de acciones

`Registro de acciones` en el menú muestra cada acción: quién, cuándo, en qué, qué comando, en qué modo y con qué resultado. Las entradas se conservan incluso tras eliminar el elemento, como rastro de auditoría. El periodo de conservación se define en [Configuración](help:ustawienia).

## Limitaciones

- Las acciones las ejecuta el portal. Los dispositivos accesibles solo a través de una [sonda](help:sondy) no admiten acciones de energía.
