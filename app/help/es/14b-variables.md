# RCE: Variables

<!-- grupa: Scripts | opis: Conjuntos de valores por dispositivo (CSV/XLSX) y sustitución de [VALUEn] en scripts RCE, p. ej. cambios periódicos de contraseñas. -->

El menú **RCE → Variables** guarda conjuntos de valores para los dispositivos. Un script RCE puede utilizarlos.

## Subir un conjunto

1. Suba un archivo **CSV** (punto y coma o coma, UTF-8 o Windows-1250) o **XLSX** (la primera hoja, hasta 2 MB).
2. Asigne las columnas: cuál es IP, Serial, Model, OS version y cuáles forman un par `variableN` (nombre) y `valueN` (valor), hasta 10 pares.
   La sugerencia procede de los encabezados. Se requiere exactamente una IP. Los pares se indican siempre juntos.
3. Guarde. El conjunto recibe un nombre y la información de quién lo subió y cuándo. Los valores se cifran en la base de datos y se enmascaran en la vista previa.

Las filas erróneas (p. ej. una IP no válida) impiden guardar y se muestran sus números.

## Script con un conjunto

En el formulario del script:
- **Conjunto de variables**: elija un conjunto o «ninguno».
- **Debe coincidir con el dispositivo**: marque los campos (IP, Serial, Model, OS version). Una fila del conjunto coincide con el dispositivo cuando coinciden todos los campos marcados.
  En una fila del conjunto se puede usar `*` como máscara (p. ej. `SN-*`).
- En el contenido del script use **[VALUE1]** … **[VALUE10]**. Al ejecutar el script, cada `[VALUEn]` se sustituye por el valor de la columna `valueN` de la fila coincidente. Las columnas `variableN` son solo una descripción (el nombre de la variable) y no se sustituyen.

Un dispositivo con el que no coincide ninguna fila, o con el que coincide más de una, se omite y el motivo se muestra en la vista de selección.
Un script con variables pero sin conjunto no se puede guardar.

## Seguridad

- La sustitución se produce solo al ejecutar el script. El historial de trabajos no contiene los valores de las variables y el resultado del dispositivo los enmascara (`***`).
- Los trabajos para agentes reciben el contenido ya sustituido por el canal portal–agente (túnel SSH del agente).
- Cada subida y eliminación de un conjunto queda en el registro de eventos.
