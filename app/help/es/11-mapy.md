# Mapas y diagramas
<!-- grupa: Datos y vistas | opis: Vistas gráficas de la infraestructura: mapa por capas, diagramas clásicos y mapa de un solo proyecto. -->

## Mapa por capas

`Mapas → Mapa por capas` dibuja todo el inventario en capas que se activan y desactivan: ubicaciones, servidores, VM, dispositivos de red, redes, VLAN, cables, proyectos, rutas y, en la capa «Hosts descubiertos», los hosts aún sin describir. Active solo las capas que necesite en cada momento.

El campo **Columnas** divide el mapa en centros de datos o zonas de red, y el campo **Zona de red** deja una sola zona. Los dispositivos que conectan zonas tienen su propia columna.

## Diagramas clásicos

`Mapas → Diagramas clásicos` muestra diagramas de ubicaciones, redes e infraestructura con líneas de conexión.
El campo **Agrupación** dibuja los marcos por centro de datos o por zona de red.

| Acción | Efecto |
|---|---|
| arrastrar el fondo | mueve el diagrama |
| rueda del ratón | acerca y aleja |
| arrastrar un elemento | cambia su posición (el botón «Disposición» restaura el orden) |
| pasar el cursor | resalta las conexiones del elemento |
| clic | vista rápida |
| doble clic | ficha completa del elemento |

También hay un modo de pantalla completa (salir: `Esc`).

## Mapa del proyecto

El botón «Mapa de dependencias del proyecto» de la ficha del proyecto (`Proyectos → Proyectos`) abre el diagrama de un solo proyecto: aplicaciones, VM, hipervisores, servidores, racks, centros de datos, VLAN y rutas de acceso. Es la forma más rápida de ver de qué depende un proyecto.

## Conviene saber

- Los mapas respetan el [filtro global](help:start#filtr-globalny): elegir una empresa o un proyecto simplifica el diagrama.
- Los usuarios con ámbito restringido no tienen acceso a los mapas transversales.
