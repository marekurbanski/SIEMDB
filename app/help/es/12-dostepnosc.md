# Disponibilidad, uso y gráficos
<!-- grupa: Datos y vistas | opis: Si un elemento estaba activo y cuánta carga tenía: campo «Estado», pestaña «Disponibilidad» y gráficos de uso. -->

## Campo «Estado» e historial de disponibilidad

Cada escaneo registra si el elemento respondía en ese momento:

| Qué ocurrió | Cómo se registra |
|---|---|
| escaneo correcto | activo |
| tiempo de espera agotado o conexión rechazada | no responde |
| error de inicio de sesión | responde (con descripción: el dispositivo funciona, solo que no nos dejó entrar) |
| VM | según el estado de energía que indica el hipervisor |
| interfaz | según el estado del enlace |
| host descubierto | según el ping |

- En las listas, el campo **Estado** muestra el estado actual y una barra de las últimas 24 horas: verde, activo; rojo, no responde; gris, sin comprobar, con el porcentaje de disponibilidad.
- La ficha del elemento tiene la pestaña **Disponibilidad**: rango de 24 h / 7 días / 30 días, línea de tiempo y lista de interrupciones (desde–hasta, duración, motivo).

> Un escaneo fallido del hipervisor no significa que sus VM no funcionen: en su historial aparece un hueco gris «sin comprobar».

## Uso y gráficos

- La pestaña **Resumen** de un hipervisor, VM, servidor y dispositivo de red muestra el uso actual de CPU, RAM y discos y los gráficos.
- Rango del gráfico: 24 h, 7 días, 30 días, un año.
- Las VM de un hipervisor tienen datos de uso sin instalar nada en el sistema invitado (los discos y las direcciones IP requieren las herramientas de invitado, p. ej. VMware Tools).
- Un hipervisor ESXi muestra además el consumo eléctrico y los sensores de hardware.

Las muestras se crean en cada escaneo; de ahí la importancia del escaneo automático cada 15 minutos. El tiempo de conservación del historial se define en [Configuración](help:ustawienia).
