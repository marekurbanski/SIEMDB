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
| comprobación rápida (cada pocos minutos) | responde el ping o el puerto de administración – funciona; no responde nada – no responde |

- En las listas, el campo **Estado** muestra el estado actual y una barra de las últimas 24 horas: verde, activo; rojo, no responde; gris, sin comprobar, con el porcentaje de disponibilidad.
- La ficha del elemento tiene la pestaña **Disponibilidad**: rango de 24 h / 7 días / 30 días, línea de tiempo y lista de interrupciones (desde–hasta, duración, motivo).

> Un escaneo fallido del hipervisor no significa que sus VM no funcionen: en su historial aparece un hueco gris «sin comprobar».

## Comprobación rápida

Aparte del escaneo completo, cada pocos minutos (5 por defecto) el portal solo comprueba si los dispositivos de «Agentes de escaneo» están vivos: hace ping a todas las direcciones a la vez, se conecta al puerto de administración (SSH, WinRM, API, Telnet, sin iniciar sesión) y, con SNMP, lee el tiempo de actividad (si baja = reinicio). Un puerto cerrado también significa que el host está vivo. Miles de dispositivos tardan unas decenas de segundos, así que el estado en el Monitor y en las notificaciones está al día aunque el escaneo completo sea poco frecuente. Los dispositivos detrás de un agente relay los comprueba el propio agente (desde la versión 2.1.9); los que están detrás de una sonda o a través de un hop, solo el escaneo completo. El resultado aparece junto al dispositivo en «Agentes de escaneo» (icono de corazón) y en la cabecera del Monitor; el intervalo se ajusta en [Ajustes](help:ustawienia) (0 = desactivada).

## Uso y gráficos

- La pestaña **Resumen** de un hipervisor, VM, servidor y dispositivo de red muestra el uso actual de CPU, RAM y discos y los gráficos.
- Rango del gráfico: 24 h, 7 días, 30 días, un año.
- Las VM de un hipervisor tienen datos de uso sin instalar nada en el sistema invitado (los discos y las direcciones IP requieren las herramientas de invitado, p. ej. VMware Tools).
- Un hipervisor ESXi muestra además el consumo eléctrico y los sensores de hardware.

Las muestras se crean en cada escaneo; de ahí la importancia del escaneo automático cada 15 minutos. El tiempo de conservación del historial se define en [Configuración](help:ustawienia).
