# Monitorización y notificaciones
<!-- grupa: Datos y vistas | opis: La campana junto a un valor, la referencia, correos, SMS y llamadas HTTP, y las horas de envío. -->

## La campana junto a un valor

En la ficha de un servidor, hipervisor, máquina o dispositivo de red, los valores importantes tienen una campana. Al hacer clic se abre una ventana:

- **Condiciones**: mayor que, menor que, distinto de. Se pueden marcar varias; cualquiera de ellas activa la alarma. Los textos (p. ej. versión, número de serie) solo tienen «distinto de».
- **Referencia**: un campo de condición vacío significa comparación con el valor de referencia.
- **Notificaciones**: cuáles se deben enviar. Sin ninguna, la alarma solo se ve en el portal.
- **Alarma solo tras lecturas consecutivas**: p. ej. 3, para que un pico breve no despierte a nadie por la noche.

Puede cambiarlo quien tenga permiso para editar el elemento.

## La referencia (estrella)

La pestaña **Monitorización** de la ficha muestra todos los valores que se pueden vigilar: estado, uso, sensores, componentes, interfaces, particiones, puertos, versiones y vulnerabilidades. La estrella guarda el valor actual como referencia. Cada escaneo posterior se compara con ella y una diferencia activa la alarma.

Ejemplo: una estrella junto a «Lista de puertos abiertos» avisa de cada puerto nuevo y de cada puerto cerrado.

Después de un cambio planificado, vuelva a hacer clic en la estrella: el nuevo valor será la referencia.

## Alarmas

La página `Alarmas` reúne todos los valores monitorizados y el historial. El número de alarmas activas aparece también junto a la campana de la barra superior. Los valores se comprueban cada minuto, pero solo cambian tras un nuevo escaneo.

## Notificaciones

`Configuración → Notificaciones → Notificaciones`: a quién, cómo y qué enviar.

| Método | Qué indicar |
|---|---|
| Correo | destinatarios, asunto, texto |
| SMS | destinatarios con número de teléfono, texto |
| HTTP POST | URL, cabeceras, parámetros o JSON propio |
| HTTP GET | URL, cabeceras, parámetros |

En el asunto, el texto y los parámetros funcionan campos como `[element]`, `[param]`, `[value]`, `[condition]`, `[state]`, `[link]`. La lista completa está debajo del formulario.

El botón «Enviar prueba» envía la versión guardada con datos de ejemplo. Un envío fallido se repite: tres intentos en total.

## Horarios

Un horario indica **cuándo se puede enviar**. Son líneas en formato cron: `minuto hora día mes día-de-la-semana`.

| Línea | Significado |
|---|---|
| `* 8-15 * * 1-5` | de 8:00 a 15:59 en días laborables |
| `* * * * 6,0` | todo el sábado y el domingo |
| `0 * * * *` | solo a la hora en punto |

Las líneas se pueden componer con días y horas: por defecto está marcado **Todo el día**, y al desmarcarlo se activan las horas desde–hasta. Debajo se ve el patrón cron resultante, que el botón «Añadir» agrega a la lista; al lado se ven los próximos 7 días. Una alarma fuera de ese horario no se pierde: la notificación se envía cuando el horario lo permite, si la alarma sigue activa.

## Correo y SMS

`Configuración → Notificaciones → Correo y SMS` (solo administrador):

- **SMTP**: servidor, puerto, cifrado, usuario, contraseña y dirección del remitente.
- **SMSAPI**: token del panel de smsapi.pl y nombre del remitente. «solo comprobar» prueba la conexión sin enviar nada y sin coste.
- **Dirección del portal**: con ella se forman los enlaces de los mensajes.

La contraseña y el token se guardan cifrados en la base de datos y no vuelven al navegador. La misma configuración sirve para [los códigos de acceso y el restablecimiento de contraseña](help:konto).
