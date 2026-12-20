# Sondas: redes a las que el portal no llega
<!-- grupa: Escaneo | opis: Una máquina en una red aislada que escanea los dispositivos de allí y envía los resultados al portal. -->

Una sonda resuelve esta situación: los dispositivos están en una red a la que el servidor SIEMDB no tiene acceso, pero hay en ella una máquina que ve tanto esa red como el portal. La sonda ejecuta **el mismo motor de escaneo** que el portal y devuelve los resultados por la API. Solo establece conexiones salientes (HTTPS al portal): el portal no necesita ver esa red.

## Cómo funciona

1. Cada 30 segundos la sonda pide trabajos al portal.
2. Recibe los dispositivos a los que les toca el escaneo: los solicitados con el botón «Actualizar» o los del escaneo periódico (cada 15 minutos).
3. Se conecta al dispositivo (SSH o API), recoge los datos y los envía al portal.
4. El portal los guarda igual que los resultados de sus propios escaneos: inventario, versiones, registro, historial de disponibilidad.

Se admiten todos los tipos de dispositivos, así como el [escaneo del entorno](help:otoczenie): el portal indica los hosts que ve el dispositivo, y la sonda les hace ping desde el dispositivo y comprueba los puertos desde su propia red.

## Puesta en marcha de una sonda

1. `Configuración → Agentes → Agentes de escaneo → Sondas`: indique un nombre y elija **Añadir sonda y mostrar token**. El token se muestra una sola vez.
2. En la máquina de la sonda (Linux con Docker) copie el directorio del proyecto e indique en el archivo `docker-compose.probe.yml` la dirección del portal (`SYSMON_URL`) y el token (`SYSMON_PROBE_TOKEN`).
3. Ejecute:

```
docker compose -f docker-compose.probe.yml up -d --build
```

4. En la lista de sondas el estado cambia a «conectada».
5. Para los dispositivos de esa red elija en el formulario **Escaneado por: Sonda …**.

Sin Docker basta con PHP con la extensión curl, `ssh` y `sshpass`:

```
SYSMON_URL="https://portal-address" SYSMON_PROBE_TOKEN="smk_..." php app/cli/probe.php
```

Con `--once` realiza una sola pasada y termina (p. ej. desde cron). Registro de la sonda: `docker logs -f sysmon_probe`.

## Contraseñas de los dispositivos

| Variante | Cómo funciona | Cuándo |
|---|---|---|
| Contraseña en el portal (predeterminada) | cifrada en la base de datos, se envía a la sonda con cada trabajo | cómodo: un solo lugar de gestión |
| Contraseña guardada solo en la sonda | el portal no la guarda; la sonda la toma de su propio archivo | cuando las contraseñas no deben salir de esa red |

Para la segunda variante marque junto al dispositivo «Contraseña guardada solo en la sonda» y cree en la sonda el archivo indicado en la variable `SYSMON_PROBE_SECRETS`:

```
{
  "LAB-CCR": {"username": "scanner", "password": "..."},
  "10.1.0.5": {"password": "..."}
}
```

La clave es el nombre del dispositivo o su dirección. La entrada del archivo tiene prioridad también cuando el portal conoce la contraseña.

## Estado y gestión

- La lista de sondas muestra el estado («conectada» / «sin conexión desde…»), la máquina, la versión, la última conexión y el número de dispositivos.
- **Nuevo token** invalida el anterior: úselo tras trasladar una sonda o si sospecha una filtración, y después introduzca el nuevo token en la máquina de la sonda.
- **Eliminar una sonda** revoca el token y desactiva sus dispositivos; asígneles otra sonda o el escaneo desde el portal.

> El token de la sonda permite descargar las credenciales de los dispositivos de esa sonda, por lo que solo un administrador gestiona las sondas. Una sonda no tiene acceso a los dispositivos de otras sondas ni al resto del inventario.

## Limitaciones

- Las acciones de energía (reinicio, apagado) las ejecuta el portal: no funcionarán con dispositivos accesibles solo a través de una sonda.
- Si una sonda no envía el resultado en 20 minutos, el dispositivo vuelve a la cola.

## Agente relay

Si también necesita una consola SSH/Telnet a los dispositivos de esa red, o es el portal el que debe establecer la conexión, use un **Agente relay** (menú **Configuración → Agentes → Agente relay**).
En «Agentes de escaneo» aparece como la sonda «Agente …», y sus dispositivos están asignados a ella.
