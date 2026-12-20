# API y tokens
<!-- grupa: Administración | opis: Acceso para otros sistemas, agentes y sondas: tokens, ámbitos y sincronización en ambos sentidos. -->

La API permite a otros sistemas leer y escribir el inventario, consultar las versiones del software y enviar resultados de escaneos. La lista completa de operaciones, con ejemplos en curl, PHP, Python, JavaScript y PowerShell, está en la [Documentación de la API](index.php?page=apidocs); allí también puede probar cada solicitud.

## Tokens

`Configuración → API → Tokens y registro` (solo administrador):

- Cada cliente (equipo, sistema, agente) recibe **su propio token** con ámbitos:

| Ámbito | Permite |
|---|---|
| `read` | leer el inventario, las versiones y el software |
| `write` | añadir y modificar elementos |
| `ingest` | enviar resultados de escaneos (agente) |
| `probe` | el funcionamiento de una sonda; el token se crea junto con la sonda en «Agentes de escaneo» |

- El token se muestra **una sola vez**, justo después de crearlo. En la base de datos solo queda su hash, por lo que un token perdido no se puede leer: revóquelo y cree uno nuevo.
- Un token se puede **revocar** y se le puede asignar una **fecha de caducidad**.
- La lista muestra el último uso y un contador, y el **registro** recoge cada solicitud, también las rechazadas.

> Conceda solo los ámbitos necesarios. Un token ve todo el inventario (sin contraseñas, claves ni cuentas); no está sujeto a las restricciones de los usuarios.

## Primera solicitud

```
curl -H "Authorization: Bearer $TOKEN" https://portal-address/api.php/v1/ping
```

La respuesta contiene el nombre del token y sus ámbitos. El token se indica siempre en el encabezado, nunca en la dirección.

## Sincronización con otro sistema

- **`external_id`**: identificador del elemento en el otro sistema. La siguiente escritura con el mismo `external_id` actualiza el mismo elemento. Se guarda junto con el origen del token, de modo que dos equipos pueden usar los mismos números.
- **`match`**: campos (p. ej. nombre, dirección de administración) con los que se busca un elemento que ya está en el inventario, p. ej. creado por un escaneo. Sin esto, la primera sincronización duplicaría los dispositivos.
- **`updated_since`**: elementos modificados desde un momento dado; es la base de la sincronización incremental en el otro sentido.

En caso de conflicto prevalece la última escritura, y los campos que rellenan los escaneos se sobrescriben en el próximo escaneo del dispositivo.

## Qué no hace la API

- No da acceso a contraseñas, claves, cuentas de los dispositivos ni informes de agentes.
- No elimina elementos: la eliminación, con limpieza de vínculos, solo es posible en el panel.

## Especificación OpenAPI

En la página de la documentación está el archivo `openapi.json` (también en `/api.php/v1/openapi.json`). Se puede cargar en Swagger UI, Postman o un generador de clientes en cualquier lenguaje.

## El agente y el token

La dirección `agent.php` solo acepta informes con un token válido con el ámbito `ingest` (variable `SYS_MON_TOKEN` del agente). La página de tokens tiene un interruptor que desactiva temporalmente esta exigencia mientras se migran los agentes antiguos; de forma predeterminada está activada. Detalles: [Agente en un host](help:agent).
