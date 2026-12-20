# Solución de problemas
<!-- grupa: Administración | opis: Las situaciones más frecuentes: un escaneo no funciona, se rechaza un agente o una sonda, faltan datos. -->

## Un escaneo termina con error

Empiece por el botón **Registro** junto al dispositivo en «Agentes de escaneo»: contiene la respuesta completa del dispositivo y una conclusión.

| Síntoma | Qué comprobar |
|---|---|
| «Sin conexión… Connection timed out» | el servidor no llega a la dirección: red, VPN, firewall. Si el dispositivo está en una red aislada, use una [sonda](help:sondy) |
| «Connection refused» | puerto incorrecto o servicio SSH / API desactivado en el dispositivo |
| «El dispositivo rechazó el inicio de sesión con contraseña» | usuario y contraseña; si la cuenta puede iniciar sesión con contraseña por SSH; el registro describe la contraseña guardada (longitud, espacios al final) sin su contenido |
| MikroTik rechaza el inicio de sesión aunque la contraseña es correcta | una cuenta con clave SSH cargada desactiva la contraseña (`/ip ssh password-authentication`); restricción de direcciones en la cuenta; falta el permiso `ssh` en el grupo |
| «sin algoritmos comunes» | un dispositivo muy antiguo o muy nuevo; el resultado de la negociación con el servidor SSH está en el registro |
| el escaneo se realizó, pero algunos datos están vacíos | la cuenta no tiene permiso para leer esa parte (p. ej. el volcado de la configuración, los procesos de los puertos sin root); el registro lo indica |

## Los escaneos no se ejecutan solos

- El encabezado de la lista «Dispositivos escaneados de forma remota» muestra el estado del escaneo automático. Cuando «no funciona», compruebe el contenedor `sysmon_scheduler` (`docker logs sysmon_scheduler`).
- El dispositivo debe estar activado en la lista. Un dispositivo desvinculado tras eliminar un elemento o una sonda queda desactivado; el mensaje de la columna «Estado» indica el motivo.
- «escaneando…» durante mucho tiempo en un dispositivo de una sonda: la sonda no ha enviado el resultado; a los 20 minutos el trabajo vuelve a la cola.

## Se rechaza un agente

| Respuesta | Solución |
|---|---|
| 401 `unauthorized` | cree un token con el ámbito `ingest` en «Configuración → API → Tokens y registro» e introdúzcalo en `SYS_MON_TOKEN` |
| 403 `forbidden` | el token no tiene el ámbito `ingest` |
| 403 `agent_blocked` | el agente se eliminó en el panel: «Desbloquear» en la lista de agentes bloqueados |
| sin respuesta | el host no llega al portal; el informe queda en un archivo y se puede subir manualmente |
| Windows: error de certificado (confianza SSL/TLS) | el portal tiene un certificado autofirmado: añada `-SkipCertificateCheck` o instale el certificado en el host |
| Windows: «la ejecución de scripts está deshabilitada» | ejecútelo mediante `powershell -ExecutionPolicy Bypass -File …` |

## Una sonda muestra «sin conexión»

- Revise el registro de la sonda (`docker logs sysmon_probe`): la primera línea de error indica si el portal no está disponible o si rechazó el token.
- Tras «Nuevo token» en el panel, el anterior deja de funcionar: introduzca el nuevo en la máquina de la sonda y vuelva a iniciarla.
- Certificado autofirmado del portal: defina `SYSMON_INSECURE_TLS=1` en la sonda.

## Faltan versiones o software

- Las columnas «Firmware» y «Versión de hardware» solo se rellenan con un escaneo correcto del dispositivo.
- Una VM con el nombre del sistema en gris se conoce solo por el hipervisor: añádala al escaneo (SSH) o ejecute en ella el agente.
- ¿Un programa no está en la lista de software? Consulte «Buscar en paquetes»: allí están todos los paquetes, también los no reconocidos como programa.

## Columna CVE

- «a la espera de la base» no desaparece: compruebe el estado de la descarga en `Versiones y software → Vulnerabilidades (CVE)`; la tabla de bases muestra un error si NVD no estaba disponible. La descarga la realiza el programador de escaneos (contenedor `sysmon_scheduler`), que debe tener acceso a Internet.
- «sin comprobar»: pase el cursor sobre el distintivo; la ayuda emergente indica qué falta (la versión, la compatibilidad con el producto).
- Una vulnerabilidad parece obsoleta o no afecta al dispositivo: márquela en la ventana de detalles, si es necesario «para todos los dispositivos» ([Vulnerabilidades (CVE)](help:podatnosci#rozpatrzenie-podatnosci)).

## La API devuelve un error

- 401: falta el encabezado `Authorization: Bearer …` o el token está revocado o caducado.
- 403: el token no tiene el ámbito que exige la operación (el ámbito figura junto a cada operación en la documentación).
- 422: campos no válidos; la respuesta enumera cada uno en `fields` con una descripción.
- Cada solicitud, también las rechazadas, está en el registro de la página de tokens.

## Elementos duplicados

- Dos entradas del mismo host tras un escaneo y una importación: vincule el host descubierto al elemento existente ([Hosts descubiertos](help:otoczenie)) o elimine la entrada innecesaria.
- La sincronización por la API crea duplicados de dispositivos conocidos por los escaneos: use `match` en la primera escritura ([API](help:api)).
