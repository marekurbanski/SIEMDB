# HTTPS y dominio
<!-- grupa: Administración | strony: https | opis: Conexión cifrada con el portal: certificado autofirmado, certificado de dominio y redirección desde HTTP. -->

El portal funciona a la vez por HTTP y HTTPS. Los puertos HTTP y HTTPS se eligen en la instalación (Enter = 8080 y 8443 o el primero libre); se conservan en los siguientes arranques y actualizaciones, y se cambian con `./install.sh --ports`. Al principio usa un certificado autofirmado, del que el navegador avisa. La configuración está en el menú, en `HTTPS y dominio` (solo administrador).

## Certificado autofirmado

1. Escriba los nombres y direcciones con los que abre el portal, p. ej. `siem.example.com` y `192.168.1.10`.
2. Pulse **Crear certificado autofirmado**. El servidor web lo carga en unos segundos, sin interrupción.
3. Para que el navegador no avise, descargue el certificado y añádalo a los de confianza en su ordenador.

El certificado autofirmado se renueva solo 30 días antes de caducar. El nuevo hay que volver a añadirlo a los de confianza.

## Certificado de dominio

- **Tiene certificado y clave:** suba ambos archivos en formato PEM, con los certificados intermedios en el mismo archivo o aparte.
- **No tiene clave:** escriba el dominio, pulse **Crear solicitud (CSR)**, descárguela y envíela a una autoridad de certificación. Suba el certificado recibido sin clave.

La clave se guarda cifrada en la base de datos y no se puede descargar del portal. El portal no renueva un certificado subido. Muestra un aviso en el panel 30 días antes de que caduque.

## Conectar un dominio

1. En el DNS, apunte el registro A del dominio a la dirección del servidor.
2. Para una dirección sin número de puerto, ejecute en el servidor `./install.sh --https-port 443` y abra ese puerto en el cortafuegos.
3. Suba el certificado de dominio.
4. En la página de correo y SMS cambie la dirección del portal: con ella se forman los enlaces de los mensajes.

## Redirección desde HTTP

Solo se puede activar con el portal abierto por HTTPS. Los agentes y la API pueden seguir usando HTTP. Si HTTPS deja de funcionar, desactive la redirección en el servidor:

`docker exec -u www-data sysmon_app php /var/www/app/cli/tls.php --redirect=off`

Para volver al certificado autofirmado, use el mismo comando con `--self-signed`.
