# Inicio de sesión, contraseña y mi cuenta
<!-- grupa: Administración | opis: Código de la aplicación o por SMS, restablecimiento y requisitos de contraseña. -->

## Dos pasos de inicio de sesión

Después de la contraseña, el portal pide un código de 6 dígitos. El método se define en la cuenta:

- **Aplicación** (p. ej. Microsoft Authenticator): en el primer inicio de sesión se escanea un código QR; después se escribe el código de la aplicación,
- **SMS**: el código llega al teléfono guardado en la cuenta y es válido 5 minutos. Se puede enviar otro pasado un minuto.

Los SMS funcionan cuando un administrador ha configurado [SMSAPI](help:alarmy).

## Recordarme durante 48 h

Si marca esta casilla en la página de inicio de sesión, este navegador no pide la contraseña ni el código durante 48 horas desde el inicio de sesión, aunque lo cierre. El plazo no se prolonga solo. Cerrar la sesión, cambiar la contraseña o el método de acceso y desactivar la cuenta lo terminan antes. No la marque en un ordenador ajeno.

## Mi cuenta

Haga clic en su nombre en la barra superior. Allí puede:

- cambiar la contraseña: se cierra la sesión en los demás navegadores,
- pasar de la aplicación a SMS o al revés,
- pasar la aplicación a otro teléfono.

Cada cambio requiere la contraseña actual.

## He olvidado mi contraseña

El enlace de la página de inicio de sesión envía un correo con una dirección para establecer una contraseña nueva. Funciona 60 minutos y una sola vez. El segundo paso sigue siendo obligatorio.

El enlace se ve cuando en `Correo y SMS` están configurados el correo y la dirección del portal.

## Requisitos de contraseña

`Configuración → General → Requisitos de contraseña`: longitud, mayúscula y minúscula, cifra, carácter especial. Se aplican a cuentas nuevas, cambios y restablecimientos. Las contraseñas actuales siguen funcionando.

## Si no se puede iniciar sesión

- Un administrador puede restablecer 2FA o cambiar el método en la página `Usuarios`.
- Si no puede entrar ningún administrador, ejecute en el servidor: `docker exec sysmon_app php /var/www/app/cli/reset-2fa.php correo@dominio`. En el siguiente inicio de sesión aparecerá un código QR nuevo.

Nadie puede crear su propia cuenta: lo hace un administrador.
