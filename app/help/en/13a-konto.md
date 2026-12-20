# Logging in, password and my account
<!-- grupa: Administration | opis: A code from an app or SMS, password reset and password requirements. -->

## Two login steps

After the password the portal asks for a 6-digit code. The method is set on the account:

- **App** (e.g. Microsoft Authenticator) – at the first login you scan a QR code, later you type the code from the app,
- **SMS** – the code arrives on the phone saved in the account and is valid for 5 minutes. A new one can be sent after a minute.

SMS works once an administrator has configured [SMSAPI](help:alarmy).

## Remember me for 48h

When you tick this box on the login page, this browser does not ask for the password or the code for 48 hours after logging in, even after it is closed. The period does not extend itself. Logging out, changing the password or the login method, or disabling the account ends it earlier. Do not tick it on someone else's computer.

## My account

Click your name in the top bar. There you can:

- change your password – other browsers are logged out,
- switch from the app to SMS or the other way round,
- move the app to a new phone.

Every change requires the current password.

## I forgot my password

The link on the login page sends an email with an address for setting a new password. It works for 60 minutes and only once. The second login step still applies.

The link is visible when email and the portal address are set in `Email and SMS`.

## Password requirements

`Settings → General → Password requirements`: length, uppercase and lowercase letter, digit, special character. They apply to new accounts, password changes and resets. Existing passwords keep working.

## When you cannot log in

- An administrator can reset 2FA or change the login method on the `Users` page.
- If no administrator can get in, run on the server: `docker exec sysmon_app php /var/www/app/cli/reset-2fa.php address@email`. The next login shows a new QR code.

Nobody can create an account on their own – an administrator does it.
