# Monitoring and notifications
<!-- grupa: Data and views | opis: The bell next to a value, the reference, emails, SMS and HTTP calls, and sending hours. -->

## The bell next to a value

On the page of a server, hypervisor, machine or network device, important values have a bell. Clicking it opens a small window:

- **Conditions** – greater than, less than, different from. You can select several; any one of them raises the alarm. Texts (e.g. a version or serial number) only have “different from”.
- **Reference** – an empty condition field means a comparison with the reference value.
- **Notifications** – which ones to send. Without any, the alarm is visible only in the portal.
- **Alarm only after consecutive readings** – e.g. 3, so that a short spike does not wake anyone at night.

Anyone who can edit the item can change this.

## The reference (star)

The **Monitoring** tab on the page lists every value that can be watched: state, usage, sensors, components, interfaces, partitions, ports, versions and vulnerabilities. The star saves the current value as the reference. Every later scan is compared with it, and a difference raises an alarm.

Example: a star next to “List of open ports” reports every newly opened and every closed port.

After a planned change click the star again – the new value becomes the reference.

## Alarms

The `Alarms` page gathers all monitored values and the history. The number of active alarms is also shown next to the bell in the top bar. Values are checked every minute, but they change only after a new scan.

## Notifications

`Settings → Notifications → Notifications`: to whom, how and what to send.

| Method | What to enter |
|---|---|
| Email | recipients, subject, body |
| SMS | recipients with a phone number, body |
| HTTP POST | URL, headers, parameters or custom JSON |
| HTTP GET | URL, headers, parameters |

Fields such as `[element]`, `[param]`, `[value]`, `[condition]`, `[state]`, `[link]` work in the subject, body and parameters. The full list is below the form.

The “Send a test” button sends the saved version with sample data. A failed message is retried: three attempts in total.

## Schedules

A schedule says **when sending is allowed**. It consists of cron lines: `minute hour day month weekday`.

| Line | Meaning |
|---|---|
| `* 8-15 * * 1-5` | from 8:00 to 15:59 on working days |
| `* * * * 6,0` | all Saturday and Sunday |
| `0 * * * *` | only on the full hour |

You can build lines from days and hours: **All day** is ticked by default, and unticking it enables the from–to hours. The resulting cron pattern is shown below, and the “Add” button appends it to the list, and the next 7 days are shown beside it. An alarm outside these hours is not lost: the notification goes out when the schedule allows it, if the alarm is still active.

## Email and SMS

`Settings → Notifications → Email and SMS` (administrator only):

- **SMTP** – server, port, encryption, login, password and sender address.
- **SMSAPI** – a token from the smsapi.pl panel and the sender name. “only check” tests the connection without sending anything or paying.
- **Portal address** – links in messages are built from it.

The password and token are stored encrypted in the database and never return to the browser. The same configuration serves [login codes and password reset](help:konto).
