# API and tokens
<!-- grupa: Administration | opis: Access for other systems, agents and probes – tokens, scopes and synchronization in both directions. -->

The API lets other systems read and write the inventory, ask about software versions and send scan results. The full list of operations with examples in curl, PHP, Python, JavaScript and PowerShell is in the [API documentation](index.php?page=apidocs) – you can also try every request there.

## Tokens

`Settings → API → Tokens and log` (administrator only):

- Every client – a team, a system, an agent – gets **its own token** with scopes:

| Scope | Allows |
|---|---|
| `read` | reading the inventory, versions and software |
| `write` | adding and changing items |
| `ingest` | sending scan results (agent) |
| `probe` | the work of a probe – the token is created together with the probe in “Scanning agents” |

- A token is shown **only once**, right after it is created. Only its hash stays in the database, so a lost token cannot be read – revoke it and create a new one.
- A token can be **revoked** and given an **expiry date**.
- The list shows the last use and a counter, and the **log** – every request, also rejected ones.

> Give only the scopes that are needed. A token sees the whole inventory (without passwords, keys and accounts) – it is not subject to user restrictions.

## First request

```
curl -H "Authorization: Bearer $TOKEN" https://portal-address/api.php/v1/ping
```

The response contains the token name and its scopes. The token is always given in the header, never in the address.

## Synchronization with another system

- **`external_id`** – the identifier of the item in the other system. The next write with the same `external_id` updates the same item. It is stored together with the token source, so two teams can use the same numbers.
- **`match`** – fields (e.g. name, management address) used to look for an item that is already in the inventory, e.g. created by a scan. Without this the first synchronization would duplicate devices.
- **`updated_since`** – items changed since a given moment; the basis of incremental synchronization in the other direction.

In a conflict the last write wins, and fields filled in by scans are overwritten by the next scan of the device.

## What the API does not do

- It does not give access to passwords, keys, accounts on devices or agent reports.
- It does not delete items – deleting, with cleanup of links, is possible only in the panel.

## OpenAPI specification

The documentation page has the file `openapi.json` (also at `/api.php/v1/openapi.json`). You can load it into Swagger UI, Postman or a client generator in any language.

## The agent and the token

The `agent.php` address accepts reports only with a valid token with the `ingest` scope (the agent's `SYS_MON_TOKEN` variable). The tokens page has a switch that temporarily turns this requirement off while old agents are being switched over – it is on by default. Details: [Agent on a host](help:agent).
