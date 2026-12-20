# RCE – Variables

<!-- grupa: Scripts | opis: Sets of values per device (CSV/XLSX) and substituting [VALUEn] in RCE scripts, e.g. periodic password changes. -->

The menu **RCE → Variables** keeps sets of values for devices. An RCE script can use them.

## Uploading a set

1. Upload a **CSV** file (semicolon or comma, UTF-8 or Windows-1250) or **XLSX** (the first sheet, up to 2 MB).
2. Assign the columns: which one is the IP, Serial, Model, OS version, and which ones are a pair of `variableN` (name) and `valueN` (value), up to 10 pairs.
   The suggestion comes from the headers. Exactly one IP is required. Pairs are always given together.
3. Save. The set gets a name and the information who uploaded it and when. Values are encrypted in the database and masked in the preview.

Wrong rows (e.g. an invalid IP) block saving and their row numbers are shown.

## A script with a set

In the script form:
- **Variables set** – choose a set or “none”.
- **Must match the device** – tick the fields (IP, Serial, Model, OS version). A set row matches a device when every ticked field agrees.
  In a set row you can use `*` as a mask (e.g. `SN-*`).
- In the script body use **[VALUE1]** … **[VALUE10]**. When the script runs, every `[VALUEn]` is replaced with the value from the `valueN` column of the matching row. The `variableN` columns are only a description (the name of the variable), they are not substituted.

A device that no row matches, or that more than one row matches, is skipped with the reason shown in the selection view.
A script with variables but without a set cannot be saved.

## Security

- Substitution takes place only when the script runs. The job history contains no variable values, and the device result masks them (`***`).
- Jobs for agents get the already substituted content through the portal–agent channel (the agent's SSH tunnel).
- Every upload and deletion of a set is in the event log.
