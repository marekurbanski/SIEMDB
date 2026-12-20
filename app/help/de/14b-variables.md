# RCE – Variablen

<!-- grupa: Skripte | opis: Wertesätze pro Gerät (CSV/XLSX) und das Einsetzen von [VALUEn] in RCE-Skripte, z. B. für regelmäßige Passwortänderungen. -->

Das Menü **RCE → Variablen** enthält Wertesätze für Geräte. Ein RCE-Skript kann sie verwenden.

## Satz hochladen

1. Laden Sie eine **CSV**-Datei (Semikolon oder Komma, UTF-8 oder Windows-1250) oder **XLSX** hoch (erstes Tabellenblatt, bis 2 MB).
2. Ordnen Sie die Spalten zu: welche IP, Seriennummer, Modell und OS-Version ist und welche ein Paar aus `variableN` (Name) und `valueN` (Wert) bilden, bis zu 10 Paare.
   Der Vorschlag ergibt sich aus den Überschriften. Genau eine IP ist erforderlich. Paare werden immer zusammen angegeben.
3. Speichern Sie. Der Satz erhält einen Namen und die Angabe, wer ihn wann hochgeladen hat. Die Werte sind in der Datenbank verschlüsselt und in der Vorschau maskiert.

Fehlerhafte Zeilen (z. B. eine ungültige IP) verhindern das Speichern, ihre Zeilennummern werden angezeigt.

## Skript mit Satz

Im Skriptformular:
- **Variablensatz** – wählen Sie einen Satz oder „keine“.
- **Muss mit dem Gerät übereinstimmen** – wählen Sie die Felder aus (IP, Seriennummer, Modell, OS-Version). Eine Zeile des Satzes passt zu einem Gerät, wenn jedes ausgewählte Feld übereinstimmt.
  In einer Zeile des Satzes können Sie `*` als Maske verwenden (z. B. `SN-*`).
- Verwenden Sie im Skriptinhalt **[VALUE1]** … **[VALUE10]**. Bei der Ausführung wird jedes `[VALUEn]` durch den Wert aus der Spalte `valueN` der passenden Zeile ersetzt. Die Spalten `variableN` sind nur eine Beschreibung (der Name der Variable) und werden nicht eingesetzt.

Ein Gerät, zu dem keine oder mehr als eine Zeile passt, wird übersprungen; der Grund steht in der Auswahlansicht.
Ein Skript mit Variablen, aber ohne Satz, kann nicht gespeichert werden.

## Sicherheit

- Die Werte werden erst bei der Ausführung des Skripts eingesetzt. Der Auftragsverlauf enthält keine Variablenwerte, und im Ergebnis des Geräts werden sie maskiert (`***`).
- Aufträge für Agenten erhalten den bereits eingesetzten Inhalt über den Kanal zwischen Portal und Agent (SSH-Tunnel des Agenten).
- Jedes Hochladen und Löschen eines Satzes steht im Ereignisprotokoll.
