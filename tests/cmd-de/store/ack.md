```
$ pasejo store add --path store --name s
Speicher 's' bei '[CWD]/store' hinzugefügt

$ pasejo identity add --file some-identity --store s
Identität mit Datei '[CWD]/some-identity' hinzugefügt

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Empfänger für 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' hinzugefügt

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
Geheimnis bei 'some-secret' erzeugt
Der Speicher 's' ist für den klassischen Empfänger 'me' verschlüsselt: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte den Speicher entschlüsseln. Stellen Sie den Speicher mit 'pasejo recipient add --replace ...' auf Post-Quanten-Empfänger um.

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: Der Speicher 's' wurde auf eine Weise geändert, die nicht von diesem Gerät stammt, daher liest und schreibt pasejo ihn nicht:
  er ist von Generation 2 auf 1 zurückgegangen
Wenn Sie der Änderung vertrauen, führen Sie 'pasejo store ack --store s' aus. Andernfalls stellen Sie die Speicherdatei aus ihrem Verlauf wieder her, zum Beispiel mit 'git revert'.

$ pasejo store ack
? 1
Der Speicher 's' hat sich geändert, seit dieses Gerät ihn zuletzt gesehen hat:
  er ist von Generation 2 auf 1 zurückgegangen
Error: Übergeben Sie ohne Terminal --yes, um dem Speicher 's' zu vertrauen

$ pasejo store ack --yes
Der Speicher 's' hat sich geändert, seit dieses Gerät ihn zuletzt gesehen hat:
  er ist von Generation 2 auf 1 zurückgegangen
Dem Speicher 's' wird wie angezeigt vertraut

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
Speicher 't' bei '[CWD]/other' hinzugefügt
Die Speicherdatei existiert bereits: Bestätigen Sie ihre Empfänger mit 'pasejo store ack --store t', bevor Sie den Speicher verwenden

$ pasejo identity add --file some-identity --store t
Identität mit Datei '[CWD]/some-identity' hinzugefügt

$ pasejo secret list --store t
? 1
Error: Der Speicher 't' wurde aus einer vorhandenen Datei hinzugefügt, und seine Empfänger wurden auf diesem Gerät noch nicht bestätigt. Führen Sie 'pasejo store ack --store t' aus, um sie zu prüfen.

$ pasejo store ack --store t --yes
Der Speicher 't' ist verschlüsselt für:
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
Dem Speicher 't' wird wie angezeigt vertraut

```
