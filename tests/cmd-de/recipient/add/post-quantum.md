```
$ pasejo store add --path store --name something
Speicher 'something' bei '[CWD]/store' hinzugefügt

$ pasejo identity add --file some-identity --store something
Identität mit Datei '[CWD]/some-identity' hinzugefügt

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo recipient add --file pq.pub
? 1
Error: Speicher konnte nicht verschlüsselt werden

Caused by:
    Der Post-Quanten-Empfänger 'age1pq1evmz72j3n53tc…vycgfst0' kann nicht mit dem klassischen Empfänger 'age1fdalwkzzv0vztxm0…qssxx8qd' kombiniert werden: Wer den Schlüssel des klassischen Empfängers bricht, könnte den Speicher entschlüsseln. Ersetzen Sie alle Empfänger auf einmal mit 'pasejo recipient add --replace ...'.

$ pasejo recipient add --file pq.pub --replace
? 1
Error: Keine Identität des Speichers kann den für die neuen Empfänger verschlüsselten Speicher entschlüsseln, daher wurde der Speicher nicht verändert. Fügen Sie zuerst die Identität eines der neuen Empfänger mit 'pasejo identity add ...' hinzu.

Caused by:
    No matching keys found

```
