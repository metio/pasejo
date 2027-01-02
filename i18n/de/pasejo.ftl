# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## Empfänger

recipient-added = Empfänger für '{ $public_key }' hinzugefügt
recipient-removed = Empfänger für '{ $public_key }' entfernt
recipient-does-not-exist-ignored = Empfänger für '{ $public_key }' existiert nicht im Speicher – wird ignoriert
recipient-unsupported-key-skipped = { $provider }-Schlüssel vom Typ '{ $key_type }' für Benutzer '{ $username }' wird übersprungen: age kann nicht an ihn verschlüsseln

## Geheimnisse

secret-added = Geheimnis bei '{ $secret_path }' hinzugefügt
secret-edited = Geheimnis bei '{ $secret_path }' bearbeitet
secret-unchanged = Geheimnis bei '{ $secret_path }' wurde nicht geändert
secret-generated = Geheimnis bei '{ $secret_path }' erzeugt
secret-copied = Geheimnis von '{ $source_path }' nach '{ $target_path }' kopiert
secret-moved = Geheimnis von '{ $source_path }' nach '{ $target_path }' verschoben
secret-removed = Geheimnis bei '{ $secret_path }' entfernt
secret-show-as-qrcode = Zeige Geheimnis bei '{ $secret_path }' als QR-Code
secret-show-as-text = Zeige Geheimnis bei '{ $secret_path }' als Text
secret-copy-into-clipboard = Geheimnis '{ $secret_path }' in die Zwischenablage kopiert — wird in { $duration } gelöscht (Strg-C zum sofortigen Löschen)

## Einmalpasswörter

one-time-password-added = Einmalpasswort bei '{ $password_path }' hinzugefügt
one-time-password-copied = Einmalpasswort von '{ $source_path }' nach '{ $target_path }' kopiert
one-time-password-moved = Einmalpasswort von '{ $source_path }' nach '{ $target_path }' verschoben
one-time-password-removed = Einmalpasswort bei '{ $password_path }' entfernt
one-time-password-show = Zeige Einmalpasswort bei '{ $password_path }'
one-time-password-copy-into-clipboard = Einmalpasswort '{ $password_path }' in die Zwischenablage kopiert — wird in { $duration } gelöscht (Strg-C zum sofortigen Löschen)

## Identitäten

identity-added = Identität mit Datei '{ $identity_file }' hinzugefügt
identity-removed = Identität mit Datei '{ $identity_file }' entfernt
no-identities-exist-yet = Im Speicher '{ $store_name }' sind noch keine Identitäten vorhanden. Bitte fügen Sie eine mit 'pasejo identity add ...' hinzu.

## Speicher

store-add-success = Speicher '{ $store_name }' bei '{ $store_path }' hinzugefügt
store-set-default = Speicher '{ $store_name }' ist jetzt der Standard
store-remove-success = Speicher '{ $store_name }' entfernt
store-remove-success-with-data = Speicher '{ $store_name }' entfernt und seine verschlüsselte Datendatei gelöscht

## Hook-Ausführung

execute-pull-hooks = Führe Pull-Hooks für Speicher '{ $store_name }' aus
execute-push-hooks = Führe Push-Hooks für Speicher '{ $store_name }' aus
hook-run-nothing-selected = Nichts auszuführen: Geben Sie --pull und/oder --push an, um auszuwählen, welche Hooks ausgeführt werden sollen.
export-plaintext-warning = Warnung: Der Export enthält jedes Geheimnis im Klartext.
store-has-classic-recipients = Der Speicher '{ $store_name }' ist für den klassischen Empfänger '{ $recipient }' verschlüsselt: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte den Speicher entschlüsseln. Stellen Sie den Speicher mit 'pasejo recipient add --replace ...' auf Post-Quanten-Empfänger um.
export-hotp-omitted = Warnung: Bitwarden kann keine HOTP-Einmalpasswörter speichern, daher sind diese nicht Teil des Exports: { $names }
export-orphaned-otp-omitted = Warnung: Diese Einmalpasswörter haben kein gleichnamiges Geheimnis und sind nicht Teil des Exports: { $names }
export-written-to-file = Export nach '{ $path }' geschrieben
export-google-csv-no-password-omitted = Warnung: Diese Geheimnisse haben kein Passwort und sind nicht Teil des Exports: { $names }
export-google-csv-no-url = Warnung: Diese Geheimnisse haben keine URL, und der Google Passwortmanager überspringt solche Zeilen beim Importieren der Datei: { $names }
export-google-csv-otp-omitted = Warnung: Der Google Passwortmanager kann keine Einmalpasswörter speichern, daher sind diese nicht Teil des Exports: { $names }
import-finished = Importierte Geheimnisse: { $count }
import-skipped-existing = Diese Geheimnisse existieren bereits und wurden beibehalten: { $names }
import-bitwarden-not-logins = Warnung: Diese Einträge sind keine Zugangsdaten und wurden ausgelassen: { $names }
import-bitwarden-no-password = Warnung: Diese Zugangsdaten haben kein Passwort und wurden ausgelassen: { $names }
import-store-nested-recipients = Warnung: Diese Verzeichnisse haben eigene Empfänger, die nicht übernommen wurden; jeder Empfänger des Speichers kann ihre Geheimnisse jetzt lesen: { $directories }
import-store-recipients-not-carried = Warnung: Der Speicher liegt auf einem pasejo-Server, daher wurden die Empfänger in '{ $path }' nicht übernommen.

## Merge-Konflikte

merge-conflict-recipient-names = Merge-Konflikt für Empfänger mit öffentlichem Schlüssel '{ $public_key }': Namen '{ $first_name }' und '{ $second_name }' unterscheiden sich
merge-conflict-recipient-removed-and-renamed = Merge-Konflikt für Empfänger mit öffentlichem Schlüssel '{ $public_key }': Empfänger wurde in einer Version entfernt und in der anderen zu '{ $new_name }' umbenannt
merge-conflict-values = Merge-Konflikt für { $value_type } bei '{ $secret_path }': Werte unterscheiden sich in den beiden Versionen
merge-conflict-removed-and-modified = Merge-Konflikt für { $value_type } bei '{ $secret_path }': { $value_type } wurde in einer Version entfernt und in der anderen geändert

## Listenausgabe (stdout)

list-global-identity = global: { $identity_file }
list-store-identity = Speicher: { $identity_file }
list-store-identity-also-global = Speicher: { $identity_file } (auch global registriert)
list-global-pull-hook = Global Pull: { $command }
list-global-push-hook = Global Push: { $command }
list-store-pull-hook = Speicher Pull: { $command }
list-store-push-hook = Speicher Push: { $command }
list-store = { $is_default ->
    [true] { $store_name }: { $store_path } (Standard)
   *[false] { $store_name }: { $store_path }
  }
password-strength = { $secret_path }: { $score }/100
secret-search-match =
    { $key }:
    { $value }

## Zwischenablage

clipboard-read-for-compare-failed = Konnte Zwischenablage zum Vergleich nicht lesen: { $error }
clipboard-ctrlc-handler-install-failed = Konnte Strg-C-Handler nicht installieren: { $error }. Zwischenablage wird erst nach Ablauf des konfigurierten Timeouts geleert.
clipboard-clear-failed = Konnte Zwischenablage nicht leeren: { $error }
clipboard-manual-clear-required = Zwischenablage konnte nicht automatisch geleert werden — bitte jetzt manuell leeren.
clipboard-notification-dispatch-failed = Konnte Benachrichtigung über das Leeren der Zwischenablage nicht anzeigen: { $error }
clipboard-drop-clear-failed = Konnte Zwischenablage beim Aufräumen nicht leeren: { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] Zwischenablage geleert (abgebrochen)
   *[false] Zwischenablage geleert
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] Zwischenablage unverändert (Sie haben etwas anderes kopiert) (abgebrochen)
   *[false] Zwischenablage unverändert (Sie haben etwas anderes kopiert)
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] Zwischenablage geleert (Inhalt konnte nicht überprüft werden) (abgebrochen)
   *[false] Zwischenablage geleert (Inhalt konnte nicht überprüft werden)
  }
clipboard-notification-failed = { $cancelled ->
    [true] Zwischenablage konnte nicht geleert werden! Bitte manuell leeren. (abgebrochen)
   *[false] Zwischenablage konnte nicht geleert werden! Bitte manuell leeren.
  }

## Eingabeaufforderungen

prompt-enter-secret = Geheimnis für { $secret_path } eingeben:
prompt-could-not-read-secret = Konnte Geheimnis für { $secret_path } nicht lesen
error-editor-launch-failed = Konnte den Editor '{ $editor }' nicht starten
error-editor-exited-unsuccessfully = Der Editor '{ $editor }' wurde nicht erfolgreich beendet, daher bleibt das Geheimnis unverändert
error-editor-file-not-utf8 = Das bearbeitete Geheimnis ist kein gültiges UTF-8
error-editor-file-create-failed = Konnte keine temporäre Datei für den Editor in '{ $path }' anlegen
editor-file-in-temp-dir = Weder $XDG_RUNTIME_DIR noch /dev/shm ist verfügbar, daher wird das Geheimnis während der Bearbeitung in eine Datei in '{ $path }' geschrieben. Dieses Verzeichnis liegt möglicherweise auf der Festplatte.
editor-file-cleanup-failed = Konnte die temporäre Editor-Datei '{ $path }' nicht überschreiben und entfernen: { $error }
error-editor-exited-with-status = Der Editor '{ $editor }' wurde mit Status { $code } beendet, daher bleibt das Geheimnis unverändert
error-editor-killed-by-signal = Der Editor '{ $editor }' wurde durch Signal { $signal } beendet, daher bleibt das Geheimnis unverändert
error-editor-interrupted = pasejo wurde unterbrochen, während der Editor '{ $editor }' geöffnet war, daher bleibt das Geheimnis unverändert
error-editor-file-missing = Der Editor hat die Datei mit dem Geheimnis entfernt, daher bleibt das Geheimnis unverändert
error-editor-file-replaced = Der Editor hat die Datei mit dem Geheimnis durch etwas ersetzt, das keine reguläre Datei ist, daher bleibt das Geheimnis unverändert
error-editor-file-read-failed = Konnte das bearbeitete Geheimnis nicht aus '{ $path }' lesen
error-editor-secret-empty = Das bearbeitete Geheimnis ist leer, daher wurde nichts gespeichert. Verwenden Sie 'pasejo secret remove', um ein Geheimnis zu entfernen.
editor-ctrlc-handler-install-failed = Konnte Strg-C-Handler nicht installieren: { $error }. Strg-C bei geöffnetem Editor beendet pasejo, ohne die temporäre Datei zu entfernen.
prompt-overwrite-secret = Bestehendes Geheimnis überschreiben?
prompt-remove-secret = Bestehendes Geheimnis entfernen?
prompt-overwrite-one-time-password = Bestehendes Einmalpasswort überschreiben?
prompt-remove-one-time-password = Bestehendes Einmalpasswort entfernen?

## Fehlermeldungen

error-cannot-get-user-confirmation = Bestätigung des Benutzers konnte nicht eingeholt werden
error-no-confirmation-from-non-terminal = Bestätigung kann nicht von einer nicht-terminalen Eingabe eingeholt werden. Verwenden Sie --force, um die Bestätigung zu überspringen.
error-could-not-load-configuration = Konfiguration konnte nicht geladen werden
error-store-does-not-exist = Speicher mit Name '{ $store_name }' existiert nicht in der Konfiguration
error-invalid-line-number = '{ $input }' ist keine gültige Zeilennummer
error-line-number-must-not-be-zero = Zeilennummer darf nicht 0 sein. Verwenden Sie 1 für die erste Zeile, -1 für die letzte
error-invalid-count = '{ $input }' ist keine gültige Anzahl
error-count-must-not-be-zero = Anzahl darf nicht 0 sein. Verwenden Sie 1, um die erste Zeile zu überspringen
error-file-does-not-exist = Die Datei '{ $input }' existiert nicht
error-secret-already-exists = Geheimnis existiert bereits bei { $secret_path }. Verwenden Sie --force, um es zu überschreiben.
error-secret-already-exists-overwrite-or-inplace = Geheimnis existiert bereits bei { $secret_path }. Verwenden Sie --force, um es vollständig zu überschreiben, oder --inplace, um nur die erste Zeile zu ändern.
error-password-length-zero = Die Passwortlänge darf nicht 0 sein
error-password-length-too-short = Die Passwortlänge ist zu kurz für die geforderten Zeichenarten
error-password-no-character-kinds = Mindestens eine Zeichenart muss aktiviert sein
error-password-generation-failed = Passwort kann nicht erzeugt werden: { $reason }
error-no-secret-found = Kein Geheimnis bei '{ $secret_path }' gefunden
error-not-allowed-to-remove-secret = Entfernen des Geheimnisses bei { $secret_path } nicht erlaubt. Verwenden Sie --force zum Überschreiben.
error-secret-does-not-exist-for-edit = Geheimnis bei { $secret_path } existiert nicht. Verwenden Sie 'pasejo secret add', um es zu erstellen.
error-one-time-password-already-exists = Einmalpasswort existiert bereits bei { $password_path }. Verwenden Sie --force, um es zu überschreiben.
error-not-allowed-to-remove-one-time-password = Entfernen des Einmalpassworts bei { $password_path } nicht erlaubt. Verwenden Sie --force zum Überschreiben.
error-no-one-time-password-found = Kein Einmalpasswort bei '{ $password_path }' gefunden
error-invalid-one-time-password-secret = Das Geheimnis des Einmalpassworts muss eine nicht leere Base32-Zeichenkette sein (Buchstaben A-Z und Ziffern 2-7)
error-invalid-otpauth-url = Die otpauth-URL beschreibt kein gültiges Einmalpasswort
error-hotp-counter-exhausted = Der HOTP-Zähler hat seinen Höchstwert erreicht und kann nicht weiter erhöht werden
error-no-store-in-configuration = Kein Speicher in der Konfiguration gefunden. Führen Sie zuerst 'pasejo store add ...' aus, um einen hinzuzufügen
error-unknown-store = Speicher '{ $store_name }' existiert nicht in der Konfiguration. Führen Sie 'pasejo store list' aus, um die konfigurierten Speicher anzuzeigen.
error-decrypt-requires-yes-i-know = Entschlüsselung verweigert: Dadurch werden alle Geheimnisse im Klartext auf stdout ausgegeben. Übergeben Sie --yes-i-know zur Bestätigung.
error-no-store-or-global = Kein Speicher in der Konfiguration gefunden und kein --global-Flag angegeben. Führen Sie zuerst 'pasejo store add ...' aus, um einen hinzuzufügen
error-store-name-already-exists = Speichername existiert bereits. Bitte verwenden Sie einen anderen Namen.
error-store-path-is-directory = Verzeichnis kann nicht als Speicherpfad verwendet werden. Bitte verwenden Sie einen Dateipfad.
error-cannot-create-store-path = Speicherpfad konnte nicht erstellt werden. Bitte überprüfen Sie den Pfad und versuchen Sie es erneut.
error-cannot-get-store-parent = Übergeordnetes Verzeichnis des Speicherpfads konnte nicht ermittelt werden. Bitte überprüfen Sie den Pfad und versuchen Sie es erneut.
error-cannot-identify-store = Speicher konnte nicht identifiziert werden. Legen Sie einen Standardspeicher fest, verwenden Sie --store, um einen Speicher anzugeben, oder verwenden Sie --global, um die Identität global zu setzen.
error-identity-file-already-added = ungültiger Wert '{ $file }' für '--file <FILE>': Datei wurde bereits als Identität hinzugefügt
error-identity-file-not-known = ungültiger Wert '{ $file }' für '--file <FILE>': Datei entspricht keiner bekannten Identität
error-identity-did-you-mean = Meinten Sie '{ $stored }'? Identitätspfade werden exakt verglichen.
error-no-identity-files-to-decrypt = Keine Identitätsdateien zum Entschlüsseln. Fügen Sie mindestens eine Identität hinzu, um die Speicher-Initialisierung abzuschließen.
error-invalid-ssh-public-key-format = Ungültiges Format für öffentlichen SSH-Schlüssel
error-username-empty = Benutzername darf nicht leer sein
error-username-contains-dotdot = Ungültiger Benutzername '{ $username }': darf '..' nicht enthalten
error-username-invalid-character = Ungültiger Benutzername '{ $username }': muss mit einem ASCII-Buchstaben oder einer Ziffer beginnen und darf nur ASCII-Buchstaben, Ziffern, '-', '_' und '.' enthalten
error-no-public-key-found-in-file = Kein öffentlicher Schlüssel in '{ $filename }' gefunden
error-no-public-keys-for-user = { $provider }-Benutzer '{ $username }' hat keine öffentlichen SSH-Schlüssel, die als Empfänger hinzugefügt werden könnten
error-no-public-key-source = Sie müssen mindestens eine Quelle für einen öffentlichen Schlüssel angeben
error-no-qrcode-found = Kein QR-Code in '{ $qrcode }' gefunden
error-failed-to-decode-qrcode = QR-Code in '{ $qrcode }' konnte nicht dekodiert werden
error-qr-sandbox-failed = QR-Code-Dekoder konnte nicht in der Sandbox gestartet werden
error-qr-sandbox-child-signal = QR-Code-Dekoder wurde durch Signal { $signal } beendet
error-qr-sandbox-not-enforced = QR-Code-Dekoder-Sandbox konnte nicht erzwungen werden; der laufende Kernel unterstützt kein Landlock
error-cannot-determine-store-name = Speichername konnte nicht ermittelt werden
error-cannot-parse-hook-command = Befehl konnte nicht geparst werden: { $command }
error-empty-hook-command = Leerer Hook-Befehl: { $command }
error-failed-to-run-hook = Hook { $command } konnte nicht ausgeführt werden
error-hook-failed-no-detail = Hook { $command } fehlgeschlagen (Exit { $exit })
error-hook-failed-with-detail = Hook { $command } fehlgeschlagen (Exit { $exit }): { $detail }
error-cannot-determine-store-parent-path = Übergeordneter Pfad des Speicherpfads { $path } konnte nicht ermittelt werden
error-store-path-not-utf8 = %p in Token { $token } konnte nicht ersetzt werden: Speicherpfad { $path } ist kein gültiges UTF-8
error-merge-conflict-recipients = Merge-Konflikt bei Empfängern erkannt. Bitte manuell auflösen.
error-merge-conflict = Merge-Konflikt bei { $value_type }s erkannt. Bitte manuell auflösen.
error-recipient-not-found-in-store = Empfänger nicht im Speicher gefunden
error-cannot-remove-last-recipient = Der letzte Empfänger kann nicht aus dem Speicher entfernt werden. Bitte fügen Sie einen neuen Empfänger hinzu, bevor Sie diesen entfernen.
error-recipients-mix-post-quantum-and-classic = Der Post-Quanten-Empfänger '{ $post_quantum }' kann nicht mit dem klassischen Empfänger '{ $classic }' kombiniert werden: Wer den Schlüssel des klassischen Empfängers bricht, könnte den Speicher entschlüsseln. Ersetzen Sie alle Empfänger auf einmal mit 'pasejo recipient add --replace ...'.
error-replacement-locks-identities-out = Keine Identität des Speichers kann den für die neuen Empfänger verschlüsselten Speicher entschlüsseln, daher wurde der Speicher nicht verändert. Fügen Sie zuerst die Identität eines der neuen Empfänger mit 'pasejo identity add ...' hinzu.
error-classic-recipient-needs-allow-classic = Der Empfänger '{ $recipient }' ist klassisch: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte den Speicher entschlüsseln. Verwenden Sie einen Post-Quanten-Empfänger (age1pq1..., age1tagpq1...) oder akzeptieren Sie einen klassischen Speicher mit '--allow-classic'.
error-cannot-decrypt-common-ancestor-store = Gemeinsamer Vorgängerspeicher konnte nicht entschlüsselt werden
error-cannot-decrypt-current-version-store = Aktueller Versionsspeicher konnte nicht entschlüsselt werden
error-cannot-decrypt-other-version-store = Anderer Versionsspeicher konnte nicht entschlüsselt werden
error-cannot-read-file = Datei bei '{ $path }' konnte nicht gelesen werden
error-import-csv-unreadable = Die Datei ist keine lesbare CSV-Datei.
error-import-csv-missing-column = Die Datei hat keine Spalte { $column }.
error-import-csv-duplicate-column = Die Datei hat mehr als eine Spalte { $column }.
error-import-csv-missing-password = Diese Zeilen haben kein Passwort (Zeilen { $lines }). Nichts wurde importiert.
error-import-csv-line-break = Diese Zeilen enthalten einen Zeilenumbruch in Name, URL, Benutzername oder Passwort (Zeilen { $lines }). Nichts wurde importiert.
error-import-csv-missing-name = Diese Zeilen haben weder einen Namen noch eine URL mit Host (Zeilen { $lines }). Nichts wurde importiert.
error-import-secrets-exist = Diese Geheimnisse existieren bereits: { $names }. Verwenden Sie --force, um sie zu überschreiben, oder --skip-existing, um sie zu behalten. Nichts wurde importiert.
error-import-bitwarden-unreadable = Die Datei ist kein lesbarer Bitwarden-JSON-Export.
error-import-bitwarden-encrypted = Die Datei ist ein verschlüsselter Bitwarden-Export. Exportieren Sie den Tresor erneut im unverschlüsselten JSON-Format.
error-import-missing-password = Diese Einträge haben kein Passwort: { $entries }. Nichts wurde importiert.
error-import-line-break = Diese Einträge enthalten einen Zeilenumbruch in Name, URL, Benutzername, Passwort oder Einmalpasswort: { $entries }. Nichts wurde importiert.
error-import-missing-name = Diese Einträge haben weder einen Namen noch eine URL mit Host: { $entries }. Nichts wurde importiert.
error-import-invalid-otp = Diese Geheimnisse haben ein Einmalpasswort, das keine gültige otpauth-URL ist: { $names }. Nichts wurde importiert.
error-import-store-empty = '{ $path }' enthält keine { $extension }-Dateien. Nichts wurde importiert.
error-import-store-cannot-decrypt = '{ $path }' kann nicht entschlüsselt werden. Nichts wurde importiert.
error-import-store-not-text = Der entschlüsselte Inhalt von '{ $path }' ist kein UTF-8-Text. Nichts wurde importiert.
error-import-gpg-not-started = '{ $program }' kann nicht ausgeführt werden. Installieren Sie GnuPG oder geben Sie sein Programm mit --gpg an. Nichts wurde importiert.
error-import-gpg-failed = gpg konnte '{ $path }' nicht entschlüsseln (Exit-Code { $code }). Nichts wurde importiert.
error-downloading-public-key-failed = Herunterladen des öffentlichen Schlüssels von { $provider } fehlgeschlagen
error-download-user-not-found = { $provider } kennt keinen Benutzer '{ $username }'
error-download-rate-limited = { $provider } hat die Anfrage gedrosselt; bitte einen Moment warten und erneut versuchen
error-download-server-error = { $provider } hat einen Fehler zurückgegeben (HTTP { $status })
error-download-timeout = Zeitüberschreitung beim Herunterladen des öffentlichen Schlüssels von { $provider }; Verbindung prüfen oder key-download-timeout-seconds erhöhen
error-cannot-determine-parent-directory = Übergeordnetes Verzeichnis von { $path } konnte nicht ermittelt werden
error-failed-to-create-directory = Verzeichnis { $path } konnte nicht erstellt werden
error-failed-to-write-file = { $path } konnte nicht geschrieben werden
error-failed-to-fsync-file = fsync auf { $path } fehlgeschlagen
error-failed-to-rename-file = { $from } konnte nicht in { $to } umbenannt werden
error-failed-to-create-file = { $path } konnte nicht erstellt werden
error-could-not-resolve-config-path = Absoluter Pfad zur Konfiguration konnte nicht aufgelöst werden
error-could-not-determine-config-path = Konfigurationspfad konnte nicht ermittelt werden
error-could-not-resolve-store-path = Absoluter Speicherpfad konnte nicht aufgelöst werden
error-could-not-create-config-dir = Konfigurationsverzeichnis konnte nicht erstellt werden
error-could-not-migrate-legacy-config = Legacy-Konfigurationsdatei konnte nicht migriert werden
error-could-not-move-file = Datei konnte nicht verschoben werden
error-could-not-copy-file = Datei konnte nicht kopiert werden
error-could-not-remove-source-after-copy = Quelldatei konnte nach dem Kopieren nicht entfernt werden
error-could-not-read-configuration = Konfiguration konnte nicht gelesen werden
error-could-not-serialize-migrated-config = Migrierte Konfiguration konnte nicht serialisiert werden
error-could-not-store-configuration = Konfiguration konnte nicht gespeichert werden
error-could-not-load-migrated-config = Migrierte Konfiguration konnte nicht geladen werden
error-could-not-serialize-configuration = Konfiguration konnte nicht serialisiert werden
error-config-not-valid-toml = Konfigurationsdatei bei { $path } ist kein gültiges TOML
error-config-invalid-integer = Ungültiger Wert '{ $value }' für Option '{ $option }': eine nicht-negative Ganzzahl wird erwartet
error-config-invalid-boolean = Ungültiger Wert '{ $value }' für Option '{ $option }': erwartet wird eines von true, false, 1, 0, yes, no, y, n
error-could-not-open-store-for-lock = Speicherdatei zum Sperren konnte nicht geöffnet werden: { $path }
error-could-not-acquire-store-lock = Sperre auf Speicherdatei konnte nicht erworben werden: { $path }
error-store-lock-wait-timed-out = Zeitüberschreitung beim Warten auf die Sperre der Speicherdatei: { $path }
error-cannot-encrypt-store = Speicher konnte nicht verschlüsselt werden
error-failed-to-run-command = Befehl { $binary } konnte nicht ausgeführt werden
error-command-exited-with = Befehl { $binary } beendet mit { $exit }
error-no-field-found = Das Geheimnis '{ $secret_path }' hat kein Feld '{ $field }'
error-no-line-found = Das Geheimnis '{ $secret_path }' hat keine Zeile { $line }
error-value-unresolved = Der Wert von '{ $name }' kann nicht ermittelt werden
error-env-assignment-invalid = '{ $input }' hat nicht die Form VARIABLE=GEHEIMNIS
error-env-field-assignment-invalid = '{ $input }' hat nicht die Form VARIABLE=GEHEIMNIS=FELD
error-env-variable-name-invalid = '{ $variable }' ist kein gültiger Name für eine Umgebungsvariable. Verwenden Sie Buchstaben, Ziffern und Unterstriche, und beginnen Sie nicht mit einer Ziffer
error-env-variable-duplicate = Die Umgebungsvariable { $variable } wird mehr als einmal zugewiesen
error-env-reference-line-and-field = Der Verweis für { $variable } setzt sowohl 'line' als auch 'field'
error-resolve-input-invalid = Die Verweise auf Geheimnisse können nicht von der Standardeingabe gelesen werden
exec-value-too-short-to-redact = Der Wert von { $variable } ist kürzer als { $length } Zeichen und wird nicht geschwärzt
exec-value-short-may-match-other-output = Der Wert von { $variable } ist kürzer als { $length } Zeichen und kann daher in fremder Ausgabe vorkommen und dort ersetzt werden
error-browser-host-requires-pipe = Der Browser-Host benötigt eine weitergeleitete Standardeingabe von der verbundenen Browser-Erweiterung. Führen Sie diesen Befehl über das Native-Messaging-Manifest Ihres Browsers aus, nicht direkt in einem Terminal.
error-browser-store-file-missing = Speicherdatei existiert nicht: { $path }
error-browser-identity-passphrase-protected = Der Browser-Host kann nicht nach der Passphrase einer verschlüsselten Identität fragen. Verwenden Sie für diesen Speicher eine unverschlüsselte oder Plugin-gestützte Identität.
prompt-browser-host-pinentry = PIN oder Passphrase
prompt-passkey-verify-sign-in = mit dem Passkey „{ $name }“ bei { $rp_id } anmelden
prompt-passkey-verify-create = einen Passkey für { $rp_id } erstellen
error-browser-message-too-large = Nachricht mit { $length } Bytes überschreitet die Native-Messaging-Grenze von { $limit } Bytes
error-browser-response-too-large = Antwort mit { $length } Bytes überschreitet die Native-Messaging-Grenze von { $limit } Bytes
error-browser-install-manifest-no-browser = Geben Sie mindestens einen --browser an, für den das Native-Messaging-Manifest installiert werden soll.
error-browser-install-manifest-needs-extension-id = Browser '{ $browser }' erfordert --extension-id, da Erweiterungs-IDs für Chromium-basierte Browser aus dem öffentlichen Schlüssel der entpackten Erweiterung abgeleitet werden.
error-browser-install-manifest-extension-id-multiple-browsers = --extension-id kann nicht mit mehr als einem --browser kombiniert werden, da jeder Browser seine eigene Erweiterungs-ID benötigt. Führen Sie den Befehl pro Browser einmal aus.
error-browser-install-manifest-unsupported-os = Die Installation von Native-Messaging-Manifesten wird unter '{ $os }' nicht unterstützt.
error-browser-install-manifest-registry-failed = Der Native-Messaging-Registrierungsschlüssel '{ $key }' konnte nicht geschrieben werden
error-browser-install-manifest-no-home-dir = Das Home-Verzeichnis des Benutzers konnte nicht ermittelt werden.
error-browser-install-manifest-no-data-dir = Das Daten-Verzeichnis des Benutzers konnte nicht ermittelt werden.
error-browser-install-manifest-no-current-exe = Der Pfad der laufenden pasejo-Binärdatei konnte nicht ermittelt werden.
browser-install-manifest-written = Native-Messaging-Manifest für '{ $browser }' nach '{ $path }' geschrieben
browser-install-manifest-print-wrapper-note = Hinweis: Das ausgegebene Manifest verweist auf das Wrapper-Skript unter '{ $path }', das dieser Befehl nicht installiert hat. Verwenden Sie --binary, um stattdessen auf eine vorhandene ausführbare Datei zu verweisen.
error-browser-install-manifest-invalid-env = --env-Eintrag '{ $entry }' hat nicht die Form KEY=VALUE.
error-browser-install-manifest-invalid-env-name = --env-Name '{ $name }' ist kein gültiger POSIX-Umgebungsvariablenname (muss mit einem Buchstaben oder Unterstrich beginnen und darf nur Buchstaben, Ziffern und Unterstriche enthalten).
error-browser-install-manifest-invalid-env-value-windows = Der --env-Wert von '{ $name }' kann nicht in den Windows-Wrapper geschrieben werden: Er enthält ein doppeltes Anführungszeichen oder einen Zeilenumbruch.
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }' ist kein gültiger Native-Messaging-Hostname für { $browser }: Er muss aus durch Punkte getrennten Teilen aus Buchstaben, Ziffern und Unterstrichen bestehen, für jeden Browser außer firefox in Kleinbuchstaben.
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }' ist keine gültige Erweiterungs-ID: Sie darf nur ASCII-Buchstaben, Ziffern, '@', '.', '_', '-' und geschweifte Klammern enthalten.
error-provider-requires-pipe = pasejo provider kommuniziert über Standardein- und -ausgabe mit secretspec und wird von secretspec gestartet. Führen Sie einmal 'pasejo provider register' aus und wählen Sie pasejo dann in secretspec mit einer pasejo://-Provider-URI aus.
error-provider-session-failed = Die Sitzung des secretspec-Providers ist fehlgeschlagen.
error-provider-register-invalid-scheme = '{ $scheme }' ist kein gültiges secretspec-Provider-Schema: Es muss mit einem Kleinbuchstaben beginnen und darf nur Kleinbuchstaben, Ziffern und '-' enthalten.
error-provider-register-no-directory = Das Verzeichnis, aus dem secretspec Provider-Registrierungen liest, konnte nicht ermittelt werden.
error-provider-register-write-failed = Die secretspec-Provider-Registrierung { $path } konnte nicht geschrieben werden
provider-register-writable-directory = secretspec lehnt diese Registrierung ab, solange { $path } für die Gruppe oder andere beschreibbar ist; 'chmod go-w "{ $path }"' behebt das.
provider-register-foreign-directory = secretspec lehnt diese Registrierung ab, solange { $path } einem anderen Benutzer als Ihnen oder root gehört.
provider-register-writable-executable = secretspec startet { $path } nicht, solange die Datei für die Gruppe oder andere beschreibbar ist; 'chmod go-w "{ $path }"' behebt das.
provider-registered = pasejo wurde bei secretspec für { $scheme }://-Provider-URIs in { $path } registriert
error-identity-passphrase-needs-terminal = Jede Identität dieses Stores ist durch eine Passphrase geschützt, und hier kann niemand danach fragen. Verwenden Sie für diesen Store eine unverschlüsselte oder Plugin-basierte Identität.
error-identity-passphrase-needs-pinentry = Jede Identität dieses Stores ist durch eine Passphrase geschützt. Ohne Terminal an stderr fragt pasejo über pinentry danach, und es wurde kein pinentry gefunden. Installieren Sie pinentry, setzen Sie PINENTRY_PROGRAM oder führen Sie den Befehl in einem Terminal aus.
error-browser-release-log-lock = Das Browser-Freigabeprotokoll konnte nicht gesperrt werden: { $path }
error-browser-release-log-no-data-dir = Das Daten-Verzeichnis für das Browser-Freigabeprotokoll konnte nicht ermittelt werden.
error-browser-release-log-failed = Die Freigabe konnte nicht im Browser-Freigabeprotokoll vermerkt werden, daher wurden die Zugangsdaten nicht gesendet.
error-browser-caller-not-allowed = Die Browser-Erweiterung '{ $caller }' darf diesen pasejo-Host nicht verwenden. Führen Sie `pasejo browser install-manifest` für diese Erweiterung aus oder fügen Sie sie mit --allowed-caller hinzu.
error-browser-caller-unnamed = Der Browser hat die Erweiterung, die diesen pasejo-Host gestartet hat, nicht benannt, daher kann sie nicht mit --allowed-caller abgeglichen werden.
browser-log-empty = Bisher wurden keine Zugangsdaten an einen Browser freigegeben.
browser-log-unreadable-lines = Übersprungene unlesbare Zeilen im Browser-Freigabeprotokoll: { $count }
browser-log-header-time = Zeit
browser-log-header-domain = Domain
browser-log-header-store = Speicher
browser-log-header-secret = Geheimnis
browser-log-header-caller = Aufrufer
browser-log-header-kind = Art
browser-log-kind-password = Passwort
browser-log-kind-passkey = Passkey
browser-log-kind-passkey-prf = Passkey (PRF)

## Remote stores
error-invalid-date = '{ $value }' ist kein Datum im Format JJJJ-MM-TT.
error-invalid-webhook-url = '{ $value }' ist keine http- oder https-URL.
error-remote-actions-failed = Einige ausstehende Aktionen sind fehlgeschlagen.
error-remote-bad-request = Der Server hat die Anfrage nicht angenommen.
error-remote-checkpoint-key-changed = Der Checkpoint-Schlüssel von { $url } unterscheidet sich von dem bei der ersten Anmeldung gespeicherten. Der Server wurde möglicherweise ersetzt; fragen Sie seine Betreiber, bevor Sie sich erneut anmelden.
error-remote-concurrent-change = Jemand anderes hat '{ $name }' gleichzeitig geändert. Führen Sie den Befehl erneut aus, um Ihre Änderung auf die neue Version anzuwenden.
error-remote-conflict = Der Server hat eine neuere Version. Führen Sie den Befehl erneut aus.
error-remote-attestation-file = { $reason ->
        [unreadable] { $file } enthält keine PEM-Zertifikate.
        [length] { $file } muss genau zwei Zertifikate enthalten: die Attestierung des YubiKey-Slots, dann das eigene Zertifikat des YubiKeys aus Slot f9.
        [foreign] Die Attestierung in { $file } gilt einem anderen Schlüssel als dem Empfänger { $recipient }.
       *[invalid] Die Attestierung in { $file } lässt sich nicht gegen Yubicos PIV-Anker verifizieren.
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient } ist kein Empfänger von age-plugin-yubikey, daher kann ihn kein YubiKey attestieren.
        [unsupported] Dieses pasejo wurde ohne YubiKey-Unterstützung gebaut. Erstelle die Attestierung mit ykman und übergib sie mit --attestation.
        [no-yubikey] Über PC/SC war kein YubiKey erreichbar, um { $recipient } zu attestieren.
        [no-slot] Kein angeschlossener YubiKey hält den Schlüssel von { $recipient }.
        [refused] Der YubiKey mit { $recipient } hat seinen Slot nicht attestiert.
        [foreign] Der YubiKey hat einen anderen Schlüssel als den des Empfängers { $recipient } attestiert.
       *[invalid] Die Attestierung von { $recipient } durch den YubiKey lässt sich nicht gegen die PIV-Anker von Yubico verifizieren.
    }
error-remote-device-attestation = { $device } erfüllt die von der Organisation verlangte Attestierung nicht: { $reason ->
        [missing] Das Gerät legt keine Attestierung seiner Schlüssel vor.
        [invalid] Die Attestierung lässt sich nicht verifizieren.
        [foreign] Die Attestierung nennt andere Schlüssel als die des Geräts.
        [unbound] Die Attestierung bindet die ML-KEM-Hälfte des X-Wing-Schlüssels nicht.
        [software] Laut Attestierung liegen die Schlüssel nicht in sicherer Hardware.
       *[boot] Das Gerät hat kein Betriebssystem gestartet, das die Organisation akzeptiert.
    }
error-remote-device-user-not-member = { $email } ist kein Mitglied der Organisation. Fügen Sie die Person zuerst mit 'pasejo org role { $email } member' hinzu.
error-remote-approval-no-match = Kein wartendes Gerät hat diesen Freigabecode oder Fingerabdruck.
error-remote-fingerprint-mismatch = Der Fingerabdruck stimmt nicht überein. Der Server meldet { $expected }.
error-remote-fingerprint-not-confirmed = Der Fingerabdruck wurde nicht bestätigt.
error-remote-fingerprint-required = Vergleichen Sie den Fingerabdruck { $expected } über einen anderen Kanal und übergeben Sie ihn dann mit --fingerprint.
error-remote-forbidden = Der Server hat abgelehnt: Ihnen fehlt die Berechtigung dafür.
error-remote-invalid-id = '{ $value }' ist keine gültige Kennung.
error-remote-invalid-recipient = '{ $recipient }' ist kein age-Empfänger, an den der Server verschlüsseln kann.
error-remote-login-denied = Die Anmeldung wurde im Browser abgelehnt.
error-remote-login-expired = Die Anmeldung wurde nicht rechtzeitig bestätigt. Führen Sie 'pasejo server login' erneut aus.
error-remote-needs-second-admin = Diese Änderung benötigt die Signatur eines zweiten Admins.
error-remote-no-data-dir = Es gibt kein lokales Datenverzeichnis für die Schlüssel dieses Geräts. Setzen Sie PASEJO_DATA_DIR.
error-remote-no-org = Es ist keine Organisation registriert. Führen Sie 'pasejo org create' oder 'pasejo org join' aus.
error-remote-no-recovery-recipient = Die Organisation { $org } hat keinen Wiederherstellungsempfänger.
error-remote-no-server = Es ist kein Server registriert. Führen Sie 'pasejo server login URL' aus.
error-remote-no-session = Dieses Gerät ist nicht angemeldet.
error-remote-not-found = Der Server kennt das Angefragte nicht.
error-remote-outdated = Diese Organisation verwendet eine neuere Version von pasejo als diese. Aktualisieren Sie pasejo, um mit ihr zu arbeiten.
error-remote-server-outdated = Dieser Server ist zu alt, um neue Schlüssel eines Speichers sicher abzulegen; es wurde nichts geändert. Der Betreiber muss zuerst pasejo-server aktualisieren.
error-remote-rotating-device = Dieses Gerät könnte die Schlüssel, die es erzeugt, nicht öffnen; es wurde nichts geändert. Geben Sie ihm mit 'pasejo server keys' einen anderen Schlüssel, oder verwenden Sie das Gerät eines anderen Administrators des Speichers.
error-remote-recovery-recipient = Die Schlüssel des Speichers lassen sich nicht für den Wiederherstellungsempfänger der Organisation verschlüsseln; es wurde nichts geändert. Führen Sie dies dort aus, wo sein age-Plugin installiert ist, oder ersetzen Sie ihn mit 'pasejo org recovery set'.
error-remote-policy = Die Richtlinie { $policy } der Organisation verbietet dies.
error-remote-plan-limit = Der Tarif der Organisation lässt nicht mehr davon zu. Ein Admin kann den Tarif ändern.
error-remote-plan-lapsed = Das Abonnement der Organisation ist abgelaufen. Bis es wieder bezahlt ist, ist sie schreibgeschützt; nur Zugriffe entziehen und entfernen sowie bestehende Einträge einzeln ändern geht noch.
error-remote-plan-lapsed-limit = Das Abonnement der Organisation ist abgelaufen, und die heutigen Änderungen bestehender Einträge sind aufgebraucht. Morgen sind wieder welche möglich, oder sobald es wieder bezahlt ist.
error-remote-plan-disabled = Die Organisation ist deaktiviert, weil ihr Abonnement abgelaufen ist. Bis es wieder bezahlt ist, können ihre Admins nur 'pasejo org plan', 'pasejo org billing', 'pasejo org export' und 'pasejo org recover' verwenden.
error-remote-plan-not-reported = Der Server unter { $url } gibt keine Auskunft über die Tarife von Organisationen.
error-remote-billing-no-portal = Der Server unter { $url } öffnet kein Kundenportal für die Abrechnung.
error-remote-billing-no-subscription = Für diese Organisation zahlt kein Abonnement.
error-remote-billing-unavailable = Das Kundenportal konnte nicht geöffnet werden. Versuchen Sie es später erneut.
remote-billing-overview = Kundenportal: { $url }
remote-billing-subscription = Abonnement: { $url }
remote-billing-payment-method = Zahlungsmethode ändern: { $url }
remote-billing-cancel = Abonnement kündigen: { $url }
remote-billing-notice = Diese Links melden ohne Passwort im Portal des Zahlungsanbieters an und laufen bald ab. Öffnen Sie einen davon jetzt und geben Sie sie an niemanden weiter.
remote-plan-name = Tarif: { $plan }
remote-plan-none = Kein Tarif: Der Server setzt dieser Organisation keine Grenzen.
remote-plan-unknown = Der Katalog des Servers enthält diesen Tarif nicht; bis der Betreiber des Servers das korrigiert, kann nichts hinzugefügt werden.
remote-plan-phase = Status: { $phase ->
    [active] aktiv
    [past_due] Zahlung überfällig. Eine Verlängerungszahlung ist fehlgeschlagen; noch ist nichts eingeschränkt.
    [lapsed] abgelaufen seit { $lapsed }. Die Organisation ist schreibgeschützt; nur Zugriffe entziehen und entfernen sowie bestehende Einträge einzeln ändern geht noch. Wird sie nicht bezahlt, ist sie ab { $disabled } deaktiviert, und ihre Daten dürfen ab { $deletable } gelöscht werden.
   *[disabled] deaktiviert seit { $disabled }, weil das Abonnement am { $lapsed } abgelaufen ist. Nur der Datenexport und das Bezahlen sind noch möglich. Die Daten dürfen ab { $deletable } gelöscht werden.
}
remote-plan-usage = { $what }: { $used } von { $limit }
remote-plan-usage-unlimited = { $what }: { $used }, unbegrenzt
remote-plan-seats = Plätze
remote-plan-devices = Meiste Geräte einer Person
remote-plan-stores = Speicher
remote-plan-storage = Speicherplatz
remote-plan-at-device-limit = An der Gerätegrenze: { $users }
error-remote-invitation-other-org = Die Einladung gilt für die Organisation { $invited }, nicht für { $org }.
error-remote-not-logged-in = Dieses Gerät ist nicht bei { $url } angemeldet. Führen Sie 'pasejo server login { $url }' aus.
error-remote-org-ambiguous = Mehrere Organisationen passen zu '{ $org }'. Übergeben Sie die Kennung der Organisation.
error-remote-org-required = Mehrere Organisationen sind registriert. Wählen Sie eine mit --org.
error-remote-pending-device = Dieses Gerät wartet auf die Freigabe durch einen Admin oder Freigebenden der Organisation.
error-remote-rate-limited = Der Server bittet, vor einem erneuten Versuch zu warten.
error-remote-recipient-required = Keine globale Identität liefert einen age-Empfänger für dieses Gerät. Übergeben Sie einen mit --recipient.
error-remote-rejected = Das Mitgliedschaftsprotokoll der Organisation hat die Änderung abgelehnt.
error-remote-device-not-listed = Kein Admin hat dieses Gerät für seinen Maschinenbenutzer eingetragen. Ein Admin muss zuerst seinen Digest eintragen: { $digest }
error-remote-device-keys-refused = Die Organisation { $org } lehnt die neuen Schlüssel ab, deshalb wurden sie in keiner Organisation geändert.
error-remote-workload-role = Dieser Benutzer ist als Maschine eingetragen, und eine eingetragene Maschine kann nur Mitglied sein.
error-remote-server-ambiguous = Mehrere Server sind registriert. Geben Sie die URL des Servers an.
error-remote-server-failed = Der Server konnte die Anfrage nicht beantworten.
error-remote-session-rejected = Der Server akzeptiert die Sitzung dieses Geräts nicht mehr. Führen Sie 'pasejo server login' erneut aus.
error-remote-signing-key-unreadable = Der Signaturschlüssel des Geräts unter { $path } kann nicht gelesen werden.
error-remote-signing-key-outdated = Der Signaturschlüssel des Geräts unter { $path } ist kein zusammengesetzter ML-DSA-87- und ECDSA-P-384-Schlüssel, wie ihn dieses pasejo verlangt. Registrieren Sie das Gerät neu: Führen Sie 'pasejo server logout --forget' und danach 'pasejo server login' aus.
error-remote-checkpoint-key-outdated = Der für { $url } gespeicherte Checkpoint-Schlüssel ist kein zusammengesetzter ML-DSA-87- und ECDSA-P-384-Schlüssel, wie ihn dieses pasejo verlangt. Registrieren Sie das Gerät neu: Führen Sie 'pasejo server logout --forget { $url }' und danach 'pasejo server login { $url }' aus.
error-remote-device-keys-retired = Die Organisation { $org } nimmt dieses Gerät nicht auf: Sein Signaturschlüssel oder seine Kennung gehört zu einem Gerät, das die Organisation bereits kennt, etwa einem widerrufenen, und widerrufene Schlüssel kehren nie zurück. Erstellen Sie neue Geräteschlüssel: Führen Sie 'pasejo server logout --forget { $url }' und danach 'pasejo server login { $url }' aus und treten Sie dann erneut bei.
error-remote-store-command-not-applicable = Der Speicher '{ $store_name }' ist ein entfernter Speicher; Empfänger, Hooks und Zusammenführungen gelten für ihn nicht.
error-remote-store-name-taken = Ein Speicher namens '{ $name }' existiert bereits.
error-remote-store-not-created = Der Speicher wurde nicht erstellt, und nichts davon ist übrig. Sobald die Ursache behoben ist, führen Sie aus: { $command }
error-remote-store-deletion-proposed = Der Speicher wurde nicht fertiggestellt. Sein Rest { $store } ist unbrauchbar, und der Vorschlag { $proposal }, ihn zu löschen, wartet auf einen zweiten Admin. Lassen Sie ihn zuerst mit 'pasejo org cosign' mitzeichnen: Jede andere Änderung an der Organisation macht den Vorschlag vorher ungültig. Sobald der Rest gelöscht und die Ursache behoben ist, führen Sie aus: { $command }
error-remote-store-left-over = Der Speicher wurde nicht fertiggestellt, und die Organisation enthält möglicherweise noch seinen Rest { $store }. Er enthält nichts, ein neuer Versuch stellt ihn nicht fertig, und er zählt als Speicher des Tarifs der Organisation. '{ $list }' führt ihn auf. Sobald die Ursache behoben ist, führen Sie aus: { $command }
error-remote-store-not-registered = Der Speicher wurde erstellt, konnte hier aber nicht registriert werden. Sobald die Ursache behoben ist, führen Sie aus: { $command }
error-remote-org-created-without-store = Die Organisation { $org } wurde erstellt und ist hier registriert. Führen Sie 'pasejo org create' nicht noch einmal aus, denn das würde eine zweite Organisation erstellen.
error-remote-store-required = Der Speicher '{ $store_name }' ist kein entfernter Speicher.
error-remote-team-exists = Ein Team namens '{ $name }' existiert bereits.
error-remote-too-large = Die Anfrage ist größer, als der Server annimmt.
error-remote-unavailable = Diesem Gerät fehlt, was die Anfrage benötigt.
error-remote-unknown-device = Kein solches Gerät: { $device }.
error-remote-unknown-org = Keine registrierte Organisation passt zu '{ $org }'.
error-remote-unknown-proposal = Kein offener Vorschlag hat die Kennung { $proposal }.
error-remote-unknown-server = Unter { $url } ist kein Server registriert. Führen Sie 'pasejo server login { $url }' aus.
error-remote-unknown-store = Die Organisation hat keinen Speicher { $store }.
error-remote-unknown-team = Die Organisation hat kein Team namens '{ $name }'.
error-remote-store-delete-needs-force = Das Löschen des Speichers '{ $name }' muss bestätigt werden; gib --force an, wenn kein Terminal angeschlossen ist.
error-remote-store-delete-not-confirmed = Der Speicher '{ $name }' wurde nicht gelöscht.
error-remote-unknown-user = Niemand in der Organisation verwendet die E-Mail-Adresse { $email }.
error-remote-unreachable = Der Server ist nicht erreichbar.
error-remote-verification-failed = Was der Server zurückgegeben hat, lässt sich nicht verifizieren. Vertrauen Sie diesem Server nicht, bis seine Betreiber den Grund erklären.
error-remote-workload-token-command-empty = Der Workload-Token-Befehl { $program } hat kein Token ausgegeben.
error-remote-workload-token-command-ended = Der Workload-Token-Befehl { $program } wurde durch ein Signal beendet.
error-remote-workload-token-command-failed = Der Workload-Token-Befehl { $program } ist mit dem Exit-Code { $code } fehlgeschlagen.
error-remote-workload-token-command-malformed = Der Workload-Token-Befehl '{ $command }' nennt kein Programm, oder seine Anführungszeichen sind unausgeglichen.
error-remote-workload-token-command-not-text = Der Workload-Token-Befehl { $program } hat etwas ausgegeben, das kein Text ist.
error-remote-workload-token-command-timed-out = Der Workload-Token-Befehl { $program } ist nicht innerhalb von { $seconds } Sekunden fertig geworden.
error-remote-workload-token-command-unstartable = Der Workload-Token-Befehl { $program } kann nicht gestartet werden.
error-remote-workload-token-sources-conflict = Die Registrierung von { $url } nennt sowohl eine Workload-Token-Datei als auch einen Workload-Token-Befehl; entfernen Sie eines davon.
error-remote-workload-token-unreadable = Das Workload-Token unter { $path } kann nicht gelesen werden.
error-remote-workload-source-required = Die Anmeldung bei einer einzelnen Organisation benötigt ein Workload-Token. Übergeben Sie --workload-token oder --workload-token-command.
error-remote-workload-refused = Der Server hat das Token für diese Organisation nicht akzeptiert und nennt keinen Grund. Das Token muss diese Audience tragen: { $audience }
error-remote-workload-unbound = Die Organisation bindet keine Maschine an diesen Workload. Ein Admin bindet ihn mit 'pasejo org workload bind'.
error-remote-workload-origin = { $url } nennt keinen Ursprung eines Servers, wie es https://pasejo.example tut.
error-remote-workload-account = Diese Maschine meldet sich bei { $url } nur bei einzelnen Organisationen an, und eine solche Sitzung erreicht das Konto nicht. Der Befehl benötigt ein anderes Gerät.
error-remote-workload-invitation = Eine Maschine, die sich mit ihrer SPIFFE-ID anmeldet, ist bereits Mitglied und löst keine Einladung ein. Lassen Sie --invitation weg.
error-remote-workload-org-unlisted = Diese Maschine meldet sich nicht bei der Organisation { $org } an. Führen Sie 'pasejo server login { $url } --org { $org }' aus.
error-remote-workload-not-signed-in = Dieses Gerät ist nicht bei { $url } angemeldet. Führen Sie 'pasejo server login { $url } --org { $org }' aus.
error-remote-workload-org-required = Diese Maschine meldet sich bei mehreren Organisationen auf { $url } an. Nennen Sie eine mit --org.
error-remote-public-origin-needs-org = --public-origin gilt nur für eine Maschine, die sich bei einer Organisation anmeldet. Übergeben Sie auch --org.
error-remote-untrusted-domain = Die Organisation vertraut der Domäne { $domain } nicht. Führen Sie zuerst 'pasejo org workload trust { $domain }' aus.
error-remote-spiffe-id-in-use = Diese SPIFFE-ID ist an eine andere Maschine gebunden. Lösen Sie zuerst diese Bindung.
error-remote-invalid-trust-domain = '{ $domain }' ist keine SPIFFE-Vertrauensdomäne: 1 bis 255 Kleinbuchstaben, Ziffern, Punkte, Bindestriche und Unterstriche, ohne spiffe://.
error-remote-invalid-spiffe-id = '{ $id }' ist keine SPIFFE-ID eines Workloads, wie etwa spiffe://example.org/ci.
error-remote-device-listed = Das Gerät steht bereits auf der Liste der Maschine: { $digest }
error-remote-device-digest-revoked = Das Gerät mit diesem Digest wurde widerrufen, und seine Schlüssel kommen nie zurück: { $digest }
error-remote-not-workload = Dieser Benutzer ist nicht als Maschine eingetragen.
error-remote-unknown-fingerprint = '{ $fingerprint }' passt zu keinem aktiven oder wartenden Gerät dieser Maschine. Bevor das Gerät sich einträgt, geben Sie seinen Digest mit 64 Ziffern an, den 'pasejo server status' dort ausgibt.
error-remote-user-ambiguous = Mehrere Benutzer heißen '{ $name }'. Übergeben Sie stattdessen eine dieser Kennungen: { $ids }
error-remote-unknown-machine = Die Organisation hat keine Maschine '{ $name }'. Legen Sie sie mit 'pasejo org workload create' an, und nennen Sie sie als machine:NAME oder mit ihrer Kennung.
error-remote-machine-not-member = { $machine } ist noch kein Mitglied der Organisation. Führen Sie zuerst 'pasejo org workload create' mit ihrem Namen aus.
error-remote-machine-name-empty = Der Name der Maschine ist leer.
error-remote-machines-not-offered = Der Server unter { $url } bietet keine Maschinenbenutzer einer Organisation an.
error-remote-spiffe-id-unbound = Die Organisation bindet keine Maschine an { $id }.
error-remote-trust-not-confirmed = Es wurde nichts geändert.
error-remote-trust-needs-yes = Dies ist der erste Eintrag der Organisation zu SPIFFE. Jedes pasejo bis Version 2026.12.31 verweigert danach auf jedem Gerät die ganze Organisation, und kein späterer Eintrag macht das rückgängig. Aktualisieren Sie die Geräte und übergeben Sie dann --yes.
error-remote-wrong-object-kind = Der Eintrag '{ $name }' enthält Daten unerwarteter Art.
prompt-remote-confirm-fingerprint = { $code ->
        [none] Stimmt der Fingerabdruck { $fingerprint } mit dem auf der anderen Seite angezeigten überein?
       *[other] Stimmt der Fingerabdruck { $fingerprint } (Freigabecode { $code }) mit dem auf der anderen Seite angezeigten überein?
    }
prompt-remote-delete-store = Den Speicher '{ $name }' auf dem Server für alle Geräte löschen?
remote-action-approve-device = Gerät '{ $label }' von { $user } freigeben (Fingerabdruck { $fingerprint })
remote-action-cosign-checkpoint = Audit-Checkpoint { $seq } mitsignieren
remote-action-join-member = { $user } als Mitglied hinzufügen
remote-action-remove-member = { $user } aus der Organisation entfernen
remote-action-revoke-grant = Berechtigung von { $principal } für Speicher { $store } entziehen
remote-action-rotate-epoch = Schlüssel von Speicher { $store } erneuern
remote-action-replace-device = { $reason ->
        [attestation-age] Gerät { $device } von { $user } ersetzen, das länger hinzugefügt ist, als die Richtlinie attestation_max_age_seconds erlaubt
       *[key-protection] Gerät { $device } von { $user } ersetzen, dessen Schlüsselschutz die Richtlinie key_protection nicht erfüllt
    }
remote-action-sync-team = Mitglieder von Team { $team } aktualisieren
remote-action-wrap-keys = { $count } Geräten die Schlüssel von Speicher { $store } geben
remote-device-state-active = aktiv
remote-device-state-pending = ausstehend
remote-action-done = erledigt: { $action }
remote-action-skipped = übersprungen: { $action } ({ $reason })
remote-action-unlisted-device = kein Admin hat das Gerät mit dem Digest { $digest } für seinen Maschinenbenutzer eingetragen
remote-action-failed = fehlgeschlagen: { $action }: { $error }
remote-action-pending = ausstehend: { $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (Konto { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url }: Gerät { $device } ({ $label }), Fingerabdruck { $fingerprint }, { $session ->
    [yes] angemeldet
   *[other] nicht angemeldet
}
remote-status-account = Passkeys und Wiederherstellungscodes: { $url }
remote-status-org = - Organisation { $name } ({ $org }), Fingerabdruck { $fingerprint }
remote-audit-verified = { $events } Audit-Ereignisse und { $checkpoints } Checkpoints verifiziert.
remote-audit-anchored = Die Kette bis Ereignis { $seq } ist Teil des Audit-Baumkopfs { $tree }.
remote-audit-not-anchored = Der Server hat noch keinen Audit-Baumkopf signiert, der diese Kette enthält.
remote-change-proposed = Die Änderung { $kind } benötigt einen zweiten Admin. Vorschlag { $proposal } wartet auf 'pasejo org cosign'.
remote-change-recorded = { $kind } im Mitgliedschaftsprotokoll vermerkt.
prompt-remote-trust-older-releases = Dies ist der erste Eintrag der Organisation zu SPIFFE. Jedes pasejo bis Version 2026.12.31 verweigert danach auf jedem Gerät die ganze Organisation, und kein späterer Eintrag macht das rückgängig. Fortfahren?
remote-workload-audience = Audience des Tokens: { $audience }
remote-device-digest = Digest dieses Geräts: { $digest }
remote-device-fingerprint = Fingerabdruck dieses Geräts: { $fingerprint }
remote-status-workload = - Anmeldung bei der Organisation { $org }: { $session ->
    [yes] angemeldet
   *[other] nicht angemeldet
}
remote-no-second-admin = Diese Änderung benötigt die Signatur eines zweiten Admins, und kein anderer Admin hat ein Gerät, das sie geben kann.
remote-drops-workload = Mit { $machine } wird auch der Eintrag mit SPIFFE-ID und Geräteliste entfernt. Kehrt die Maschine zurück, ist sie ein gewöhnlicher Benutzer.
remote-distrust-unbinds = { $machine } verliert die Bindung an { $id }.
remote-machine-created = Der Maschinenbenutzer { $machine } hat die Kennung { $id }.
remote-machine-is-member = { $machine } ist bereits Mitglied.
remote-workload-unchanged = Das steht bereits so im Mitgliedschaftsprotokoll; es wurde nichts geändert.
remote-change-waiting = Dieselbe Änderung { $kind } ist bereits vorgeschlagen. Vorschlag { $proposal } wartet auf 'pasejo org cosign'.
remote-no-workloads = Die Organisation vertraut keiner SPIFFE-Domäne und hat keine Maschine eingetragen.
remote-trusted-domain-line = vertrauenswürdige Domäne { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = nicht gebunden
remote-workload-device-line = - Gerät { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = Dieses Gerät ist in { $org } aktiv.
remote-device-pending = Dieses Gerät wartet auf Freigabe in { $org }. Geben Sie einem Admin oder Freigebenden seine Kennung { $device } und den Fingerabdruck { $fingerprint }.
remote-device-approval-code = Der Freigabecode dieses Geräts ist { $code }. Geben Sie es auf einem anderen Ihrer Geräte mit 'pasejo org approve --fingerprint { $code }' frei oder nennen Sie den Code einem Admin oder Freigebenden.
remote-enrollment-refused = Das wartende Gerät { $device } wurde abgelehnt.
remote-own-device-pending = Ihr Gerät '{ $label }' wartet seit { $requested } auf Freigabe in { $org }. Zeigt es den Freigabecode { $code }, geben Sie es mit 'pasejo org approve --org { $id } --fingerprint { $code }' frei. Gehört es nicht Ihnen, hat sich jemand anderes als Sie angemeldet: Lehnen Sie es mit 'pasejo org refuse --org { $id } { $device }' ab.
remote-own-device-pending-automatic = Ihr Gerät '{ $label }' (Freigabecode { $code }) bat um { $requested } um Aufnahme in { $org } und wird freigegeben, ohne dass jemand seinen Fingerabdruck vergleicht, weil die Organisation Geräte automatisch freigibt. Gehört es nicht Ihnen, hat sich jemand anderes als Sie angemeldet: Lehnen Sie es mit 'pasejo org refuse --org { $id } { $device }' ab.
remote-own-devices-more = { $count } weitere Ihrer Geräte warten auf Freigabe in { $org }. 'pasejo org devices --org { $id }' listet sie auf.
remote-own-devices-unchecked = Wartende Geräte konnten nicht abgefragt werden: { $error }
remote-logged-in = Bei { $url } als { $user } angemeldet.
remote-next-create-with-store = Sie gehören auf diesem Server noch keiner Organisation an. Um eine eigene mit ihrem ersten Speicher zu erstellen, führen Sie aus: { $command }
remote-next-change-keys = Dieser Server nimmt nur Geräte mit Post-Quanten-Schlüsseln an, und der Schlüssel dieses Geräts ist klassisch. Bevor Sie eine Organisation erstellen oder ihr beitreten, geben Sie dem Gerät den Empfänger einer Post-Quanten-Identität. Führen Sie dazu aus: { $command }
remote-next-create = Sie gehören auf diesem Server noch keiner Organisation an. Um eine eigene zu erstellen, führen Sie aus: { $command }
remote-next-buy = Sie gehören auf diesem Server noch keiner Organisation an. Sie können eine in der Konsole kaufen: { $url }
remote-next-request-access = Organisationen werden auf diesem Server auf Einladung erstellt. Fragen Sie in der Konsole frühen Zugang an: { $url }
remote-next-request-again = Ihre Anfrage nach frühem Zugang wurde abgelehnt. Sie können in der Konsole erneut anfragen: { $url }
remote-next-request-pending = Ihre Anfrage nach frühem Zugang wartet auf den Betreiber des Servers. Sobald sie bewilligt ist, melden Sie sich erneut an, um zu erfahren, wie Sie Ihre Organisation erstellen.
remote-next-ask-operator = Dieser Server erlaubt Ihrem Konto nicht, Organisationen zu erstellen. Bitten Sie seinen Betreiber darum, und nennen Sie ihm Ihr Konto: { $account }
remote-next-join-invited = Wenn jemand Sie in seine Organisation eingeladen hat, erfragen Sie deren Kennung und Fingerabdruck. Ergänzen Sie '--invitation TOKEN' nur für ein unbenutztes Token; eine Registrierung mit einem Token verbraucht es. Führen Sie aus: { $command }
remote-next-join = Wenn jemand Sie in seine Organisation aufnehmen möchte, erfragen Sie deren Kennung und Fingerabdruck und führen Sie dann aus: { $command }
remote-org-only-device = Dieses Gerät ist das einzige der Organisation: Wenn Sie es verlieren, verlieren Sie den Zugang zur Organisation. Um sich auf Papier einen Weg zurück zu bewahren, führen Sie aus: { $command }
remote-logged-out = Von { $url } abgemeldet.
remote-login-key-fingerprint = Bestätige nur, wenn die Bestätigungsseite den Fingerabdruck des Anmeldeschlüssels { $fingerprint } zeigt.
remote-login-visit = Öffnen Sie { $url } in einem Browser und bestätigen Sie den Code { $code }.
remote-no-actions = Keine ausstehenden Aktionen.
remote-no-proposals = Keine offenen Vorschläge.
remote-no-servers = Es ist kein Server registriert.
remote-no-stores = Die Organisation hat keinen Speicher, den dieses Gerät sieht.
remote-no-teams = Die Organisation hat keine Teams.
remote-org-created = Organisation { $name } mit der Kennung { $org } und dem Fingerabdruck { $fingerprint } erstellt.
remote-rotation-access-continues = { $user } hat weiterhin Zugriff auf den Speicher.
remote-rotation-nothing = { $user } hat nichts abgerufen, das noch erneuert werden muss.
remote-settings-unchanged = Die Einstellungen haben bereits diese Werte.
remote-recovery-unchanged = Dies ist bereits der Wiederherstellungsempfänger der Organisation.
remote-automatic-approval-warning = Mit automatischer Freigabe fügt `pasejo org actions --run` jedes Gerät hinzu, das ein Mitglied der Organisation anmeldet, ohne dass jemand seinen Fingerabdruck vergleicht. Ein kompromittierter Server oder Identitätsanbieter kann dann ein eigenes Gerät anmelden und Store-Schlüssel erhalten. Prüfe `pasejo org devices` regelmäßig.
remote-offline-reads-warning = Offline-Lesezugriffe erlauben Geräten, eine Kopie der Geheimnisse zu behalten und sie ohne Server zu lesen. Ein solcher Zugriff erscheint im Audit-Log erst, wenn das Gerät ihn nach dem erneuten Verbinden meldet; ein verlorenes oder kompromittiertes Gerät meldet nichts, und das Entfernen eines Mitglieds lässt die Kopien auf seinen Geräten bestehen. Erlaube sie nur, wo das Lesen ohne Netzwerk wichtiger ist als ein vollständiges Audit-Log.
remote-audit-offline-reads-open = Offline-Lesezugriffe sind seit { $from } erlaubt. Zugriffe auf Offline-Kopien erscheinen in diesem Log nur, soweit Geräte sie gemeldet haben.
remote-audit-offline-reads-closed = Offline-Lesezugriffe waren von { $from } bis { $until } erlaubt. Zugriffe auf Offline-Kopien in dieser Zeit erscheinen in diesem Log nur, soweit Geräte sie gemeldet haben.
remote-device-approved-automatically = Das Gerät '{ $label }' wurde freigegeben, ohne dass jemand seinen Fingerabdruck verglichen hat, weil die Organisation Geräte automatisch freigibt.
remote-store-added = Entfernten Speicher { $label } als '{ $name }' registriert.
remote-store-created = Entfernten Speicher '{ $name }' mit der Kennung { $store } erstellt.
remote-store-deleted = Entfernten Speicher '{ $name }' gelöscht und seine Registrierung entfernt.
remote-store-migrated = { $count } Einträge von '{ $name }' auf den Server kopiert. Der Speicher verweist jetzt auf die entfernte Kopie; die Datei { $path } ist unverändert.
remote-store-recovered = { $count } Einträge von { $label } nach { $path } wiederhergestellt.
remote-store-rekeyed = { $count } Einträge mit den aktuellen Schlüsseln neu geschrieben.
remote-pq-wrappings-classic-devices = { $count } aktive Geräte haben klassische Empfänger und erhalten keine Speicherschlüssel, bis sie ihre Schlüssel mit 'pasejo server keys --recipient age1pq1...' ändern.
remote-classic-key-exchange = Der Server '{ $server }' hat den klassischen Schlüsselaustausch { $group } vereinbart: Wer die Verbindung aufzeichnet, könnte sie mit einem Quantencomputer entschlüsseln. Bitte seinen Betreiber, X25519MLKEM768 anzubieten, oder lehne solche Verbindungen mit 'pasejo config set require-post-quantum-tls true' ab.
remote-store-has-classic-wrappings = Der Server hält noch Verpackungen der Schlüssel des entfernten Speichers '{ $store_name }', die ein klassischer Schlüssel öffnet: Wer diesen Schlüssel mit einem Quantencomputer bricht, könnte den Speicher entschlüsseln. Lösche sie mit 'pasejo store purge'.
remote-store-purged = { $wrappings } klassische Verpackungen und { $objects } Objektversionen des Speichers '{ $store_name }' gelöscht.
remote-device-keys-changed = Die Speicherschlüssel dieses Geräts in der Organisation '{ $org }' gehen jetzt an den neuen Empfänger; Speicher, deren Schlüssel es hielt, erhalten neue Schlüssel, sobald ihre ausstehenden Aktionen laufen.
remote-recovery-recipient-label = der Wiederherstellungsempfänger
error-remote-purge-classic-devices = Der Speicher '{ $store_name }' verpackt seine Schlüssel noch für klassische Empfänger: { $devices }. Diese Geräte ändern ihre Schlüssel mit 'pasejo server keys', oder die Organisation verlangt mit 'pasejo org settings --pq-wrappings true' Post-Quanten-Verpackungen, bevor der Speicher bereinigt werden kann.
error-remote-classic-recipient = Die Organisation verlangt Post-Quanten-Verpackungen: Verwende einen Post-Quanten-Empfänger (age1pq1..., age1tagpq1...).
error-classic-device-recipient-needs-allow-classic = Der Empfänger '{ $recipient }' ist klassisch: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte jeden Speicherschlüssel entschlüsseln, den dieses Gerät erhält. Verwenden Sie eine Post-Quanten-Identität oder einen Post-Quanten-Empfänger (age1pq1..., age1tagpq1...) oder akzeptieren Sie ein klassisches Gerät mit '--allow-classic'.
error-classic-recovery-recipient-needs-allow-classic = Der Wiederherstellungsempfänger '{ $recipient }' ist klassisch: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte jeden Speicher der Organisation entschlüsseln. Verwenden Sie einen Post-Quanten-Empfänger (age1pq1..., age1tagpq1...) oder akzeptieren Sie einen klassischen Wiederherstellungsempfänger mit '--allow-classic'.
error-founder-classic-recipient-needs-pq-wrappings-false = Der Empfänger dieses Geräts '{ $recipient }' ist klassisch, und eine neue Organisation nimmt nur Post-Quanten-Geräte auf. Ändern Sie die Schlüssel dieses Geräts mit 'pasejo server keys --recipient age1pq1...' oder gründen Sie mit '--pq-wrappings false' eine Organisation, die klassische Schlüssel zulässt.
remote-org-classic-keys = Die Organisation '{ $org }' gibt noch { $count } klassischen Schlüsseln von Geräten oder ihres Wiederherstellungsempfängers Speicherschlüssel: Wer einen davon mit einem Quantencomputer bricht, könnte die Speicher entschlüsseln, die er erhält. Ziehen Sie Geräte mit 'pasejo server keys --recipient age1pq1...' und den Wiederherstellungsempfänger mit 'pasejo org recovery set age1pq1...' um, verlangen Sie dann Post-Quanten-Verpackungen mit 'pasejo org settings --pq-wrappings true' und löschen Sie die alten Verpackungen mit 'pasejo store purge'.
remote-org-admits-classic-keys = Die Organisation '{ $org }' lässt noch Geräte und Wiederherstellungsempfänger mit klassischen Schlüsseln zu. Verlangen Sie Post-Quanten-Verpackungen mit 'pasejo org settings --pq-wrappings true'.
error-org-export-output-exists = { $path } existiert. Übergeben Sie --force, um die Datei zu ersetzen.
error-org-export-admin-only = Nur ein Admin der Organisation { $org } kann sie exportieren.
error-org-export-download-failed = Das Archiv konnte nicht vom Server gelesen werden.
error-org-export-not-an-archive = Der Server hat etwas geantwortet, das kein pasejo-Organisationsarchiv ist.
error-org-export-key-mismatch = Das Archiv nennt einen anderen Serverschlüssel als den für { $url } gespeicherten.
org-exported = Organisation { $org } nach { $path } exportiert. 'pasejo-server import' benötigt den unten ausgegebenen Quellschlüssel.

## Remote administration
error-remote-emergency-unregistered = Die Notfall-Anmeldung braucht ein Gerät, das bereits bei { $url } registriert ist.
error-remote-unknown-review = Keine Zugriffsprüfung hat die Kennung { $review }.
error-remote-not-under-review = { $principal } hat keine Berechtigung in der Prüfung { $review }.
remote-emergency-logged-in = Über das Notfallfenster bei { $url } als { $user } angemeldet, bis { $expires }.
remote-paper-device-created = Das Papiergerät { $device } mit dem Fingerabdruck { $fingerprint } wurde nach { $path } geschrieben, und die Schlüssel von { $count } Speichern wurden dafür verpackt. Drucken Sie die Datei aus, bewahren Sie sie offline auf und löschen Sie sie von diesem Computer.
remote-paper-device-approved = { $device } wurde mit dem Papiergerät freigegeben, und die Schlüssel von { $count } Speichern wurden dafür verpackt.
remote-paper-device-revoked = { $device } wurde mit dem Papiergerät widerrufen.
remote-device-keys-waiting = { $count } Speicher haben { $device } ihre Schlüssel noch nicht übergeben; führen Sie 'pasejo org actions --run' auf einem Gerät aus, das sie hält.
remote-device-left-out = { $device } hat die Schlüssel des Speichers nicht erhalten: { $reason ->
        [plugin] Das age-Plugin seines Empfängers ist hier nicht installiert. Führen Sie 'pasejo org actions --run' auf einem Gerät mit dem Plugin aus.
        [classic] Sein Empfänger ist klassisch, verlangt werden Post-Quanten-Empfänger. Sein Besitzer setzt mit 'pasejo server keys' einen anderen.
       *[unusable] pasejo kann nicht für seinen Empfänger verschlüsseln. Sein Besitzer setzt mit 'pasejo server keys' einen anderen.
    }
remote-recovery-left-out = Der Wiederherstellungsempfänger der Organisation hat die Schlüssel des Speichers nicht erhalten, 'pasejo org recover' kann diesen Speicher daher nicht öffnen: { $reason ->
        [plugin] Sein age-Plugin ist hier nicht installiert. Führen Sie 'pasejo org actions --run' auf einem Gerät mit dem Plugin aus.
        [classic] Er ist klassisch, verlangt werden Post-Quanten-Empfänger. Ersetzen Sie ihn mit 'pasejo org recovery set'.
       *[unusable] pasejo kann nicht für ihn verschlüsseln. Ersetzen Sie ihn mit 'pasejo org recovery set'.
    }
remote-paper-keys-not-wrapped = Die Schlüssel des Speichers { $store } wurden nicht für { $device } verpackt; führen Sie 'pasejo org actions --run' auf einem Gerät aus, das sie hält.
remote-paper-keys-excluded = Das Papiergerät hält keine aktuellen Schlüssel des Speichers { $store }, weil die Richtlinie key_protection Papiergeräte ausschließt. { $device } erhält sie, sobald ein Gerät, das sie hält, 'pasejo org actions --run' ausführt. Gibt es kein solches Gerät mehr, entschlüsselt ein Admin den Speicher mit der Wiederherstellungsidentität: 'pasejo org recover'.
error-remote-paper-key-exists = { $path } existiert bereits; ein Papierschlüssel überschreibt nie eine andere Datei.
error-remote-paper-key-unwritable = Die Papierschlüsseldatei { $path } konnte nicht geschrieben werden.
error-remote-paper-key-unreadable = Die Papierschlüsseldatei { $path } konnte nicht gelesen werden.
error-remote-paper-key-invalid = { $path } ist keine Papierschlüsseldatei.
error-remote-paper-requires-admin = Nur Admins von { $org } fügen Papiergeräte hinzu.
error-remote-paper-device-inactive = Das Papiergerät { $device } ist in { $org } nicht aktiv.
error-remote-paper-other-user = Das Gerät { $device } gehört einer anderen Person; ein Papiergerät gibt nur Geräte seines Besitzers frei und widerruft nur diese.
error-remote-paper-outcome-unknown = Es ist nicht bekannt, ob das Papiergerät { $device } hinzugefügt wurde. { $path } wurde behalten: Wenn 'pasejo org devices' das Gerät aufführt, enthält die Datei seine Schlüssel; andernfalls löschen Sie die Datei.
remote-scim-token-created = SCIM-Token { $id } erstellt. Es wird unten einmal ausgegeben und kann nicht erneut angezeigt werden.
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = Keine gültigen SCIM-Token.
remote-scim-token-revoked = SCIM-Token { $id } widerrufen.
remote-webhook-set = Der Webhook der Organisation sendet an { $url }.
remote-webhook-secret = Bewahre das unten ausgegebene Signaturgeheimnis jetzt auf; es kann nicht erneut angezeigt werden.
remote-webhook-line = { $url }  erstellt { $created }  Geheimnis erzeugt { $rotated }
remote-no-webhook = Die Organisation hat keinen Webhook.
remote-webhook-removed = Webhook der Organisation entfernt; es werden keine weiteren Ereignisse an ihn gesendet.
remote-webhook-rotated = Neues Signaturgeheimnis erzeugt und unten einmalig ausgegeben; das bisherige Geheimnis signiert keine Zustellungen mehr.
remote-invitation-created = Einladung { $id } erstellt, gültig bis { $expires }. Ihr Token wird unten einmal ausgegeben und kann nicht erneut angezeigt werden.
remote-invitation-usage = Gib das Token mit dem Fingerabdruck { $fingerprint } weiter. Wer ein Konto hat, öffnet { $url }/console/#invitation=TOKEN oder führt aus: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN. Neue Personen registrieren sich unter { $url }/auth/signup?invitation=TOKEN, was das Token verbraucht, und öffnen die Organisation danach in der Konsole unter { $url }/console/ oder führen aus: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = Keine Einladungen.
remote-invitation-revoked = Einladung { $id } widerrufen.
remote-invitation-open = offen
remote-invitation-used = benutzt
remote-invitation-revoked-state = widerrufen
remote-invitation-expired = abgelaufen
remote-invitation-redeemed = Die Einladung zu { $org } wurde eingelöst; ein Admin fügt dich als Mitglied hinzu.
remote-review-opened = Zugriffsprüfung { $review } für den Speicher { $store } eröffnet, fällig am { $due }.
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = offen
remote-review-state-complete = abgeschlossen
remote-review-decision-keep = behalten
remote-review-decision-revoke = entziehen
remote-review-decision-pending = ausstehend
remote-no-reviews = Keine Zugriffsprüfungen.
remote-review-decided = '{ $decision }' für { $principal } in der Prüfung { $review } festgehalten.
remote-review-revokes-pending = Entzugsentscheidungen werden wirksam, sobald ein Admin der Organisation oder des Speichers 'pasejo org actions --run' ausführt.

error-policy-device-file = Die Geräterichtlinie { $path } kann nicht gelesen werden.
error-policy-unsupported = { $org } verwendet die Richtlinie { $policy }, die dieses pasejo nicht kennt. Aktualisiere pasejo, um wieder Geheimnisse von { $org } zu lesen.
error-policy-min-client-version = { $org } verlangt pasejo { $version } oder neuer, dies ist pasejo { $current }. Aktualisiere pasejo.
error-policy-key-protection-hardware = { $org } verlangt Identitäten auf einem Hardwareschlüssel, und die Identität dieses Geräts liegt nicht auf einem.
error-policy-key-protection-verified = { $org } verlangt Identitäten, die durch eine Passphrase oder einen Hardwareschlüssel geschützt sind, und die Identität dieses Geräts ist eine ungeschützte Datei.
error-policy-unlock-max-seconds = { $org } erlaubt das Entsperren für höchstens { $seconds } Sekunden.
error-policy-device-approval = { $org } verlangt, den Fingerabdruck eines Geräts vor der Freigabe zu vergleichen.
error-policy-clipboard-allowed = { $org } erlaubt nicht, Geheimnisse in die Zwischenablage zu kopieren.
error-policy-export-allowed = { $org } erlaubt nicht, seine Stores zu exportieren oder zu entschlüsseln.
error-policy-file-stores-allowed = { $org } erlaubt keine Store-Dateien auf einer Installation mit seinen Stores.
error-policy-stdout-reveal-allowed = { $org } erlaubt nicht, Geheimniswerte auszugeben; kopiere sie stattdessen mit `pasejo secret show --clip`.
error-policy-offline-reads = { $org } erlaubt keine Offline-Kopien von Geheimniswerten.
error-policy-forbidden = Die Richtlinie { $policy } von { $org } verbietet dies.
policy-source-organization = Ein Admin hat dies in Logeintrag { $seq } am { $date } festgelegt.
policy-source-device = Die Administration dieses Computers hat dies festgelegt.
policy-source-operator = Der Betrieb des Servers hat dies festgelegt.
error-policy-assignment = { $setting } hat nicht die Form KEY=VALUE.
error-policy-invalid-key = { $policy } ist kein Richtlinienname: Namen bestehen aus Kleinbuchstaben, Ziffern und Unterstrichen und beginnen mit einem Buchstaben.
error-policy-invalid-value = { $value } ist kein gültiger Wert für die Richtlinie { $policy }.
error-policy-unknown-key = Dieses pasejo kennt die Richtlinie { $policy } nicht. Gib --server für eine Richtlinie an, die der Server durchsetzt.
error-policy-repeated-key = Die Richtlinie { $policy } wird mehr als einmal genannt.
policy-source-short-organization = Logeintrag { $seq }, { $date }
policy-source-short-device = dieser Computer
policy-source-short-operator = Serverbetrieb
policy-source-short-default = Standard
policy-value-none = keine
policy-direction-tightened = verschärft
policy-direction-loosened = gelockert
policy-direction-unchanged = unverändert
policy-direction-unknown = nicht vergleichbar
policy-show-value = { $policy } = { $value } ({ $source })
policy-show-unsupported = { $policy }: diesem pasejo unbekannt, daher gibt es bis zu einer Aktualisierung keine Geheimnisse heraus
policy-show-server = { $policy } = { $value } (vom Server durchgesetzt)
policy-history-change = Logeintrag { $seq } am { $date }, signiert von { $signers }:
policy-history-set =   { $policy } = { $value } gesetzt ({ $direction })
policy-history-unset =   { $policy } entfernt ({ $direction })
error-systemd-credential-not-a-socket = Die Standardeingabe ist kein verbundener Unix-Socket. Starte 'pasejo systemd-credential serve' aus einer Socket-Unit mit Accept=yes.
error-systemd-credential-output-is-connection = Standardausgabe oder Standardfehlerausgabe ist die Verbindung selbst, sodass eine Protokollzeile als Credential bei der Unit ankäme. Setze StandardOutput=journal und StandardError=journal in der Service-Unit.
error-systemd-credential-unsupported-os = systemd-Credentials können nur unter Linux ausgeliefert werden.
error-systemd-credential-address-absent = Die Gegenstelle ist an keine abstrakte Adresse gebunden, also lädt dort nicht systemd ein Credential.
error-systemd-credential-address-malformed = Die Adresse '{ $address }' der Gegenstelle ist nicht die Adresse, die systemd zum Laden eines Credentials bindet.
error-systemd-credential-peer-unverifiable = Konnte nicht prüfen, in welcher Unit der Prozess der Gegenstelle läuft.
error-systemd-credential-peer-user = Die Gegenstelle läuft als Benutzer { $peer }, nicht als Benutzer { $own }.
error-systemd-credential-cgroup-not-a-unit = Die Control Group '{ $cgroup }' der Gegenstelle ist keine Unit des Service-Managers dieses Benutzers.
error-systemd-credential-cgroup-mismatch = Die Gegenstelle fragt nach einem Credential von { $unit }, läuft aber in der Control Group '{ $cgroup }'.
error-systemd-credential-not-allowed = Das Credential '{ $credential }' von { $unit } steht nicht in der Freigabeliste.
error-systemd-credential-ambiguous = Die Freigabeliste nennt das Credential '{ $credential }' von { $unit } mehr als einmal.
error-systemd-credential-remote-store = Der Store '{ $store }' liegt auf einem Server; systemd-Credentials werden nur aus Datei-Stores ausgeliefert.
error-systemd-credential-identity-passphrase-protected = Für ein systemd-Credential kann niemand die Passphrase einer verschlüsselten Identität eingeben. Verwende für diesen Store eine unverschlüsselte oder Plugin-gestützte Identität.
error-systemd-credential-write-failed = Konnte das Credential '{ $credential }' nicht an { $unit } senden.
error-systemd-credential-empty-secret = Das Geheimnis für das Credential '{ $credential }' von { $unit } ist leer, und eine Unit kann ein leeres Credential nicht von einem fehlenden unterscheiden.
systemd-credential-released = Credential '{ $credential }' an { $unit } gesendet.

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = Passkey '{ $name }' entfernt. Die vertrauende Partei akzeptiert ihn weiterhin, bis Sie ihn in Ihrem Konto dort löschen.
prompt-remove-passkey = Passkey entfernen?
error-no-passkey-found = Kein Passkey unter '{ $name }' gefunden
error-not-allowed-to-remove-passkey = Passkey unter '{ $name }' darf nicht entfernt werden
passkey-setting-allowed = Der Store akzeptiert Passkeys.
passkey-setting-allowed-prf = Jede lesende Person erhält außerdem dieselben PRF-Ergebnisse eines Passkeys, sodass sich Daten, die eine Website mit einem solchen Passkey verschlüsselt hat, für jede von ihnen öffnen lassen.
passkey-setting-refused = Der Store lehnt neue Passkeys ab.
passkey-setting-default-accepts = Der Store hat keine Passkey-Einstellung und akzeptiert Passkeys, solange nur eine Person ihn liest.
passkey-setting-default-refuses = Der Store hat keine Passkey-Einstellung und lehnt Passkeys ab, weil mehr als eine Person ihn liest.
error-passkeys-refused = Der Store lehnt Passkeys ab, daher wurde nichts geschrieben: { $names }. Ein Passkey in einem Store ist ein Zugang, den jede lesende Person besitzt; führen Sie 'pasejo passkey setting allow' nur aus, wenn jede lesende Person ihn besitzen darf.
passkey-shared-warning = Warnung: Mehr als eine Person liest diesen Store, und jede von ihnen kann sich mit diesen Passkeys anmelden: { $names }. Das Entfernen einer lesenden Person nimmt keinen Passkey zurück; das gelingt nur, indem bei der vertrauenden Partei ein neuer Passkey registriert und der alte dort gelöscht wird. Jede lesende Person erhält außerdem dieselben PRF-Ergebnisse eines Passkeys, sodass sich Daten, die eine Website mit einem solchen Passkey verschlüsselt hat, für jede von ihnen öffnen lassen.
error-invalid-passkey = Der Passkey '{ $name }' ist unbrauchbar: { $reason ->
    [rp-id] seine vertrauende Partei ist keine Domain.
    [credential-id] seine Credential-ID besteht nicht aus 1 bis 1023 Bytes base64url.
    [user-handle] sein User-Handle besteht nicht aus 1 bis 64 Bytes base64url.
    [user-name] ein Benutzername enthält Steuerzeichen oder mehr als 1024 Zeichen.
    [algorithm] sein Algorithmus ist keiner von ML-DSA-87, ML-DSA-65, ES256 und EdDSA.
    [prf] ein PRF-Geheimnis besteht nicht aus 32 Bytes base64url.
   *[key] sein Schlüssel ist kein privater Schlüssel seines Algorithmus.
}
error-store-format = Der Store ist in einem Format geschrieben, das diese Version von pasejo nicht kennt, oder sein Inhalt widerspricht seinem Format. Aktualisieren Sie pasejo.
import-bitwarden-unreadable-passkeys = Warnung: Diese Logins wurden ohne ihre Passkeys importiert, da es keine einzelnen ES256-Passkeys sind: { $names }
export-passkeys-not-requested = Diese Passkeys sind nicht Teil des Exports; geben Sie --passkeys an, um sie mit ihren privaten Schlüsseln zu exportieren: { $names }
export-passkeys-unsupported = Warnung: Bitwarden speichert nur ES256-Passkeys, daher sind diese nicht Teil des Exports: { $names }
export-passkeys-prf-omitted = Warnung: Bitwarden speichert keine PRF-Geheimnisse, daher wurden diese Passkeys ohne ihres exportiert: { $names }. Daten, die eine Website mit einem davon verschlüsselt hat, lassen sich mit der exportierten Kopie nicht öffnen.
export-passkeys-warning = Warnung: Der Export enthält die privaten Schlüssel von { $count } Passkeys. Wer ihn besitzt, kann sich damit anmelden.
export-google-csv-passkeys-omitted = Warnung: Googles CSV-Format kennt keine Passkeys, daher sind diese nicht Teil des Exports: { $names }
remote-rotation-passkey = { $name }: Passkey bei { $rp_id }. Registrieren Sie dort einen neuen Passkey und löschen Sie diesen; pasejo kann ihn nicht zurücknehmen.

## Secret Service
error-secret-service-no-collections = Kein Speicher wird an den Secret Service exportiert. Listen Sie die zu exportierenden Speicher unter [[secret_service.collections]] in der Konfiguration auf und nennen Sie einen davon in der Tabelle [secret_service] als default.
error-secret-service-no-default = Die Tabelle [secret_service] nennt keine Standard-Sammlung. Setzen Sie default auf einen der unter [[secret_service.collections]] aufgeführten Speicher.
error-secret-service-default-not-listed = Die Standard-Sammlung '{ $store }' ist nicht unter [[secret_service.collections]] aufgeführt.
error-secret-service-duplicate-collection = Der Speicher '{ $store }' ist mehr als einmal unter [[secret_service.collections]] aufgeführt.
error-secret-service-remote-store = Der Speicher '{ $store }' liegt auf einem Server. Der Secret Service exportiert nur Speicherdateien.
error-secret-service-unsupported-platform = Der Secret Service ist nur unter Linux verfügbar.
error-secret-service-name-taken = Ein anderer Prozess besitzt org.freedesktop.secrets: { $owner }. Beenden Sie ihn oder starten Sie mit --replace, um den Namen zu übernehmen.
error-secret-service-replace-refused = Ein anderer Prozess besitzt org.freedesktop.secrets und erlaubt keine Übernahme: { $owner }. Beenden Sie diesen Prozess und starten Sie den Secret Service dann erneut.
secret-service-owner-unknown = ein unbekannter Prozess
error-secret-service-name-lost = Ein anderer Prozess hat org.freedesktop.secrets übernommen, deshalb wurde der Secret Service beendet.
error-secret-service-bus = Auf dem D-Bus-Sitzungsbus konnte nicht bereitgestellt werden.
error-secret-service-signal-handler = Der Handler, der den Secret Service bei einer Unterbrechung beendet, konnte nicht installiert werden.
error-secret-service-release-log-lock = Das Freigabeprotokoll des Secret Service konnte nicht gesperrt werden: { $path }
error-secret-service-release-log-no-data-dir = Das Datenverzeichnis für das Freigabeprotokoll des Secret Service konnte nicht ermittelt werden.
error-secret-service-release-log-failed = Der Zugriff konnte nicht im Freigabeprotokoll des Secret Service vermerkt werden und wurde deshalb verweigert.
error-secret-service-identity-passphrase-protected = Der Secret Service kann nicht nach der Passphrase einer verschlüsselten Identität fragen. Verwenden Sie für diesen Speicher eine unverschlüsselte oder Plugin-basierte Identität.
error-secret-service-current-exe = Der Pfad dieser pasejo-Binärdatei konnte nicht ermittelt werden; geben Sie --binary an.
error-secret-service-no-home = Das Home-Verzeichnis für die Dateien des Secret Service konnte nicht ermittelt werden.
secret-service-serving = org.freedesktop.secrets wird auf dem Sitzungsbus bereitgestellt.
secret-service-unlocked = Die Sammlung '{ $collection }' wurde entsperrt.
secret-service-unlock-failed = Die Sammlung '{ $collection }' konnte nicht entsperrt werden: { $reason }
secret-service-locked-requested = Die Sammlung '{ $collection }' wurde auf Anfrage gesperrt.
secret-service-locked-idle = Die Sammlung '{ $collection }' wurde nach Inaktivität gesperrt.
secret-service-locked-screen-lock = Die Sammlung '{ $collection }' wurde gesperrt, weil der Bildschirm gesperrt wurde.
secret-service-locked-sleep = Die Sammlung '{ $collection }' wurde vor dem Ruhezustand gesperrt.
secret-service-locked-shutdown = Die Sammlung '{ $collection }' wurde gesperrt, weil der Secret Service beendet wird.
secret-service-push-failed = Die Push-Hooks des Speichers '{ $store }' sind fehlgeschlagen: { $error }
secret-service-install-written = '{ $path }' geschrieben
secret-service-install-hint = Keine der Dateien ist aktiviert. Die D-Bus-Datei startet den Secret Service, sobald die erste Anwendung ihn anfragt; 'systemctl --user enable { $unit }' startet ihn stattdessen mit der grafischen Sitzung.
secret-service-log-empty = Der Secret Service hat noch keinen Wert freigegeben oder geändert.
secret-service-log-unreadable-lines = Unlesbare Zeilen im Freigabeprotokoll des Secret Service übersprungen: { $count }
secret-service-log-header-time = Zeit
secret-service-log-header-action = Aktion
secret-service-log-header-store = Speicher
secret-service-log-header-secret = Geheimnis
secret-service-log-header-label = Bezeichnung
secret-service-log-header-process = Prozess
secret-service-log-action-read = gelesen
secret-service-log-action-create = erstellt
secret-service-log-action-write = geschrieben
secret-service-log-action-delete = gelöscht

transfer-secret-copied = Geheimnis '{ $source_path }' aus Speicher '{ $source_store }' nach '{ $target_path }' in Speicher '{ $target_store }' kopiert
transfer-secret-moved = Geheimnis '{ $source_path }' aus Speicher '{ $source_store }' nach '{ $target_path }' in Speicher '{ $target_store }' verschoben
transfer-one-time-password-copied = Einmalpasswort '{ $source_path }' aus Speicher '{ $source_store }' nach '{ $target_path }' in Speicher '{ $target_store }' kopiert
transfer-one-time-password-moved = Einmalpasswort '{ $source_path }' aus Speicher '{ $source_store }' nach '{ $target_path }' in Speicher '{ $target_store }' verschoben
transfer-target-readers = Speicher '{ $target_store }' hat andere Leser als Speicher '{ $source_store }': { $readers }
error-transfer-same-store-file = Die Speicher '{ $source_store }' und '{ $target_store }' verwenden dieselbe Datei '{ $path }'. Kopieren Sie innerhalb eines Speichers, indem Sie --to-store weglassen.
error-transfer-source-kept = '{ $target_path }' wurde in Speicher '{ $target_store }' geschrieben, aber '{ $source_path }' konnte nicht aus Speicher '{ $source_store }' entfernt werden: Der Eintrag existiert jetzt in beiden Speichern.

docker-credential-refused = pasejo hat keine Registry-Anmeldedaten herausgegeben; der Grund steht in der Standardfehlerausgabe.
docker-credential-read-only = pasejo speichert und entfernt keine Registry-Anmeldedaten. Bearbeiten Sie stattdessen das Geheimnis mit pasejo.
docker-credential-failed = Die Anfrage nach Registry-Anmeldedaten konnte nicht aus Speicher '{ $store }' beantwortet werden: { $error }
docker-credential-several-matches = Mehrere Geheimnisse in Speicher '{ $store }' nennen die Registry '{ $registry }': { $names }. Behalten Sie deren Feld pasejo-registry nur in einem davon.
docker-credential-needs-confirmation = Das Geheimnis '{ $name }' in Speicher '{ $store }' verlangt vor dem Ausfüllen eine Bestätigung, was für eine Registry-Anmeldung nicht möglich ist.
docker-credential-no-username = Das Geheimnis '{ $name }' in Speicher '{ $store }' nennt eine Registry, aber keinen Benutzernamen, den eine Registry-Anmeldung braucht.
docker-credential-store-in-pull-hook = Ein Pull-Hook des Speichers '{ $store }' fragt nach Registry-Anmeldedaten aus demselben Speicher, der gesperrt bleibt, solange der Hook läuft. Bewahren Sie diese Anmeldedaten in einem anderen Speicher auf.

git-credential-store-in-pull-hook = Ein Pull-Hook des Speichers '{ $store }' fragt über git nach Zugangsdaten aus demselben Speicher, der gesperrt bleibt, solange der Hook läuft. Bewahren Sie die Zugangsdaten für dieses Remote in einem anderen Speicher auf.
git-credential-failed = git konnte nicht aus Speicher '{ $store }' beantwortet werden: { $error }
git-credential-several-matches = Mehrere Geheimnisse in Speicher '{ $store }' passen zu '{ $host }': { $names }. Geben Sie den Benutzernamen in der URL des Remotes oder in credential.<url>.username an, um eines auszuwählen.
git-credential-needs-confirmation = Das Geheimnis '{ $name }' in Speicher '{ $store }' verlangt vor dem Ausfüllen eine Bestätigung, was für git nicht möglich ist.
git-credential-unsafe-value = Das Geheimnis '{ $name }' in Speicher '{ $store }' enthält im Benutzernamen oder Passwort einen Zeilenumbruch oder ein NUL-Zeichen, das git nicht empfangen kann.

# File-store integrity
error-store-changed = Der Speicher '{ $store }' wurde auf eine Weise geändert, die nicht von diesem Gerät stammt, daher liest und schreibt pasejo ihn nicht:
error-store-changed-in-merge = Die andere Version des Speichers '{ $store }' wurde auf eine Weise geändert, die nicht von diesem Gerät stammt, daher bricht das Zusammenführen ab:
error-store-changed-hint = Wenn Sie der Änderung vertrauen, führen Sie 'pasejo store ack --store { $store }' aus. Andernfalls stellen Sie die Speicherdatei aus ihrem Verlauf wieder her, zum Beispiel mit 'git revert'.
error-store-unconfirmed = Der Speicher '{ $store }' wurde aus einer vorhandenen Datei hinzugefügt, und seine Empfänger wurden auf diesem Gerät noch nicht bestätigt. Führen Sie 'pasejo store ack --store { $store }' aus, um sie zu prüfen.
store-changed-recipient-added = Empfänger hinzugefügt: { $recipient }
store-changed-recipient-removed = Empfänger entfernt: { $recipient }
store-changed-store-key-missing = sein Speicherschlüssel fehlt: eine ältere pasejo-Version als diese hat den Speicher neu geschrieben, oder jemand hat ihn von Grund auf neu erstellt
store-changed-store-key-replaced = sein Speicherschlüssel wurde ersetzt: jemand, der diesen Speicher nie gelesen hat, hat ihn geschrieben, oder ein anderes Gerät hat einen Empfänger entfernt
store-changed-rolled-back = er ist von Generation { $pinned } auf { $found } zurückgegangen
error-pin-unreadable = Der festgehaltene Zustand eines Speichers konnte nicht gelesen werden: { $path }
error-pin-unwritable = Der festgehaltene Zustand eines Speichers konnte nicht geschrieben werden: { $path }
store-ack-recipients = Der Speicher '{ $store }' ist verschlüsselt für:
store-ack-changes = Der Speicher '{ $store }' hat sich geändert, seit dieses Gerät ihn zuletzt gesehen hat:
store-ack-other-version = Ein Zusammenführen hat eine andere Version des Speichers '{ $store }' abgelehnt, die sich geändert hat:
prompt-store-ack = Dem Speicher '{ $store }' wie angezeigt vertrauen?
store-ack-success = Dem Speicher '{ $store }' wird wie angezeigt vertraut
store-ack-nothing = Der Speicher '{ $store }' entspricht dem, was dieses Gerät zuletzt gesehen hat; nichts zu bestätigen
error-store-ack-declined = Dem Speicher '{ $store }' wird weiterhin nicht vertraut
error-store-ack-needs-yes = Übergeben Sie ohne Terminal --yes, um dem Speicher '{ $store }' zu vertrauen
store-add-unconfirmed = Die Speicherdatei existiert bereits: Bestätigen Sie ihre Empfänger mit 'pasejo store ack --store { $store }', bevor Sie den Speicher verwenden
error-file-store-not-a-store = Hier gibt es keinen Dateispeicher.
error-file-store-unknown-format = Dieser Dateispeicher hat ein Format, das diese Version von pasejo nicht kennt. Aktualisieren Sie pasejo.
error-file-store-format-changed = Die Datei FORMAT dieses Speichers wurde entfernt oder ersetzt, seit dieses Gerät ihn zuletzt geöffnet hat. Jemand könnte den Speicher manipuliert haben: Stellen Sie die Datei aus einer Sicherung oder von einem anderen Gerät wieder her.
error-file-store-occupied = { $path } existiert bereits und ist kein leeres Verzeichnis. Wählen Sie einen anderen Ort für den Speicher.
error-file-store-missing-keys = Dieses Gerät hat keine Schlüssel für den Speicher{ $known ->
        [yes] { " " }(Schlüsselepoche { $epoch })
       *[no] { "" }
    }. Warten Sie, bis alle Dateien des Speichers angekommen sind. Hilft das nicht, bitten Sie die Person, die Ihnen Zugriff gegeben hat, diesem Gerät die Schlüssel erneut zu geben.
error-file-store-genesis-mismatch = Der Speicher wurde von jemand anderem gegründet, als dieses Gerät erwartet. Verwenden Sie ihn erst, wenn Sie seinen Fingerabdruck mit der Person verglichen haben, die ihn gegründet hat.
error-file-store-ambiguous-genesis = Die Dateien enthalten die Anfänge mehrerer Speicher. Erfragen Sie den Fingerabdruck des richtigen bei der Person, die ihn gegründet hat.
error-file-store-forked = Das Verzeichnis der Zugriffsrechte dieses Speichers hat { $count } Zweige, die einander widersprechen. Fragen Sie die Personen, die zuletzt Zugriffsrechte geändert haben, welcher Zweig gilt, und arbeiten Sie auf diesem weiter.
error-file-store-pin-gone = Eintrag { $seq } im Verzeichnis der Zugriffsrechte war vorhanden, als dieses Gerät den Speicher zuletzt geöffnet hat, und fehlt jetzt. Entweder wurde er von der Person, die ihn erstellt hat, zurückgezogen, oder jemand hat den Speicher zurückgesetzt. Fragen Sie nach, bevor Sie den Speicher so übernehmen.
error-file-store-pinned-version-gone = Eine Version des Speichers, die dieses Gerät gesehen hat, fehlt. Jemand könnte den Speicher zurückgesetzt haben: Stellen Sie die fehlenden Dateien wieder her, oder übernehmen Sie den Speicher so, nachdem Sie die anderen gefragt haben, die ihn verwenden.
error-file-store-withheld = Im Verzeichnis der Zugriffsrechte fehlen Einträge vor Eintrag { $seq }. Warten Sie, bis alle Dateien angekommen sind. Hilft das nicht, muss die Person mit dem Gerät { $device } die fehlenden Dateien beisteuern.
error-file-store-newer-log = Eintrag { $seq } im Verzeichnis der Zugriffsrechte stammt von einer neueren Version von pasejo oder folgt auf einen solchen Eintrag; diese Version kann den Speicher deshalb nicht öffnen. Aktualisieren Sie pasejo.
error-file-store-keys-differ = Die Schlüssel der Epoche { $epoch } sind nicht die, die das Verzeichnis der Zugriffsrechte nennt. Bitten Sie eine Person mit Adminrechten für den Speicher, diesem Gerät die Schlüssel erneut zu geben.
error-file-store-not-entitled = Dieses Gerät hat keinen Zugriff mehr auf den Speicher. Eine Person mit Adminrechten für den Speicher kann ihn wieder gewähren.
error-file-store-read-only = { $reason ->
        [keyholder] Diese Schlüssel öffnen den Speicher nur zum Lesen. Verwenden Sie zum Ändern das Gerät einer Person mit Schreibzugriff.
        [names] Dieses Gerät darf die Namen im Speicher lesen, aber keine Werte. Verwenden Sie zum Ändern ein anderes Gerät.
        [paper] Ein Papierschlüssel ändert keinen Speicher. Verwenden Sie ein anderes Gerät.
       *[role] Sie dürfen diesen Speicher lesen, aber nicht ändern. Eine Person mit Adminrechten für den Speicher kann Ihnen Schreibzugriff geben.
    }
error-file-store-foreign-branch = Jemand anderes hat die Zugriffsrechte des Speichers gleichzeitig geändert, und beide Änderungen widersprechen einander. Der Speicher lässt sich lesen; schreiben sollte niemand, bis eine der beiden Änderungen zurückgezogen ist.
error-file-store-files-missing = Dateien des Speichers sind noch nicht angekommen. Warten Sie, bis die Synchronisierung abgeschlossen ist, und versuchen Sie es erneut.
error-file-store-rotation-due = Jemand, der keinen Zugriff mehr auf den Speicher hat, könnte noch seine Schlüssel haben; es wird nichts geschrieben, bis sie ersetzt sind. Das können diese Personen tun: { $people }.
error-file-store-rotation-due-no-admin = Jemand, der keinen Zugriff mehr auf den Speicher hat, könnte noch seine Schlüssel haben, und der Speicher hat niemanden mit Adminrechten, der sie ersetzen könnte. Diese Personen können jemanden ernennen: { $people }.
error-file-store-unseen-rotation = { $count ->
        [one] Eine Datei des Speichers gehört
       *[other] { $count } Dateien des Speichers gehören
    } zu Schlüsseln, die dieses Gerät nicht hat; es wird nichts geschrieben, denn jemand könnte den Zugriff verloren haben, ohne dass dieses Gerät es weiß, oder zwei Personen mit Adminrechten haben die Schlüssel gleichzeitig ersetzt. Warten Sie, bis alle Dateien angekommen sind, oder bitten Sie eine Person mit Adminrechten für den Speicher um die Schlüssel.
error-file-store-newer-release = { $count ->
        [one] Ein Eintrag im Protokoll des Speichers stammt von einer neueren Version von pasejo oder folgt
       *[other] { $count } Einträge im Protokoll des Speichers stammen von einer neueren Version von pasejo oder folgen
    } auf einen solchen Eintrag; es wird nichts geschrieben, denn diese Version kann nicht beurteilen, wer Zugriff auf den Speicher hat. Aktualisieren Sie pasejo.
error-file-store-only-waiting = Die Personen, die in diesen Speicher geschrieben haben, dürfen es nicht mehr, und niemand hat ihre Versionen bisher übernommen. Wählen Sie die Version, von der aus es weitergeht.
error-file-store-not-waiting = Die gewählte Version wartet nicht darauf, übernommen zu werden. Öffnen Sie den Speicher erneut.
error-file-store-lookup-missing = Der Wert von '{ $name }' ist noch nicht angekommen, und beim Schreiben gingen jetzt seine Suchfelder verloren. Warten Sie, bis die Synchronisierung abgeschlossen ist, und versuchen Sie es erneut.
error-file-store-object-missing = Der Wert von '{ $name }' ist noch nicht angekommen. Warten Sie, bis die Synchronisierung abgeschlossen ist, und versuchen Sie es erneut.
error-file-store-open-again = Die Schlüssel des Speichers wurden ersetzt, während er geöffnet war. Öffnen Sie den Speicher erneut.
error-file-store-unsafe = { $path } im Speicher ist ein Link oder eine andere besondere Datei. pasejo folgt keiner davon: Finden Sie heraus, wer sie dort abgelegt hat, und entfernen Sie sie.
error-file-store-too-many-files = Der Speicher enthält mehr Dateien, als pasejo liest. { $junk } davon können nie zählen, und { $unproven } kann dieses Gerät nicht zuordnen. Entfernen Sie die ersten, nachdem Sie sie angesehen haben, und die anderen erst, wenn Sie alle gefragt haben, die den Speicher verwenden.
error-file-store-outgrown = Der Speicher ist größer geworden, als diese Version von pasejo lesen kann. Aktualisieren Sie pasejo.
error-file-store-too-many-wrappings = Die Schlüsseldateien für dieses Gerät ergeben keine brauchbaren Schlüssel, und es sind mehr, als pasejo auf einmal versucht. { $junk } davon können nie welche ergeben, und { $unproven } könnten jemandem gehören, dessen Dateien noch unterwegs sind. Entfernen Sie die ersten, nachdem Sie sie angesehen haben, und die anderen nur, wenn niemand sagen kann, woher sie stammen. Versuchen Sie es dann erneut.
error-file-store-too-large = { $part } würde auf { $size } Bytes wachsen, und ein Speicher fasst dort höchstens { $limit }. Es wurde nichts geschrieben.
error-file-store-io = Die Datei { $path } des Speichers konnte nicht gelesen oder geschrieben werden: { $reason }
