# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## Destinatari

recipient-added = Destinatario per '{ $public_key }' aggiunto
recipient-removed = Destinatario per '{ $public_key }' rimosso
recipient-does-not-exist-ignored = Il destinatario per '{ $public_key }' non esiste nell'archivio – verrà ignorato
recipient-unsupported-key-skipped = Chiave { $provider } di tipo '{ $key_type }' dell'utente '{ $username }' ignorata: age non può cifrare per essa

## Segreti

secret-added = Segreto aggiunto in '{ $secret_path }'
secret-edited = Segreto modificato in '{ $secret_path }'
secret-unchanged = Il segreto in '{ $secret_path }' non è stato modificato
secret-generated = Segreto generato in '{ $secret_path }'
secret-copied = Segreto copiato da '{ $source_path }' a '{ $target_path }'
secret-moved = Segreto spostato da '{ $source_path }' a '{ $target_path }'
secret-removed = Segreto rimosso in '{ $secret_path }'
secret-show-as-qrcode = Visualizzazione del segreto in '{ $secret_path }' come codice QR
secret-show-as-text = Visualizzazione del segreto in '{ $secret_path }' come testo
secret-copy-into-clipboard = Segreto '{ $secret_path }' copiato negli appunti — verrà cancellato tra { $duration } (Ctrl-C per cancellare ora)

## Password monouso

one-time-password-added = Password monouso aggiunta in '{ $password_path }'
one-time-password-copied = Password monouso copiata da '{ $source_path }' a '{ $target_path }'
one-time-password-moved = Password monouso spostata da '{ $source_path }' a '{ $target_path }'
one-time-password-removed = Password monouso rimossa in '{ $password_path }'
one-time-password-show = Visualizzazione della password monouso in '{ $password_path }'
one-time-password-copy-into-clipboard = Password monouso '{ $password_path }' copiata negli appunti — verrà cancellata tra { $duration } (Ctrl-C per cancellare ora)

## Identità

identity-added = Identità con file '{ $identity_file }' aggiunta
identity-removed = Identità con file '{ $identity_file }' rimossa
no-identities-exist-yet = Nessuna identità nell'archivio '{ $store_name }'. Aggiungerne una con 'pasejo identity add ...'.

## Archivi

store-add-success = Archivio '{ $store_name }' aggiunto in '{ $store_path }'
store-set-default = L'archivio '{ $store_name }' è ora quello predefinito
store-remove-success = Archivio '{ $store_name }' rimosso
store-remove-success-with-data = Archivio '{ $store_name }' rimosso e il suo file di dati cifrato eliminato

## Esecuzione hook

execute-pull-hooks = Esecuzione degli hook di pull per l'archivio '{ $store_name }'
execute-push-hooks = Esecuzione degli hook di push per l'archivio '{ $store_name }'
hook-run-nothing-selected = Niente da eseguire: usare --pull e/o --push per scegliere quali hook eseguire.
export-plaintext-warning = Attenzione: l'esportazione contiene ogni segreto in chiaro.
store-has-classic-recipients = L'archivio '{ $store_name }' è cifrato per il destinatario classico '{ $recipient }': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.
export-hotp-omitted = Attenzione: Bitwarden non può memorizzare password monouso HOTP, quindi queste non fanno parte dell'esportazione: { $names }
export-orphaned-otp-omitted = Attenzione: queste password monouso non hanno un segreto con lo stesso nome e non fanno parte dell'esportazione: { $names }
export-written-to-file = Esportazione scritta in '{ $path }'
export-google-csv-no-password-omitted = Avviso: questi segreti non hanno una password e non fanno parte dell'esportazione: { $names }
export-google-csv-no-url = Avviso: questi segreti non hanno un URL e Gestore delle password di Google salta tali righe quando importa il file: { $names }
export-google-csv-otp-omitted = Avviso: Gestore delle password di Google non può memorizzare password monouso, quindi queste non fanno parte dell'esportazione: { $names }
import-finished = Segreti importati: { $count }
import-skipped-existing = Questi segreti esistono già e sono stati mantenuti: { $names }
import-bitwarden-not-logins = Avviso: questi elementi non sono credenziali di accesso e sono stati esclusi: { $names }
import-bitwarden-no-password = Avviso: queste credenziali di accesso non hanno una password e sono state escluse: { $names }
import-store-nested-recipients = Avviso: queste directory hanno destinatari propri, che non sono stati trasferiti, quindi ogni destinatario dell'archivio può ora leggere i loro segreti: { $directories }
import-store-recipients-not-carried = Avviso: l'archivio si trova su un server pasejo, quindi i destinatari in '{ $path }' non sono stati trasferiti.

## Conflitti di unione

merge-conflict-recipient-names = Conflitto di unione per destinatario con chiave pubblica '{ $public_key }': i nomi '{ $first_name }' e '{ $second_name }' differiscono
merge-conflict-recipient-removed-and-renamed = Conflitto di unione per destinatario con chiave pubblica '{ $public_key }': il destinatario è stato rimosso in una versione e rinominato in '{ $new_name }' nell'altra
merge-conflict-values = Conflitto di unione per { $value_type } in '{ $secret_path }': i valori differiscono tra le due versioni
merge-conflict-removed-and-modified = Conflitto di unione per { $value_type } in '{ $secret_path }': { $value_type } è stato rimosso in una versione e modificato nell'altra

## Output di elenco (stdout)

list-global-identity = globale: { $identity_file }
list-store-identity = archivio: { $identity_file }
list-store-identity-also-global = archivio: { $identity_file } (registrata anche globalmente)
list-global-pull-hook = pull globale: { $command }
list-global-push-hook = push globale: { $command }
list-store-pull-hook = pull archivio: { $command }
list-store-push-hook = push archivio: { $command }
list-store = { $is_default ->
    [true] { $store_name }: { $store_path } (predefinito)
   *[false] { $store_name }: { $store_path }
  }
password-strength = { $secret_path }: { $score }/100
secret-search-match =
    { $key }:
    { $value }

## Appunti

clipboard-read-for-compare-failed = Lettura degli appunti per confronto fallita: { $error }
clipboard-ctrlc-handler-install-failed = Installazione del gestore Ctrl-C fallita: { $error }. Gli appunti verranno cancellati solo dopo il timeout configurato.
clipboard-clear-failed = Cancellazione degli appunti fallita: { $error }
clipboard-manual-clear-required = Gli appunti non sono stati cancellati automaticamente — cancellarli manualmente ora.
clipboard-notification-dispatch-failed = Visualizzazione della notifica di cancellazione degli appunti fallita: { $error }
clipboard-drop-clear-failed = Cancellazione degli appunti durante la pulizia fallita: { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] Appunti cancellati (annullato)
   *[false] Appunti cancellati
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] Appunti invariati (hai copiato qualcos'altro) (annullato)
   *[false] Appunti invariati (hai copiato qualcos'altro)
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] Appunti cancellati (contenuto non verificabile) (annullato)
   *[false] Appunti cancellati (contenuto non verificabile)
  }
clipboard-notification-failed = { $cancelled ->
    [true] Cancellazione degli appunti fallita! Cancellarli manualmente. (annullato)
   *[false] Cancellazione degli appunti fallita! Cancellarli manualmente.
  }

## Richieste

prompt-enter-secret = Inserire il segreto per { $secret_path }:
prompt-could-not-read-secret = Impossibile leggere il segreto per { $secret_path }
error-editor-launch-failed = Impossibile avviare l'editor '{ $editor }'
error-editor-exited-unsuccessfully = L'editor '{ $editor }' non è terminato correttamente, quindi il segreto non è stato modificato
error-editor-file-not-utf8 = Il segreto modificato non è UTF-8 valido
error-editor-file-create-failed = Impossibile creare un file temporaneo per l'editor in '{ $path }'
editor-file-in-temp-dir = Né $XDG_RUNTIME_DIR né /dev/shm sono disponibili, quindi il segreto viene scritto in un file in '{ $path }' mentre l'editor è aperto. Quella directory potrebbe trovarsi su disco.
editor-file-cleanup-failed = Impossibile sovrascrivere e rimuovere il file temporaneo dell'editor '{ $path }': { $error }
error-editor-exited-with-status = L'editor '{ $editor }' è terminato con lo stato { $code }, quindi il segreto non è stato modificato
error-editor-killed-by-signal = L'editor '{ $editor }' è stato terminato dal segnale { $signal }, quindi il segreto non è stato modificato
error-editor-interrupted = pasejo è stato interrotto mentre l'editor '{ $editor }' era aperto, quindi il segreto non è stato modificato
error-editor-file-missing = L'editor ha rimosso il file che conteneva il segreto, quindi il segreto non è stato modificato
error-editor-file-replaced = L'editor ha sostituito il file che conteneva il segreto con qualcosa che non è un file regolare, quindi il segreto non è stato modificato
error-editor-file-read-failed = Impossibile leggere il segreto modificato da '{ $path }'
error-editor-secret-empty = Il segreto modificato è vuoto, quindi non è stato salvato nulla. Usare 'pasejo secret remove' per rimuovere un segreto.
editor-ctrlc-handler-install-failed = Installazione del gestore Ctrl-C fallita: { $error }. Premere Ctrl-C con l'editor aperto termina pasejo senza rimuovere il file temporaneo.
prompt-overwrite-secret = Sovrascrivere il segreto esistente?
prompt-remove-secret = Rimuovere il segreto esistente?
prompt-overwrite-one-time-password = Sovrascrivere la password monouso esistente?
prompt-remove-one-time-password = Rimuovere la password monouso esistente?

## Messaggi di errore

error-cannot-get-user-confirmation = Impossibile ottenere la conferma dell'utente
error-no-confirmation-from-non-terminal = Impossibile ottenere la conferma da input non terminale. Usare --force per saltare la conferma.
error-could-not-load-configuration = Impossibile caricare la configurazione
error-store-does-not-exist = L'archivio con nome '{ $store_name }' non esiste nella configurazione
error-invalid-line-number = '{ $input }' non è un numero di riga valido
error-line-number-must-not-be-zero = Il numero di riga non deve essere 0. Usare 1 per la prima riga, -1 per l'ultima
error-invalid-count = '{ $input }' non è un conteggio valido
error-count-must-not-be-zero = Il conteggio non deve essere 0. Usare 1 per saltare la prima riga
error-file-does-not-exist = Il file '{ $input }' non esiste
error-secret-already-exists = Il segreto esiste già a { $secret_path }. Usare --force per sovrascriverlo.
error-secret-already-exists-overwrite-or-inplace = Il segreto esiste già a { $secret_path }. Usare --force per sovrascriverlo completamente o --inplace per modificarne solo la prima riga.
error-password-length-zero = La lunghezza della password non può essere 0
error-password-length-too-short = La lunghezza della password è troppo corta per i tipi di carattere richiesti
error-password-no-character-kinds = Deve essere abilitato almeno un tipo di carattere
error-password-generation-failed = Impossibile generare una password: { $reason }
error-no-secret-found = Nessun segreto trovato a '{ $secret_path }'
error-not-allowed-to-remove-secret = Rimozione del segreto a { $secret_path } non consentita. Usare --force per sovrascriverlo.
error-secret-does-not-exist-for-edit = Il segreto a { $secret_path } non esiste. Usare 'pasejo secret add' per crearlo.
error-one-time-password-already-exists = La password monouso esiste già a { $password_path }. Usare --force per sovrascriverla.
error-not-allowed-to-remove-one-time-password = Rimozione della password monouso a { $password_path } non consentita. Usare --force per sovrascriverla.
error-no-one-time-password-found = Nessuna password monouso trovata a '{ $password_path }'
error-invalid-one-time-password-secret = Il segreto della password monouso deve essere una stringa base32 non vuota (lettere A-Z e cifre 2-7)
error-invalid-otpauth-url = L'URL otpauth non descrive una password monouso valida
error-hotp-counter-exhausted = Il contatore HOTP ha raggiunto il valore massimo e non può avanzare
error-no-store-in-configuration = Nessun archivio trovato nella configurazione. Eseguire prima 'pasejo store add ...' per aggiungerne uno
error-unknown-store = L'archivio '{ $store_name }' non esiste nella configurazione. Eseguire 'pasejo store list' per vedere gli archivi configurati.
error-decrypt-requires-yes-i-know = Decifratura rifiutata: stamperà ogni segreto in chiaro su stdout. Passa --yes-i-know per confermare.
error-no-store-or-global = Nessun archivio trovato nella configurazione e nessun flag --global specificato. Eseguire prima 'pasejo store add ...' per aggiungerne uno
error-store-name-already-exists = Il nome dell'archivio esiste già. Usare un nome diverso.
error-store-path-is-directory = Impossibile usare una directory come percorso dell'archivio. Usare un percorso di file.
error-cannot-create-store-path = Impossibile creare il percorso dell'archivio. Verificare il percorso e riprovare.
error-cannot-get-store-parent = Impossibile ottenere la directory padre del percorso dell'archivio. Verificare il percorso e riprovare.
error-cannot-identify-store = Impossibile identificare l'archivio. Impostare un archivio predefinito, usare --store per specificare un archivio o --global per impostare l'identità globalmente.
error-identity-file-already-added = valore non valido '{ $file }' per '--file <FILE>': il file è già stato aggiunto come identità
error-identity-file-not-known = valore non valido '{ $file }' per '--file <FILE>': il file non corrisponde a nessuna identità nota
error-identity-did-you-mean = Intendevi '{ $stored }'? I percorsi delle identità vengono confrontati in modo esatto.
error-no-identity-files-to-decrypt = Nessun file di identità da decifrare. Aggiungere almeno un'identità per completare l'inizializzazione dell'archivio.
error-invalid-ssh-public-key-format = Formato di chiave pubblica SSH non valido
error-username-empty = Il nome utente non deve essere vuoto
error-username-contains-dotdot = Nome utente non valido '{ $username }': non deve contenere '..'
error-username-invalid-character = Nome utente non valido '{ $username }': deve iniziare con una lettera o cifra ASCII e contenere solo lettere ASCII, cifre, '-', '_' e '.'
error-no-public-key-found-in-file = Nessuna chiave pubblica trovata in '{ $filename }'
error-no-public-keys-for-user = L'utente { $provider } '{ $username }' non ha chiavi SSH pubbliche da aggiungere come destinatari
error-no-public-key-source = Specificare almeno una fonte per una chiave pubblica
error-no-qrcode-found = Nessun codice QR trovato in '{ $qrcode }'
error-failed-to-decode-qrcode = Decodifica del codice QR in '{ $qrcode }' fallita
error-qr-sandbox-failed = Impossibile eseguire il decoder di codici QR nella sandbox
error-qr-sandbox-child-signal = Il decoder di codici QR è stato terminato dal segnale { $signal }
error-qr-sandbox-not-enforced = Impossibile applicare la sandbox del decoder di codici QR; il kernel in esecuzione non supporta Landlock
error-cannot-determine-store-name = Impossibile determinare il nome dell'archivio
error-cannot-parse-hook-command = Impossibile analizzare il comando: { $command }
error-empty-hook-command = Comando hook vuoto: { $command }
error-failed-to-run-hook = Esecuzione del hook { $command } fallita
error-hook-failed-no-detail = il hook { $command } è fallito (uscita { $exit })
error-hook-failed-with-detail = il hook { $command } è fallito (uscita { $exit }): { $detail }
error-cannot-determine-store-parent-path = Impossibile determinare il padre del percorso dell'archivio { $path }
error-store-path-not-utf8 = Impossibile sostituire %p nel token { $token }: il percorso dell'archivio { $path } non è UTF-8 valido
error-merge-conflict-recipients = Conflitto di unione rilevato nei destinatari. Risolvere manualmente.
error-merge-conflict = Conflitto di unione rilevato in { $value_type }s. Risolvere manualmente.
error-recipient-not-found-in-store = Destinatario non trovato nell'archivio
error-cannot-remove-last-recipient = Impossibile rimuovere l'ultimo destinatario dall'archivio. Aggiungere un nuovo destinatario prima di rimuovere questo.
error-recipients-mix-post-quantum-and-classic = Il destinatario post-quantistico '{ $post_quantum }' non può essere combinato con il destinatario classico '{ $classic }': chi rompe la chiave del destinatario classico potrebbe decifrare l'archivio. Sostituire tutti i destinatari in una volta con 'pasejo recipient add --replace ...'.
error-replacement-locks-identities-out = Nessuna identità dell'archivio può decifrare l'archivio cifrato per i nuovi destinatari, quindi l'archivio non è stato modificato. Aggiungere prima l'identità di uno dei nuovi destinatari con 'pasejo identity add ...'.
error-classic-recipient-needs-allow-classic = Il destinatario '{ $recipient }' è classico: chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Usare un destinatario post-quantistico (age1pq1..., age1tagpq1...) oppure accettare un archivio classico con '--allow-classic'.
error-cannot-decrypt-common-ancestor-store = Impossibile decifrare l'archivio dell'antenato comune
error-cannot-decrypt-current-version-store = Impossibile decifrare l'archivio della versione corrente
error-cannot-decrypt-other-version-store = Impossibile decifrare l'archivio dell'altra versione
error-cannot-read-file = Impossibile leggere il file a '{ $path }'
error-import-csv-unreadable = Il file non è un file CSV leggibile.
error-import-csv-missing-column = Il file non ha una colonna { $column }.
error-import-csv-duplicate-column = Il file ha più di una colonna { $column }.
error-import-csv-missing-password = Queste righe non hanno una password (righe { $lines }). Non è stato importato nulla.
error-import-csv-line-break = Queste righe contengono un'interruzione di riga nel nome, nell'URL, nel nome utente o nella password (righe { $lines }). Non è stato importato nulla.
error-import-csv-missing-name = Queste righe non hanno né un nome né un URL con un host (righe { $lines }). Non è stato importato nulla.
error-import-secrets-exist = Questi segreti esistono già: { $names }. Usare --force per sovrascriverli o --skip-existing per mantenerli. Non è stato importato nulla.
error-import-bitwarden-unreadable = Il file non è un'esportazione JSON di Bitwarden leggibile.
error-import-bitwarden-encrypted = Il file è un'esportazione cifrata di Bitwarden. Esporta di nuovo la cassaforte nel formato JSON non cifrato.
error-import-missing-password = Queste voci non hanno una password: { $entries }. Non è stato importato nulla.
error-import-line-break = Queste voci contengono un'interruzione di riga nel nome, nell'URL, nel nome utente, nella password o nella password monouso: { $entries }. Non è stato importato nulla.
error-import-missing-name = Queste voci non hanno né un nome né un URL con un host: { $entries }. Non è stato importato nulla.
error-import-invalid-otp = Questi segreti hanno una password monouso che non è un URL otpauth valido: { $names }. Non è stato importato nulla.
error-import-store-empty = '{ $path }' non contiene file { $extension }. Non è stato importato nulla.
error-import-store-cannot-decrypt = Impossibile decifrare '{ $path }'. Non è stato importato nulla.
error-import-store-not-text = Il contenuto decifrato di '{ $path }' non è testo UTF-8. Non è stato importato nulla.
error-import-gpg-not-started = Impossibile eseguire '{ $program }'. Installa GnuPG o indica il suo programma con --gpg. Non è stato importato nulla.
error-import-gpg-failed = gpg non è riuscito a decifrare '{ $path }' (codice di uscita { $code }). Non è stato importato nulla.
error-downloading-public-key-failed = Download della chiave pubblica da { $provider } fallito
error-download-user-not-found = { $provider } non ha nessun utente '{ $username }'
error-download-rate-limited = { $provider } ha limitato la richiesta; attendi un momento e riprova
error-download-server-error = { $provider } ha restituito un errore (HTTP { $status })
error-download-timeout = Timeout durante il download della chiave pubblica da { $provider }; controlla la connessione o aumenta key-download-timeout-seconds
error-cannot-determine-parent-directory = Impossibile determinare la directory padre di { $path }
error-failed-to-create-directory = Creazione della directory { $path } fallita
error-failed-to-write-file = Scrittura di { $path } fallita
error-failed-to-fsync-file = fsync su { $path } fallito
error-failed-to-rename-file = Rinomina di { $from } in { $to } fallita
error-failed-to-create-file = Creazione di { $path } fallita
error-could-not-resolve-config-path = Impossibile risolvere il percorso assoluto della configurazione
error-could-not-determine-config-path = Impossibile determinare il percorso della configurazione
error-could-not-resolve-store-path = Impossibile risolvere il percorso assoluto dell'archivio
error-could-not-create-config-dir = Impossibile creare la directory di configurazione
error-could-not-migrate-legacy-config = Impossibile migrare il file di configurazione legacy
error-could-not-move-file = Impossibile spostare il file
error-could-not-copy-file = Impossibile copiare il file
error-could-not-remove-source-after-copy = Impossibile rimuovere il file sorgente dopo la copia
error-could-not-read-configuration = Impossibile leggere la configurazione
error-could-not-serialize-migrated-config = Impossibile serializzare la configurazione migrata
error-could-not-store-configuration = Impossibile salvare la configurazione
error-could-not-load-migrated-config = Impossibile caricare la configurazione migrata
error-could-not-serialize-configuration = Impossibile serializzare la configurazione
error-config-not-valid-toml = Il file di configurazione a { $path } non è TOML valido
error-config-invalid-integer = Valore '{ $value }' non valido per l'opzione '{ $option }': atteso un intero non negativo
error-config-invalid-boolean = Valore '{ $value }' non valido per l'opzione '{ $option }': atteso uno tra true, false, 1, 0, yes, no, y, n
error-could-not-open-store-for-lock = Impossibile aprire il file dell'archivio per il blocco: { $path }
error-could-not-acquire-store-lock = Impossibile acquisire il blocco sul file dell'archivio: { $path }
error-store-lock-wait-timed-out = Tempo scaduto in attesa del blocco sul file dell'archivio: { $path }
error-cannot-encrypt-store = Impossibile cifrare l'archivio
error-failed-to-run-command = Esecuzione del comando { $binary } fallita
error-command-exited-with = Il comando { $binary } è terminato con { $exit }
error-no-field-found = Il segreto '{ $secret_path }' non ha il campo '{ $field }'
error-no-line-found = Il segreto '{ $secret_path }' non ha la riga { $line }
error-value-unresolved = Impossibile risolvere il valore di '{ $name }'
error-env-assignment-invalid = '{ $input }' non è nella forma VARIABILE=SEGRETO
error-env-field-assignment-invalid = '{ $input }' non è nella forma VARIABILE=SEGRETO=CAMPO
error-env-variable-name-invalid = '{ $variable }' non è un nome di variabile d'ambiente valido. Usare lettere, cifre e trattini bassi, senza iniziare con una cifra
error-env-variable-duplicate = La variabile d'ambiente { $variable } è assegnata più di una volta
error-env-reference-line-and-field = Il riferimento per { $variable } imposta sia 'line' sia 'field'
error-resolve-input-invalid = Impossibile leggere i riferimenti ai segreti dallo standard input
exec-value-too-short-to-redact = Il valore di { $variable } è più corto di { $length } caratteri e non viene oscurato
exec-value-short-may-match-other-output = Il valore di { $variable } è più corto di { $length } caratteri, quindi può coincidere con un output non correlato ed essere sostituito anche lì
error-browser-host-requires-pipe = L'host del browser richiede uno stdin reindirizzato dall'estensione del browser connessa. Eseguire questo comando tramite il manifest di messaggistica nativa del browser, non direttamente da un terminale.
error-browser-store-file-missing = Il file dell'archivio non esiste: { $path }
error-browser-identity-passphrase-protected = L'host del browser non può chiedere la passphrase di un'identità cifrata. Usa un'identità non cifrata o basata su un plugin per questo archivio.
prompt-browser-host-pinentry = PIN o passphrase
prompt-passkey-verify-sign-in = accedere a { $rp_id } con la passkey «{ $name }»
prompt-passkey-verify-create = creare una passkey per { $rp_id }
error-browser-message-too-large = Il messaggio di { $length } byte supera il limite di messaggistica nativa di { $limit } byte
error-browser-response-too-large = La risposta di { $length } byte supera il limite di messaggistica nativa di { $limit } byte
error-browser-install-manifest-no-browser = Specificare almeno un --browser per cui installare il manifest di messaggistica nativa.
error-browser-install-manifest-needs-extension-id = Il browser '{ $browser }' richiede --extension-id perché gli ID delle estensioni dei browser basati su Chromium sono derivati dalla chiave pubblica dell'estensione decompressa.
error-browser-install-manifest-extension-id-multiple-browsers = --extension-id non può essere combinato con più di un --browser, perché ogni browser richiede il proprio id estensione. Eseguire il comando una volta per browser.
error-browser-install-manifest-unsupported-os = L'installazione dei manifest di messaggistica nativa non è supportata su '{ $os }'.
error-browser-install-manifest-registry-failed = Impossibile scrivere la chiave di registro di native-messaging '{ $key }'
error-browser-install-manifest-no-home-dir = Impossibile determinare la directory home dell'utente.
error-browser-install-manifest-no-data-dir = Impossibile determinare la directory dati dell'utente.
error-browser-install-manifest-no-current-exe = Impossibile determinare il percorso del binario pasejo in esecuzione.
browser-install-manifest-written = Manifest di messaggistica nativa per '{ $browser }' scritto in '{ $path }'
browser-install-manifest-print-wrapper-note = Nota: il manifest stampato fa riferimento allo script wrapper in '{ $path }', che questo comando non ha installato. Usare --binary per fare riferimento a un eseguibile esistente.
error-browser-install-manifest-invalid-env = La voce --env '{ $entry }' non è nella forma KEY=VALUE.
error-browser-install-manifest-invalid-env-name = Il nome --env '{ $name }' non è un nome valido per una variabile d'ambiente POSIX (deve iniziare con una lettera o un trattino basso e contenere solo lettere, cifre e trattini bassi).
error-browser-install-manifest-invalid-env-value-windows = Il valore --env di '{ $name }' non può essere scritto nel wrapper Windows: contiene una virgoletta doppia o un a capo.
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }' non è un nome host di messaggistica nativa valido per { $browser }: deve essere composto da parti separate da punti di lettere, cifre e trattini bassi, in minuscolo per ogni browser tranne firefox.
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }' non è un ID di estensione valido: può contenere solo lettere ASCII, cifre, '@', '.', '_', '-' e parentesi graffe.
error-provider-requires-pipe = pasejo provider comunica con secretspec tramite stdin e stdout, ed è secretspec ad avviarlo. Eseguire una volta 'pasejo provider register', poi selezionare pasejo in secretspec con un URI di provider pasejo://.
error-provider-session-failed = La sessione del provider secretspec non è riuscita.
error-provider-register-invalid-scheme = '{ $scheme }' non è uno schema di provider secretspec valido: deve iniziare con una lettera minuscola e contenere solo lettere minuscole, cifre e '-'.
error-provider-register-no-directory = Impossibile determinare la directory da cui secretspec legge le registrazioni dei provider.
error-provider-register-write-failed = Impossibile scrivere la registrazione del provider secretspec { $path }
provider-register-writable-directory = secretspec rifiuta questa registrazione finché { $path } è scrivibile dal gruppo o da altri; 'chmod go-w "{ $path }"' risolve il problema.
provider-register-foreign-directory = secretspec rifiuta questa registrazione finché { $path } appartiene a un utente diverso da Lei e da root.
provider-register-writable-executable = secretspec rifiuta di avviare { $path } finché il file è scrivibile dal gruppo o da altri; 'chmod go-w "{ $path }"' risolve il problema.
provider-registered = pasejo è stato registrato in secretspec per gli URI di provider { $scheme }:// in { $path }
error-identity-passphrase-needs-terminal = Ogni identità di questo archivio è protetta da una passphrase, e qui nulla può richiederla. Usare un'identità non cifrata o basata su un plugin per questo archivio.
error-identity-passphrase-needs-pinentry = Ogni identità di questo archivio è protetta da una passphrase. Senza un terminale su stderr, pasejo la richiede tramite pinentry, e non è stato trovato alcun pinentry. Installare pinentry, impostare PINENTRY_PROGRAM o eseguire il comando in un terminale.
error-browser-release-log-lock = Impossibile bloccare il registro dei rilasci al browser: { $path }
error-browser-release-log-no-data-dir = Impossibile determinare la directory dati del registro dei rilasci al browser.
error-browser-release-log-failed = Il rilascio non è stato annotato nel registro dei rilasci al browser, quindi le credenziali non sono state inviate.
error-browser-caller-not-allowed = L'estensione del browser '{ $caller }' non può usare questo host pasejo. Eseguire `pasejo browser install-manifest` per questa estensione oppure aggiungerla con --allowed-caller.
error-browser-caller-unnamed = Il browser non ha indicato quale estensione ha avviato questo host pasejo, quindi non è possibile verificarla con --allowed-caller.
browser-log-empty = Nessuna credenziale è stata ancora rilasciata a un browser.
browser-log-unreadable-lines = Righe illeggibili ignorate nel registro dei rilasci al browser: { $count }
browser-log-header-time = Ora
browser-log-header-domain = Dominio
browser-log-header-store = Archivio
browser-log-header-secret = Segreto
browser-log-header-caller = Chiamante
browser-log-header-kind = Tipo
browser-log-kind-password = password
browser-log-kind-passkey = passkey
browser-log-kind-passkey-prf = passkey (PRF)

## Remote stores
error-invalid-date = '{ $value }' non è una data nel formato AAAA-MM-GG.
error-invalid-webhook-url = '{ $value }' non è un URL http o https.
error-remote-actions-failed = Alcune azioni in sospeso non sono riuscite.
error-remote-bad-request = Il server non ha accettato la richiesta.
error-remote-checkpoint-key-changed = La chiave di checkpoint di { $url } è diversa da quella fissata al primo accesso. Il server potrebbe essere stato sostituito; chiedi ai suoi operatori prima di accedere di nuovo.
error-remote-concurrent-change = Qualcun altro ha modificato '{ $name }' nello stesso momento. Esegui di nuovo il comando per applicare la modifica alla nuova versione.
error-remote-conflict = Il server ha una versione più recente. Esegui di nuovo il comando.
error-remote-attestation-file = { $reason ->
        [unreadable] { $file } non contiene certificati PEM.
        [length] { $file } deve contenere esattamente due certificati: l'attestazione dello slot della YubiKey, poi il certificato della YubiKey stessa dallo slot f9.
        [foreign] L'attestazione in { $file } riguarda una chiave diversa dal destinatario { $recipient }.
       *[invalid] L'attestazione in { $file } non è verificabile con le ancore PIV di Yubico.
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient } non è un destinatario di age-plugin-yubikey, quindi nessuna YubiKey può attestarlo.
        [unsupported] Questo pasejo è stato compilato senza supporto YubiKey. Registra l'attestazione con ykman e passala con --attestation.
        [no-yubikey] Nessuna YubiKey raggiungibile tramite PC/SC per attestare { $recipient }.
        [no-slot] Nessuna YubiKey collegata contiene la chiave di { $recipient }.
        [refused] La YubiKey che contiene { $recipient } non ha attestato il suo slot.
        [foreign] La YubiKey ha attestato una chiave diversa da quella del destinatario { $recipient }.
       *[invalid] L'attestazione di { $recipient } da parte della YubiKey non è verificabile con le ancore PIV di Yubico.
    }
error-remote-device-attestation = { $device } non soddisfa l'attestazione richiesta dall'organizzazione: { $reason ->
        [missing] non presenta alcuna attestazione delle sue chiavi.
        [invalid] la sua attestazione non è verificabile.
        [foreign] la sua attestazione indica chiavi diverse dalle sue.
        [unbound] la sua attestazione non vincola la metà ML-KEM della sua chiave X-Wing.
        [software] la sua attestazione non colloca le chiavi in hardware sicuro.
       *[boot] non ha avviato un sistema operativo accettato dall'organizzazione.
    }
error-remote-device-user-not-member = { $email } non è membro dell'organizzazione. Aggiungilo prima con 'pasejo org role { $email } member'.
error-remote-approval-no-match = Nessun dispositivo in attesa ha questo codice di approvazione o questa impronta.
error-remote-fingerprint-mismatch = L'impronta non corrisponde. Il server riporta { $expected }.
error-remote-fingerprint-not-confirmed = L'impronta non è stata confermata.
error-remote-fingerprint-required = Confronta l'impronta { $expected } tramite un altro canale, poi passala con --fingerprint.
error-remote-forbidden = Il server ha rifiutato: non hai il permesso per questa operazione.
error-remote-invalid-id = '{ $value }' non è un identificatore valido.
error-remote-invalid-recipient = '{ $recipient }' non è un destinatario age verso cui il server possa cifrare.
error-remote-login-denied = L'accesso è stato negato nel browser.
error-remote-login-expired = L'accesso non è stato approvato in tempo. Esegui di nuovo 'pasejo server login'.
error-remote-needs-second-admin = Questa modifica richiede la firma di un secondo amministratore.
error-remote-no-data-dir = Non esiste una directory di dati locale in cui conservare le chiavi di questo dispositivo. Imposta PASEJO_DATA_DIR.
error-remote-no-org = Nessuna organizzazione è registrata. Esegui 'pasejo org create' o 'pasejo org join'.
error-remote-no-recovery-recipient = L'organizzazione { $org } non ha un destinatario di ripristino.
error-remote-no-server = Nessun server è registrato. Esegui 'pasejo server login URL'.
error-remote-no-session = Questo dispositivo non ha effettuato l'accesso.
error-remote-not-found = Il server non conosce ciò che è stato richiesto.
error-remote-outdated = Questa organizzazione usa una versione di pasejo più recente di questa. Aggiorna pasejo per lavorare con essa.
error-remote-server-outdated = Questo server è troppo vecchio per salvare in sicurezza le nuove chiavi di un archivio, quindi non è stato modificato nulla. Il suo gestore deve prima aggiornare pasejo-server.
error-remote-rotating-device = Questo dispositivo non potrebbe aprire le chiavi che creerebbe, quindi non è stato modificato nulla. Assegnagli un'altra chiave con 'pasejo server keys' oppure usa il dispositivo di un altro amministratore dell'archivio.
error-remote-recovery-recipient = Le chiavi dell'archivio non possono essere cifrate per il destinatario di recupero dell'organizzazione, quindi non è stato modificato nulla. Esegui il comando dove è installato il suo plugin age oppure sostituiscilo con 'pasejo org recovery set'.
error-remote-policy = La policy { $policy } dell'organizzazione lo vieta.
error-remote-plan-limit = Il piano dell'organizzazione non consente di più. Un amministratore può cambiare il piano.
error-remote-plan-lapsed = L'abbonamento dell'organizzazione è scaduto. È in sola lettura, tranne che per revocare e rimuovere accessi e modificare voci esistenti una alla volta, finché non viene pagato di nuovo.
error-remote-plan-lapsed-limit = L'abbonamento dell'organizzazione è scaduto e le modifiche di voci esistenti di oggi sono esaurite. Altre saranno possibili domani, o appena verrà pagato di nuovo.
error-remote-plan-disabled = L'organizzazione è disattivata perché il suo abbonamento è scaduto. Finché non viene pagato di nuovo, i suoi amministratori possono usare solo 'pasejo org plan', 'pasejo org billing', 'pasejo org export' e 'pasejo org recover'.
error-remote-plan-not-reported = Il server su { $url } non comunica i piani delle organizzazioni.
error-remote-billing-no-portal = Il server su { $url } non apre alcun portale clienti.
error-remote-billing-no-subscription = Nessun abbonamento paga per questa organizzazione.
error-remote-billing-unavailable = Impossibile aprire il portale clienti. Riprova più tardi.
remote-billing-overview = Portale clienti: { $url }
remote-billing-subscription = Abbonamento: { $url }
remote-billing-payment-method = Cambia il metodo di pagamento: { $url }
remote-billing-cancel = Disdici l'abbonamento: { $url }
remote-billing-notice = Questi link accedono senza password al portale del fornitore di pagamenti e scadono presto. Aprine uno adesso e non condividerli con nessuno.
remote-plan-name = Piano: { $plan }
remote-plan-none = Nessun piano: il server non impone limiti a questa organizzazione.
remote-plan-unknown = Il catalogo del server non contiene questo piano, quindi non si può aggiungere nulla finché il gestore del server non lo corregge.
remote-plan-phase = Stato: { $phase ->
    [active] attivo
    [past_due] pagamento in ritardo. Un pagamento di rinnovo non è riuscito; non c'è ancora alcuna restrizione.
    [lapsed] scaduto da { $lapsed }. L'organizzazione è in sola lettura, tranne che per revocare e rimuovere accessi e modificare voci esistenti una alla volta. Se non viene pagata, sarà disattivata a partire da { $disabled } e i suoi dati potranno essere eliminati a partire da { $deletable }.
   *[disabled] disattivato da { $disabled }, perché l'abbonamento è scaduto in data { $lapsed }. Restano possibili solo l'esportazione dei dati e il pagamento. I dati possono essere eliminati a partire da { $deletable }.
}
remote-plan-usage = { $what }: { $used } di { $limit }
remote-plan-usage-unlimited = { $what }: { $used }, senza limite
remote-plan-seats = Posti
remote-plan-devices = Massimo di dispositivi di una persona
remote-plan-stores = Archivi
remote-plan-storage = Spazio di archiviazione
remote-plan-at-device-limit = Al limite di dispositivi: { $users }
error-remote-invitation-other-org = L'invito è per l'organizzazione { $invited }, non per { $org }.
error-remote-not-logged-in = Questo dispositivo non ha effettuato l'accesso a { $url }. Esegui 'pasejo server login { $url }'.
error-remote-org-ambiguous = Più organizzazioni corrispondono a '{ $org }'. Passa l'identificatore dell'organizzazione.
error-remote-org-required = Sono registrate più organizzazioni. Scegline una con --org.
error-remote-pending-device = Questo dispositivo attende l'approvazione di un amministratore o approvatore dell'organizzazione.
error-remote-rate-limited = Il server chiede di attendere prima di riprovare.
error-remote-recipient-required = Nessuna identità globale fornisce un destinatario age per questo dispositivo. Passane uno con --recipient.
error-remote-rejected = Il registro delle appartenenze dell'organizzazione ha rifiutato la modifica.
error-remote-device-not-listed = Nessun amministratore ha inserito questo dispositivo nell'elenco del suo utente macchina. Un amministratore deve prima inserirne il digest: { $digest }
error-remote-device-keys-refused = L'organizzazione { $org } rifiuta le nuove chiavi, quindi non sono state cambiate in nessuna organizzazione.
error-remote-workload-role = Questo utente è registrato come macchina, e una macchina registrata può essere solo membro.
error-remote-server-ambiguous = Sono registrati più server. Indica l'URL del server.
error-remote-server-failed = Il server non è riuscito a rispondere alla richiesta.
error-remote-session-rejected = Il server non accetta più la sessione di questo dispositivo. Esegui di nuovo 'pasejo server login'.
error-remote-signing-key-unreadable = Impossibile leggere la chiave di firma del dispositivo in { $path }.
error-remote-signing-key-outdated = La chiave di firma del dispositivo in { $path } non è una chiave composita ML-DSA-87 ed ECDSA P-384, richiesta da questo pasejo. Registra di nuovo il dispositivo: esegui 'pasejo server logout --forget' e poi 'pasejo server login'.
error-remote-checkpoint-key-outdated = La chiave di checkpoint fissata per { $url } non è una chiave composita ML-DSA-87 ed ECDSA P-384, richiesta da questo pasejo. Registra di nuovo il dispositivo: esegui 'pasejo server logout --forget { $url }' e poi 'pasejo server login { $url }'.
error-remote-device-keys-retired = L'organizzazione { $org } rifiuta di registrare questo dispositivo: la sua chiave di firma o il suo identificatore appartiene a un dispositivo che l'organizzazione conosce già, ad esempio uno revocato, e le chiavi revocate non tornano mai valide. Crea nuove chiavi del dispositivo: esegui 'pasejo server logout --forget { $url }' e poi 'pasejo server login { $url }', quindi unisciti di nuovo.
error-remote-store-command-not-applicable = L'archivio '{ $store_name }' è remoto; destinatari, hook e unioni non si applicano.
error-remote-store-name-taken = Esiste già un archivio chiamato '{ $name }'.
error-remote-store-not-created = L'archivio non è stato creato e non ne resta nulla. Una volta risolta la causa, esegui: { $command }
error-remote-store-deletion-proposed = L'archivio non è stato completato. Ciò che ne resta, { $store }, è inutilizzabile, e la proposta { $proposal } di eliminarlo attende un secondo amministratore. Chiedigli di cofirmarla prima con 'pasejo org cosign': qualsiasi altra modifica all'organizzazione prima di allora annulla la proposta. Una volta cofirmata l'eliminazione e risolta la causa, esegui: { $command }
error-remote-store-left-over = L'archivio non è stato completato, e l'organizzazione potrebbe contenere ancora ciò che ne resta, { $store }. Non contiene nulla, un nuovo tentativo non lo completa e conta come un archivio del piano dell'organizzazione. '{ $list }' lo elenca. Una volta risolta la causa, esegui: { $command }
error-remote-store-not-registered = L'archivio è stato creato ma non è stato possibile registrarlo qui. Una volta risolta la causa, esegui: { $command }
error-remote-org-created-without-store = L'organizzazione { $org } è stata creata ed è registrata qui. Non eseguire di nuovo 'pasejo org create', che creerebbe una seconda organizzazione.
error-remote-store-required = L'archivio '{ $store_name }' non è un archivio remoto.
error-remote-team-exists = Esiste già un team chiamato '{ $name }'.
error-remote-too-large = La richiesta è più grande di quanto il server accetti.
error-remote-unavailable = A questo dispositivo manca ciò che serve alla richiesta.
error-remote-unknown-device = Dispositivo inesistente: { $device }.
error-remote-unknown-org = Nessuna organizzazione registrata corrisponde a '{ $org }'.
error-remote-unknown-proposal = Nessuna proposta aperta ha l'identificatore { $proposal }.
error-remote-unknown-server = Nessun server è registrato su { $url }. Esegui 'pasejo server login { $url }'.
error-remote-unknown-store = L'organizzazione non ha l'archivio { $store }.
error-remote-unknown-team = L'organizzazione non ha un team chiamato '{ $name }'.
error-remote-store-delete-needs-force = L'eliminazione dell'archivio '{ $name }' richiede una conferma; usa --force quando non è collegato un terminale.
error-remote-store-delete-not-confirmed = L'archivio '{ $name }' non è stato eliminato.
error-remote-unknown-user = Nessuno nell'organizzazione usa l'indirizzo email { $email }.
error-remote-unreachable = Il server non è raggiungibile.
error-remote-verification-failed = Ciò che il server ha restituito non supera la verifica. Non fidarti di questo server finché i suoi operatori non ne spiegano il motivo.
error-remote-workload-token-command-empty = Il comando del token del workload { $program } non ha stampato alcun token.
error-remote-workload-token-command-ended = Il comando del token del workload { $program } è stato terminato da un segnale.
error-remote-workload-token-command-failed = Il comando del token del workload { $program } non è riuscito con il codice di uscita { $code }.
error-remote-workload-token-command-malformed = Il comando del token del workload '{ $command }' non indica alcun programma, oppure le sue virgolette non sono bilanciate.
error-remote-workload-token-command-not-text = Il comando del token del workload { $program } ha stampato qualcosa che non è testo.
error-remote-workload-token-command-timed-out = Il comando del token del workload { $program } non è terminato entro { $seconds } secondi.
error-remote-workload-token-command-unstartable = Impossibile avviare il comando del token del workload { $program }.
error-remote-workload-token-sources-conflict = La registrazione di { $url } indica sia un file sia un comando per il token del workload; rimuovine uno.
error-remote-workload-token-unreadable = Impossibile leggere il token del workload in { $path }.
error-remote-workload-source-required = L'accesso a una singola organizzazione richiede un token del workload. Passa --workload-token o --workload-token-command.
error-remote-workload-refused = Il server non ha accettato il token per questa organizzazione e non ne indica il motivo. Il token deve contenere l'audience { $audience }
error-remote-workload-unbound = L'organizzazione non associa alcuna macchina a questo workload. Un amministratore lo associa con 'pasejo org workload bind'.
error-remote-workload-origin = { $url } non indica l'origine di un server, come fa https://pasejo.example.
error-remote-workload-account = Questa macchina accede a singole organizzazioni su { $url }, e una sessione simile non raggiunge l'account. Il comando richiede un altro dispositivo.
error-remote-workload-invitation = Una macchina che accede con il proprio SPIFFE ID è già membro e non riscatta alcun invito. Ometti --invitation.
error-remote-workload-org-unlisted = Questa macchina non accede all'organizzazione { $org }. Esegui 'pasejo server login { $url } --org { $org }'.
error-remote-workload-not-signed-in = Questo dispositivo non ha effettuato l'accesso a { $url }. Esegui 'pasejo server login { $url } --org { $org }'.
error-remote-workload-org-required = Questa macchina accede a più organizzazioni su { $url }. Indicane una con --org.
error-remote-public-origin-needs-org = --public-origin vale solo per una macchina che accede a un'organizzazione. Passa anche --org.
error-remote-untrusted-domain = L'organizzazione non considera attendibile il dominio { $domain }. Esegui prima 'pasejo org workload trust { $domain }'.
error-remote-spiffe-id-in-use = Questo SPIFFE ID è associato a un'altra macchina. Rimuovi prima l'associazione.
error-remote-invalid-trust-domain = '{ $domain }' non è un dominio di attendibilità SPIFFE: da 1 a 255 lettere minuscole, cifre, punti, trattini e trattini bassi, senza spiffe://.
error-remote-invalid-spiffe-id = '{ $id }' non è lo SPIFFE ID di un workload, come spiffe://example.org/ci.
error-remote-device-listed = Il dispositivo è già nell'elenco della macchina: { $digest }
error-remote-device-digest-revoked = Il dispositivo con questo digest è stato revocato, e le sue chiavi non tornano più: { $digest }
error-remote-not-workload = Questo utente non è registrato come macchina.
error-remote-unknown-fingerprint = '{ $fingerprint }' non corrisponde ad alcun dispositivo attivo o in attesa di questa macchina. Prima che il dispositivo si registri, indicalo con il suo digest di 64 cifre, che 'pasejo server status' stampa lì.
error-remote-user-ambiguous = Più utenti si chiamano '{ $name }'. Passa invece uno di questi identificatori: { $ids }
error-remote-unknown-machine = L'organizzazione non ha alcuna macchina '{ $name }'. Creala con 'pasejo org workload create' e indicala come machine:NAME o con il suo identificatore.
error-remote-machine-not-member = { $machine } non è ancora membro dell'organizzazione. Esegui prima 'pasejo org workload create' con il suo nome.
error-remote-machine-name-empty = Il nome della macchina è vuoto.
error-remote-machines-not-offered = Il server all'indirizzo { $url } non offre utenti macchina di un'organizzazione.
error-remote-spiffe-id-unbound = L'organizzazione non associa alcuna macchina a { $id }.
error-remote-trust-not-confirmed = Non è stato modificato nulla.
error-remote-trust-needs-yes = Questa è la prima voce dell'organizzazione su SPIFFE. Da quel momento ogni pasejo fino alla versione 2026.12.31, su qualsiasi dispositivo, rifiuta l'intera organizzazione, e nessuna voce successiva lo annulla. Aggiorna i dispositivi, poi passa --yes.
error-remote-wrong-object-kind = La voce '{ $name }' contiene dati di un tipo inatteso.
prompt-remote-confirm-fingerprint = { $code ->
        [none] L'impronta { $fingerprint } corrisponde a quella mostrata dall'altra parte?
       *[other] L'impronta { $fingerprint } (codice di approvazione { $code }) corrisponde a quella mostrata dall'altra parte?
    }
prompt-remote-delete-store = Eliminare l'archivio '{ $name }' sul server per tutti i dispositivi?
remote-action-approve-device = approvare il dispositivo '{ $label }' di { $user } (impronta { $fingerprint })
remote-action-cosign-checkpoint = cofirmare il checkpoint di audit { $seq }
remote-action-join-member = aggiungere { $user } come membro
remote-action-remove-member = rimuovere { $user } dall'organizzazione
remote-action-revoke-grant = revocare il permesso di { $principal } sull'archivio { $store }
remote-action-rotate-epoch = ruotare le chiavi dell'archivio { $store }
remote-action-replace-device = { $reason ->
        [attestation-age] sostituire il dispositivo { $device } di { $user }, aggiunto da più tempo di quanto consenta la policy attestation_max_age_seconds
       *[key-protection] sostituire il dispositivo { $device } di { $user }, la cui protezione delle chiavi non soddisfa la policy key_protection
    }
remote-action-sync-team = aggiornare i membri del team { $team }
remote-action-wrap-keys = dare a { $count } dispositivi le chiavi dell'archivio { $store }
remote-device-state-active = attivo
remote-device-state-pending = in attesa
remote-action-done = fatto: { $action }
remote-action-skipped = saltato: { $action } ({ $reason })
remote-action-unlisted-device = nessun amministratore ha inserito il dispositivo con il digest { $digest } nell'elenco del suo utente macchina
remote-action-failed = non riuscito: { $action }: { $error }
remote-action-pending = in sospeso: { $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (account { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url }: dispositivo { $device } ({ $label }), impronta { $fingerprint }, { $session ->
    [yes] accesso effettuato
   *[other] accesso non effettuato
}
remote-status-account = Passkey e codici di recupero: { $url }
remote-status-org = - organizzazione { $name } ({ $org }), impronta { $fingerprint }
remote-audit-verified = Verificati { $events } eventi di audit e { $checkpoints } checkpoint.
remote-audit-anchored = La catena fino all'evento { $seq } fa parte della testa dell'albero di audit { $tree }.
remote-audit-not-anchored = Il server non ha ancora firmato alcuna testa dell'albero di audit che includa questa catena.
remote-change-proposed = La modifica { $kind } richiede un secondo amministratore. La proposta { $proposal } attende 'pasejo org cosign'.
remote-change-recorded = { $kind } registrato nel registro delle appartenenze.
prompt-remote-trust-older-releases = Questa è la prima voce dell'organizzazione su SPIFFE. Da quel momento ogni pasejo fino alla versione 2026.12.31, su qualsiasi dispositivo, rifiuta l'intera organizzazione, e nessuna voce successiva lo annulla. Continuare?
remote-workload-audience = Audience del token: { $audience }
remote-device-digest = Digest di questo dispositivo: { $digest }
remote-device-fingerprint = Impronta di questo dispositivo: { $fingerprint }
remote-status-workload = - accesso all'organizzazione { $org }: { $session ->
    [yes] accesso effettuato
   *[other] accesso non effettuato
}
remote-no-second-admin = Questa modifica richiede la firma di un secondo amministratore, e nessun altro amministratore ha un dispositivo che possa fornirla.
remote-drops-workload = Rimuovere { $machine } elimina anche la sua registrazione con lo SPIFFE ID e l'elenco dei dispositivi. Se torna, è un utente ordinario.
remote-distrust-unbinds = { $machine } perde l'associazione a { $id }.
remote-machine-created = L'utente macchina { $machine } ha l'identificatore { $id }.
remote-machine-is-member = { $machine } è già membro.
remote-workload-unchanged = Il registro delle appartenenze lo riporta già; non è stato modificato nulla.
remote-change-waiting = La stessa modifica { $kind } è già proposta. La proposta { $proposal } attende 'pasejo org cosign'.
remote-no-workloads = L'organizzazione non considera attendibile alcun dominio SPIFFE e non registra alcuna macchina.
remote-trusted-domain-line = dominio attendibile { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = non associata
remote-workload-device-line = - dispositivo { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = Questo dispositivo è attivo in { $org }.
remote-device-pending = Questo dispositivo attende l'approvazione in { $org }. Fornisci a un amministratore o approvatore il suo identificatore { $device } e l'impronta { $fingerprint }.
remote-device-approval-code = Il codice di approvazione di questo dispositivo è { $code }. Approvalo su un altro tuo dispositivo con 'pasejo org approve --fingerprint { $code }' oppure fornisci il codice a un amministratore o approvatore.
remote-enrollment-refused = Il dispositivo in attesa { $device } è stato rifiutato.
remote-own-device-pending = Il tuo dispositivo '{ $label }' attende l'approvazione in { $org } dal { $requested }. Se mostra il codice di approvazione { $code }, approvalo con 'pasejo org approve --org { $id } --fingerprint { $code }'. Se non è tuo, qualcun altro ha effettuato l'accesso al posto tuo: rifiutalo con 'pasejo org refuse --org { $id } { $device }'.
remote-own-device-pending-automatic = Il tuo dispositivo '{ $label }' (codice di approvazione { $code }) ha chiesto di entrare in { $org } il { $requested } e verrà approvato senza che nessuno ne confronti l'impronta, perché l'organizzazione approva i dispositivi automaticamente. Se non è tuo, qualcun altro ha effettuato l'accesso al posto tuo: rifiutalo con 'pasejo org refuse --org { $id } { $device }'.
remote-own-devices-more = Altri { $count } tuoi dispositivi attendono l'approvazione in { $org }. Elencali con 'pasejo org devices --org { $id }'.
remote-own-devices-unchecked = Impossibile cercare i dispositivi in attesa: { $error }
remote-logged-in = Accesso effettuato a { $url } come { $user }.
remote-next-create-with-store = Non appartieni ancora a nessuna organizzazione su questo server. Per crearne una tua con il suo primo archivio, esegui: { $command }
remote-next-change-keys = Questo server accetta solo dispositivi con chiavi post-quantistiche, e la chiave di questo dispositivo è classica. Prima di creare un'organizzazione o di unirti a una, assegna al dispositivo il destinatario di un'identità post-quantistica. Per farlo, esegui: { $command }
remote-next-create = Non appartieni ancora a nessuna organizzazione su questo server. Per crearne una tua, esegui: { $command }
remote-next-buy = Non appartieni ancora a nessuna organizzazione su questo server. Puoi acquistarne una nella console: { $url }
remote-next-request-access = Su questo server le organizzazioni si creano su invito. Richiedi l'accesso anticipato nella console: { $url }
remote-next-request-again = La tua richiesta di accesso anticipato è stata rifiutata. Puoi chiederlo di nuovo nella console: { $url }
remote-next-request-pending = La tua richiesta di accesso anticipato attende l'operatore del server. Una volta concessa, accedi di nuovo per sapere come creare la tua organizzazione.
remote-next-ask-operator = Questo server non consente al tuo account di creare organizzazioni. Chiedi al suo operatore di consentirlo, indicando il tuo account: { $account }
remote-next-join-invited = Se qualcuno ti ha invitato nella sua organizzazione, chiedigli l'identificatore e l'impronta di quest'ultima. Aggiungi '--invitation TOKEN' solo per un token non ancora usato; registrarsi con un token lo consuma. Esegui: { $command }
remote-next-join = Se qualcuno ti vuole nella sua organizzazione, chiedigli l'identificatore e l'impronta di quest'ultima, poi esegui: { $command }
remote-org-only-device = Questo dispositivo è l'unico dell'organizzazione: se lo perdi, perdi l'accesso all'organizzazione. Per conservare su carta un modo per rientrare, esegui: { $command }
remote-logged-out = Disconnesso da { $url }.
remote-login-key-fingerprint = Approva solo se la pagina di approvazione mostra l'impronta della chiave di accesso { $fingerprint }.
remote-login-visit = Apri { $url } in un browser e conferma il codice { $code }.
remote-no-actions = Nessuna azione in sospeso.
remote-no-proposals = Nessuna proposta aperta.
remote-no-servers = Nessun server è registrato.
remote-no-stores = L'organizzazione non ha archivi visibili a questo dispositivo.
remote-no-teams = L'organizzazione non ha team.
remote-org-created = Creata l'organizzazione { $name } con identificatore { $org } e impronta { $fingerprint }.
remote-rotation-access-continues = { $user } ha ancora accesso all'archivio.
remote-rotation-nothing = { $user } non ha recuperato nulla che debba ancora essere ruotato.
remote-settings-unchanged = Le impostazioni hanno già questi valori.
remote-recovery-unchanged = Questo è già il destinatario di ripristino dell'organizzazione.
remote-automatic-approval-warning = Con l'approvazione automatica, `pasejo org actions --run` aggiunge ogni dispositivo che un membro dell'organizzazione registra, senza che nessuno ne confronti l'impronta. Un server o un provider di identità compromesso può allora registrare un proprio dispositivo e ricevere le chiavi degli archivi. Controlla regolarmente `pasejo org devices`.
remote-offline-reads-warning = Le letture offline consentono ai dispositivi di conservare una copia dei segreti e leggerla senza il server. Una lettura di questo tipo raggiunge il registro di audit solo quando il dispositivo la segnala dopo essersi ricollegato; un dispositivo perso o compromesso non segnala nulla, e rimuovere un membro lascia le copie sui suoi dispositivi. Consentile solo dove leggere senza rete conta più di un registro di audit completo.
remote-audit-offline-reads-open = Le letture offline sono consentite dal { $from }. Le letture delle copie offline compaiono in questo registro solo nella misura in cui i dispositivi le hanno segnalate.
remote-audit-offline-reads-closed = Le letture offline erano consentite dal { $from } al { $until }. Le letture delle copie offline in quel periodo compaiono in questo registro solo nella misura in cui i dispositivi le hanno segnalate.
remote-device-approved-automatically = Il dispositivo '{ $label }' è stato approvato senza che nessuno ne confrontasse l'impronta, perché l'organizzazione approva i dispositivi automaticamente.
remote-store-added = Archivio remoto { $label } registrato come '{ $name }'.
remote-store-created = Creato l'archivio remoto '{ $name }' con identificatore { $store }.
remote-store-deleted = Eliminato l'archivio remoto '{ $name }' e rimossa la sua registrazione.
remote-store-migrated = Copiate { $count } voci di '{ $name }' sul server. L'archivio ora punta alla copia remota; il file { $path } è invariato.
remote-store-recovered = Recuperate { $count } voci di { $label } in { $path }.
remote-store-rekeyed = Riscritte { $count } voci con le chiavi attuali.
remote-pq-wrappings-classic-devices = { $count } dispositivi attivi hanno destinatari classici e non ricevono chiavi di archivio finché non cambiano le loro chiavi con 'pasejo server keys --recipient age1pq1...'.
remote-classic-key-exchange = Il server '{ $server }' ha concordato lo scambio di chiavi classico { $group }: chi registra la connessione potrebbe decifrarla con un computer quantistico. Chiedi al suo operatore di offrire X25519MLKEM768, oppure rifiuta tali connessioni con 'pasejo config set require-post-quantum-tls true'.
remote-store-has-classic-wrappings = Il server conserva ancora involucri delle chiavi dell'archivio remoto '{ $store_name }' che una chiave classica apre: chi rompe quella chiave con un computer quantistico potrebbe decifrare l'archivio. Eliminali con 'pasejo store purge'.
remote-store-purged = Eliminati { $wrappings } involucri classici e { $objects } versioni di oggetti dell'archivio '{ $store_name }'.
remote-device-keys-changed = Le chiavi di archivio di questo dispositivo nell'organizzazione '{ $org }' vanno ora al nuovo destinatario; gli archivi di cui teneva le chiavi ricevono nuove chiavi non appena vengono eseguite le loro azioni in sospeso.
remote-recovery-recipient-label = il destinatario di recupero
error-remote-purge-classic-devices = L'archivio '{ $store_name }' avvolge ancora le sue chiavi per destinatari classici: { $devices }. Quei dispositivi cambiano le loro chiavi con 'pasejo server keys', oppure l'organizzazione richiede involucri post-quantistici con 'pasejo org settings --pq-wrappings true', prima che l'archivio possa essere ripulito.
error-remote-classic-recipient = L'organizzazione richiede involucri post-quantistici: usa un destinatario post-quantistico (age1pq1..., age1tagpq1...).
error-classic-device-recipient-needs-allow-classic = Il destinatario '{ $recipient }' è classico: chi ne rompe la chiave con un computer quantistico potrebbe decifrare ogni chiave di archivio che questo dispositivo riceve. Usare un'identità o un destinatario post-quantistico (age1pq1..., age1tagpq1...) oppure accettare un dispositivo classico con '--allow-classic'.
error-classic-recovery-recipient-needs-allow-classic = Il destinatario di recupero '{ $recipient }' è classico: chi ne rompe la chiave con un computer quantistico potrebbe decifrare ogni archivio dell'organizzazione. Usare un destinatario post-quantistico (age1pq1..., age1tagpq1...) oppure accettare un destinatario di recupero classico con '--allow-classic'.
error-founder-classic-recipient-needs-pq-wrappings-false = Il destinatario di questo dispositivo '{ $recipient }' è classico, e una nuova organizzazione accetta solo dispositivi post-quantistici. Cambiare le chiavi di questo dispositivo con 'pasejo server keys --recipient age1pq1...' oppure fondare un'organizzazione che ammette chiavi classiche con '--pq-wrappings false'.
remote-org-classic-keys = L'organizzazione '{ $org }' dà ancora chiavi di archivio a { $count } chiavi classiche di dispositivi o del suo destinatario di recupero: chi ne rompe una con un computer quantistico potrebbe decifrare gli archivi che riceve. Spostare i dispositivi con 'pasejo server keys --recipient age1pq1...' e il destinatario di recupero con 'pasejo org recovery set age1pq1...', poi richiedere involucri post-quantistici con 'pasejo org settings --pq-wrappings true' ed eliminare i vecchi involucri con 'pasejo store purge'.
remote-org-admits-classic-keys = L'organizzazione '{ $org }' ammette ancora dispositivi e destinatari di recupero con chiavi classiche. Richiedere involucri post-quantistici con 'pasejo org settings --pq-wrappings true'.
error-org-export-output-exists = { $path } esiste già. Passa --force per sostituirlo.
error-org-export-admin-only = Solo un amministratore dell'organizzazione { $org } può esportarla.
error-org-export-download-failed = Lettura dell'archivio dal server non riuscita.
error-org-export-not-an-archive = Il server ha risposto qualcosa che non è un archivio di organizzazione pasejo.
error-org-export-key-mismatch = L'archivio indica una chiave del server diversa da quella fissata per { $url }.
org-exported = Organizzazione { $org } esportata in { $path }. 'pasejo-server import' richiede la chiave di origine stampata sotto.

## Remote administration
error-remote-emergency-unregistered = L'accesso di emergenza richiede un dispositivo già registrato presso { $url }.
error-remote-unknown-review = Nessuna revisione degli accessi ha l'identificatore { $review }.
error-remote-not-under-review = { $principal } non ha alcuna autorizzazione nella revisione { $review }.
remote-emergency-logged-in = Accesso a { $url } come { $user } tramite la finestra di emergenza, fino a { $expires }.
remote-paper-device-created = Il dispositivo cartaceo { $device } con impronta { $fingerprint } è stato scritto in { $path } e per esso sono state incapsulate le chiavi di { $count } archivi. Stampa il file, conservalo offline ed eliminalo da questo computer.
remote-paper-device-approved = { $device } è stato approvato con il dispositivo cartaceo e per esso sono state incapsulate le chiavi di { $count } archivi.
remote-paper-device-revoked = { $device } è stato revocato con il dispositivo cartaceo.
remote-device-keys-waiting = { $count } archivi non hanno ancora consegnato le loro chiavi a { $device }; esegui 'pasejo org actions --run' su un dispositivo che le possiede.
remote-device-left-out = { $device } non ha ricevuto le chiavi dell'archivio: { $reason ->
        [plugin] il plugin age del suo destinatario non è installato qui. Esegui 'pasejo org actions --run' su un dispositivo che lo possiede.
        [classic] il suo destinatario è classico, mentre sono richiesti destinatari post-quantistici. Il proprietario ne imposta un altro con 'pasejo server keys'.
       *[unusable] pasejo non può cifrare per il suo destinatario. Il proprietario ne imposta un altro con 'pasejo server keys'.
    }
remote-recovery-left-out = Il destinatario di recupero dell'organizzazione non ha ricevuto le chiavi dell'archivio, quindi 'pasejo org recover' non può aprire questo archivio: { $reason ->
        [plugin] il suo plugin age non è installato qui. Esegui 'pasejo org actions --run' su un dispositivo che lo possiede.
        [classic] è classico, mentre sono richiesti destinatari post-quantistici. Sostituiscilo con 'pasejo org recovery set'.
       *[unusable] pasejo non può cifrare per questo destinatario. Sostituiscilo con 'pasejo org recovery set'.
    }
remote-paper-keys-not-wrapped = Le chiavi dell'archivio { $store } non sono state incapsulate per { $device }; esegui 'pasejo org actions --run' su un dispositivo che le possiede.
remote-paper-keys-excluded = Il dispositivo cartaceo non possiede chiavi attuali dell'archivio { $store }, perché la policy key_protection esclude i dispositivi cartacei. { $device } le riceve quando un dispositivo che le possiede esegue 'pasejo org actions --run'. Se non ne resta nessuno, un amministratore decifra l'archivio con l'identità di recupero: 'pasejo org recover'.
error-remote-paper-key-exists = { $path } esiste già; una chiave cartacea non sovrascrive mai un altro file.
error-remote-paper-key-unwritable = Impossibile scrivere il file della chiave cartacea { $path }.
error-remote-paper-key-unreadable = Impossibile leggere il file della chiave cartacea { $path }.
error-remote-paper-key-invalid = { $path } non è un file di chiave cartacea.
error-remote-paper-requires-admin = Solo gli amministratori di { $org } aggiungono dispositivi cartacei.
error-remote-paper-device-inactive = Il dispositivo cartaceo { $device } non è attivo in { $org }.
error-remote-paper-other-user = Il dispositivo { $device } appartiene a un'altra persona; un dispositivo cartaceo approva e revoca solo i dispositivi del suo proprietario.
error-remote-paper-outcome-unknown = Non è noto se il dispositivo cartaceo { $device } sia stato aggiunto. { $path } è stato conservato: se 'pasejo org devices' elenca il dispositivo, il file contiene le sue chiavi; altrimenti elimina il file.
remote-scim-token-created = Token SCIM { $id } creato. Viene mostrato qui sotto una sola volta e non può essere mostrato di nuovo.
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = Nessun token SCIM valido.
remote-scim-token-revoked = Token SCIM { $id } revocato.
remote-webhook-set = Il webhook dell'organizzazione invia a { $url }.
remote-webhook-secret = Conserva ora il segreto di firma stampato qui sotto; non può essere mostrato di nuovo.
remote-webhook-line = { $url }  creato { $created }  segreto generato { $rotated }
remote-no-webhook = L'organizzazione non ha un webhook.
remote-webhook-removed = Webhook dell'organizzazione rimosso; non gli vengono più inviati eventi.
remote-webhook-rotated = Generato un nuovo segreto di firma, stampato qui sotto una sola volta; il segreto precedente non firma più le consegne.
remote-invitation-created = Invito { $id } creato, valido fino al { $expires }. Il suo token viene mostrato qui sotto una sola volta e non potrà essere mostrato di nuovo.
remote-invitation-usage = Consegna il token con l'impronta { $fingerprint }. Chi ha un account apre { $url }/console/#invitation=TOKEN oppure esegue: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN. Chi è nuovo si registra su { $url }/auth/signup?invitation=TOKEN, il che consuma il token, poi apre l'organizzazione nella console su { $url }/console/ oppure esegue: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = Nessun invito.
remote-invitation-revoked = Invito { $id } revocato.
remote-invitation-open = aperto
remote-invitation-used = usato
remote-invitation-revoked-state = revocato
remote-invitation-expired = scaduto
remote-invitation-redeemed = Invito a { $org } riscattato; un amministratore ti aggiunge come membro.
remote-review-opened = Revisione degli accessi { $review } aperta per l'archivio { $store }, scadenza { $due }.
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = aperta
remote-review-state-complete = completata
remote-review-decision-keep = mantenere
remote-review-decision-revoke = revocare
remote-review-decision-pending = in sospeso
remote-no-reviews = Nessuna revisione degli accessi.
remote-review-decided = Registrato '{ $decision }' per { $principal } nella revisione { $review }.
remote-review-revokes-pending = Le decisioni di revoca hanno effetto quando un amministratore dell'organizzazione o dell'archivio esegue 'pasejo org actions --run'.

error-policy-device-file = Impossibile leggere la policy del dispositivo { $path }.
error-policy-unsupported = { $org } usa la policy { $policy }, che questo pasejo non conosce. Aggiorna pasejo per leggere di nuovo i segreti di { $org }.
error-policy-min-client-version = { $org } richiede pasejo { $version } o successivo, e questo è pasejo { $current }. Aggiorna pasejo.
error-policy-key-protection-hardware = { $org } richiede identità conservate su una chiave hardware, e l'identità di questo dispositivo non lo è.
error-policy-key-protection-verified = { $org } richiede identità protette da una passphrase o da una chiave hardware, e l'identità di questo dispositivo è un file non protetto.
error-policy-unlock-max-seconds = { $org } consente lo sblocco per al massimo { $seconds } secondi.
error-policy-device-approval = { $org } richiede di confrontare l'impronta di un dispositivo prima di approvarlo.
error-policy-clipboard-allowed = { $org } non consente di copiare segreti negli appunti.
error-policy-export-allowed = { $org } non consente di esportare o decifrare i suoi archivi.
error-policy-file-stores-allowed = { $org } non consente archivi su file in un'installazione che contiene i suoi archivi.
error-policy-stdout-reveal-allowed = { $org } non consente di stampare i valori segreti; copiali con `pasejo secret show --clip`.
error-policy-offline-reads = { $org } non consente copie offline dei valori segreti.
error-policy-forbidden = La policy { $policy } di { $org } lo vieta.
policy-source-organization = Un amministratore lo ha impostato nella voce { $seq } del registro il { $date }.
policy-source-device = Lo ha impostato l'amministratore di questo computer.
policy-source-operator = Lo ha impostato l'operatore del server.
error-policy-assignment = { $setting } non ha la forma KEY=VALUE.
error-policy-invalid-key = { $policy } non è un nome di policy: i nomi sono lettere minuscole, cifre e trattini bassi, e iniziano con una lettera.
error-policy-invalid-value = { $value } non è un valore valido per la policy { $policy }.
error-policy-unknown-key = Questo pasejo non conosce la policy { $policy }. Usa --server per una policy applicata dal server.
error-policy-repeated-key = La policy { $policy } compare più di una volta.
policy-source-short-organization = voce { $seq } del registro, { $date }
policy-source-short-device = questo computer
policy-source-short-operator = operatore del server
policy-source-short-default = predefinito
policy-value-none = nessuno
policy-direction-tightened = più restrittiva
policy-direction-loosened = più permissiva
policy-direction-unchanged = invariata
policy-direction-unknown = non confrontabile
policy-show-value = { $policy } = { $value } ({ $source })
policy-show-unsupported = { $policy }: sconosciuta a questo pasejo, che non rilascia segreti finché non viene aggiornato
policy-show-server = { $policy } = { $value } (applicata dal server)
policy-history-change = Voce { $seq } del registro il { $date }, firmata da { $signers }:
policy-history-set =   { $policy } = { $value } impostata ({ $direction })
policy-history-unset =   { $policy } rimossa ({ $direction })
error-systemd-credential-not-a-socket = Lo standard input non è un socket unix connesso. Esegui 'pasejo systemd-credential serve' da un'unità socket con Accept=yes.
error-systemd-credential-output-is-connection = Lo standard output o lo standard error è la connessione stessa, quindi una riga di log arriverebbe all'unità come sua credenziale. Imposta StandardOutput=journal e StandardError=journal nell'unità di servizio.
error-systemd-credential-unsupported-os = Le credenziali systemd possono essere servite solo su Linux.
error-systemd-credential-address-absent = Il peer non è associato a un indirizzo astratto, quindi non è systemd che carica una credenziale.
error-systemd-credential-address-malformed = L'indirizzo '{ $address }' del peer non è quello che systemd associa per caricare una credenziale.
error-systemd-credential-peer-unverifiable = Impossibile verificare in quale unità viene eseguito il processo del peer.
error-systemd-credential-peer-user = Il peer viene eseguito come utente { $peer }, non come utente { $own }.
error-systemd-credential-cgroup-not-a-unit = Il gruppo di controllo '{ $cgroup }' del peer non è un'unità del gestore dei servizi di questo utente.
error-systemd-credential-cgroup-mismatch = Il peer chiede una credenziale di { $unit } ma viene eseguito nel gruppo di controllo '{ $cgroup }'.
error-systemd-credential-not-allowed = La credenziale '{ $credential }' di { $unit } non è nell'elenco consentito.
error-systemd-credential-ambiguous = L'elenco consentito nomina la credenziale '{ $credential }' di { $unit } più di una volta.
error-systemd-credential-remote-store = L'archivio '{ $store }' si trova su un server; le credenziali systemd vengono servite solo da archivi su file.
error-systemd-credential-identity-passphrase-protected = Nessuno può digitare la passphrase di un'identità cifrata per una credenziale systemd. Usa un'identità non cifrata o basata su plugin per questo archivio.
error-systemd-credential-write-failed = Impossibile inviare la credenziale '{ $credential }' a { $unit }.
error-systemd-credential-empty-secret = Il segreto della credenziale '{ $credential }' di { $unit } è vuoto, e un'unità non può distinguere una credenziale vuota da una mancante.
systemd-credential-released = Credenziale '{ $credential }' inviata a { $unit }.

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = Passkey '{ $name }' rimossa. La parte affidataria continua ad accettarla finché non la elimini nel tuo account presso di essa.
prompt-remove-passkey = Rimuovere la passkey?
error-no-passkey-found = Nessuna passkey trovata in '{ $name }'
error-not-allowed-to-remove-passkey = Non è consentito rimuovere la passkey in '{ $name }'
passkey-setting-allowed = L'archivio accetta le passkey.
passkey-setting-allowed-prf = Ogni lettore ottiene inoltre gli stessi risultati PRF da una passkey, quindi i dati che un sito ha cifrato con essa si aprono per ciascuno di loro.
passkey-setting-refused = L'archivio rifiuta nuove passkey.
passkey-setting-default-accepts = L'archivio non ha un'impostazione per le passkey e le accetta finché una sola persona lo legge.
passkey-setting-default-refuses = L'archivio non ha un'impostazione per le passkey e le rifiuta perché più di una persona lo legge.
error-passkeys-refused = L'archivio rifiuta le passkey, quindi non è stato scritto nulla: { $names }. Una passkey in un archivio è una credenziale posseduta da ogni lettore; esegui 'pasejo passkey setting allow' solo se ogni lettore può possederla.
passkey-shared-warning = Attenzione: più di una persona legge questo archivio, e ognuna può accedere con queste passkey: { $names }. Rimuovere un lettore non riprende una passkey; solo registrarne una nuova presso la parte affidataria ed eliminare lì la vecchia lo fa. Ogni lettore ottiene inoltre gli stessi risultati PRF da una passkey, quindi i dati che un sito ha cifrato con essa si aprono per ciascuno di loro.
error-invalid-passkey = La passkey '{ $name }' non è utilizzabile: { $reason ->
    [rp-id] la sua parte affidataria non è un dominio.
    [credential-id] il suo identificativo di credenziale non è di 1-1023 byte in base64url.
    [user-handle] il suo identificativo utente non è di 1-64 byte in base64url.
    [user-name] un nome utente contiene caratteri di controllo o più di 1024 caratteri.
    [algorithm] il suo algoritmo non è né ML-DSA-87, né ML-DSA-65, né ES256, né EdDSA.
    [prf] un segreto PRF non è di 32 byte in base64url.
   *[key] la sua chiave non è una chiave privata del suo algoritmo.
}
error-store-format = L'archivio è scritto in un formato che questa versione di pasejo non conosce, oppure il suo contenuto contraddice il suo formato. Aggiorna pasejo.
import-bitwarden-unreadable-passkeys = Attenzione: questi accessi sono stati importati senza le loro passkey, che non sono singole passkey ES256: { $names }
export-passkeys-not-requested = Queste passkey non fanno parte dell'esportazione; usa --passkeys per esportarle con le loro chiavi private: { $names }
export-passkeys-unsupported = Attenzione: Bitwarden memorizza solo passkey ES256, quindi queste non fanno parte dell'esportazione: { $names }
export-passkeys-prf-omitted = Attenzione: Bitwarden non memorizza segreti PRF, quindi queste passkey sono state esportate senza il loro: { $names }. I dati che un sito ha cifrato con una di esse non si aprono con la copia esportata.
export-passkeys-warning = Attenzione: l'esportazione contiene le chiavi private di { $count } passkey. Chiunque la possieda può accedere con esse.
export-google-csv-passkeys-omitted = Attenzione: il formato CSV di Google non prevede passkey, quindi queste non fanno parte dell'esportazione: { $names }
remote-rotation-passkey = { $name }: passkey presso { $rp_id }. Registra lì una nuova passkey ed elimina questa; pasejo non può riprenderla.

## Secret Service
error-secret-service-no-collections = Nessun archivio viene esportato al Secret Service. Elencare gli archivi da esportare in [[secret_service.collections]] nella configurazione e indicarne uno come default nella tabella [secret_service].
error-secret-service-no-default = La tabella [secret_service] non indica alcuna raccolta predefinita. Impostare default su uno degli archivi elencati in [[secret_service.collections]].
error-secret-service-default-not-listed = La raccolta predefinita '{ $store }' non è elencata in [[secret_service.collections]].
error-secret-service-duplicate-collection = L'archivio '{ $store }' è elencato più di una volta in [[secret_service.collections]].
error-secret-service-remote-store = L'archivio '{ $store }' si trova su un server. Il Secret Service esporta solo file di archivio.
error-secret-service-unsupported-platform = Il Secret Service è disponibile solo su Linux.
error-secret-service-name-taken = Un altro processo possiede org.freedesktop.secrets: { $owner }. Arrestarlo, oppure avviare con --replace per prendere il nome.
error-secret-service-replace-refused = Un altro processo possiede org.freedesktop.secrets e non consente di prenderlo: { $owner }. Arrestare quel processo, quindi avviare di nuovo il Secret Service.
secret-service-owner-unknown = un processo sconosciuto
error-secret-service-name-lost = Un altro processo ha preso org.freedesktop.secrets, quindi il Secret Service si è arrestato.
error-secret-service-bus = Impossibile servire sul bus di sessione D-Bus.
error-secret-service-signal-handler = Impossibile installare il gestore che arresta il Secret Service in caso di interruzione.
error-secret-service-release-log-lock = Impossibile bloccare il registro dei rilasci del Secret Service: { $path }
error-secret-service-release-log-no-data-dir = Impossibile determinare la directory dei dati per il registro dei rilasci del Secret Service.
error-secret-service-release-log-failed = Non è stato possibile registrare l'accesso nel registro dei rilasci del Secret Service, quindi è stato rifiutato.
error-secret-service-identity-passphrase-protected = Il Secret Service non può chiedere la passphrase di un'identità cifrata. Usare un'identità non cifrata o basata su un plugin per questo archivio.
error-secret-service-current-exe = Impossibile determinare il percorso di questo binario di pasejo; indicare --binary.
error-secret-service-no-home = Impossibile determinare la directory home in cui installare i file del Secret Service.
secret-service-serving = org.freedesktop.secrets è servito sul bus di sessione.
secret-service-unlocked = La raccolta '{ $collection }' è stata sbloccata.
secret-service-unlock-failed = Impossibile sbloccare la raccolta '{ $collection }': { $reason }
secret-service-locked-requested = La raccolta '{ $collection }' è stata bloccata su richiesta.
secret-service-locked-idle = La raccolta '{ $collection }' è stata bloccata dopo un periodo di inattività.
secret-service-locked-screen-lock = La raccolta '{ $collection }' è stata bloccata perché lo schermo si è bloccato.
secret-service-locked-sleep = La raccolta '{ $collection }' è stata bloccata prima della sospensione del sistema.
secret-service-locked-shutdown = La raccolta '{ $collection }' è stata bloccata perché il Secret Service si arresta.
secret-service-push-failed = Gli hook di push dell'archivio '{ $store }' non sono riusciti: { $error }
secret-service-install-written = Scritto '{ $path }'
secret-service-install-hint = Nessuno dei file è abilitato. Il file D-Bus avvia il Secret Service quando la prima applicazione lo richiede; 'systemctl --user enable { $unit }' lo avvia invece con la sessione grafica.
secret-service-log-empty = Il Secret Service non ha ancora rilasciato né modificato alcun valore.
secret-service-log-unreadable-lines = Righe illeggibili saltate nel registro dei rilasci del Secret Service: { $count }
secret-service-log-header-time = Ora
secret-service-log-header-action = Azione
secret-service-log-header-store = Archivio
secret-service-log-header-secret = Segreto
secret-service-log-header-label = Etichetta
secret-service-log-header-process = Processo
secret-service-log-action-read = lettura
secret-service-log-action-create = creazione
secret-service-log-action-write = scrittura
secret-service-log-action-delete = eliminazione

transfer-secret-copied = Segreto '{ $source_path }' copiato dall'archivio '{ $source_store }' a '{ $target_path }' nell'archivio '{ $target_store }'
transfer-secret-moved = Segreto '{ $source_path }' spostato dall'archivio '{ $source_store }' a '{ $target_path }' nell'archivio '{ $target_store }'
transfer-one-time-password-copied = Password monouso '{ $source_path }' copiata dall'archivio '{ $source_store }' a '{ $target_path }' nell'archivio '{ $target_store }'
transfer-one-time-password-moved = Password monouso '{ $source_path }' spostata dall'archivio '{ $source_store }' a '{ $target_path }' nell'archivio '{ $target_store }'
transfer-target-readers = L'archivio '{ $target_store }' ha lettori diversi dall'archivio '{ $source_store }': { $readers }
error-transfer-same-store-file = Gli archivi '{ $source_store }' e '{ $target_store }' usano lo stesso file '{ $path }'. Copiare all'interno di un archivio omettendo --to-store.
error-transfer-source-kept = '{ $target_path }' è stato scritto nell'archivio '{ $target_store }', ma non è stato possibile rimuovere '{ $source_path }' dall'archivio '{ $source_store }': la voce ora esiste in entrambi gli archivi.

docker-credential-refused = pasejo non ha fornito credenziali di registro; il motivo è nello standard error.
docker-credential-read-only = pasejo non salva né rimuove credenziali di registri. Modificare invece il segreto con pasejo.
docker-credential-failed = Impossibile rispondere alla richiesta di credenziali del registro dall'archivio '{ $store }': { $error }
docker-credential-several-matches = Più segreti dell'archivio '{ $store }' indicano il registro '{ $registry }': { $names }. Mantenere il suo campo pasejo-registry in uno solo di essi.
docker-credential-needs-confirmation = Il segreto '{ $name }' dell'archivio '{ $store }' richiede una conferma prima della compilazione, cosa non possibile per l'accesso a un registro.
docker-credential-no-username = Il segreto '{ $name }' dell'archivio '{ $store }' indica un registro ma nessun nome utente, necessario per l'accesso a un registro.
docker-credential-store-in-pull-hook = Un hook di pull dell'archivio '{ $store }' chiede credenziali di un registro allo stesso archivio, che resta bloccato durante l'esecuzione dell'hook. Conservare quelle credenziali in un altro archivio.

git-credential-store-in-pull-hook = Un hook di pull dell'archivio '{ $store }' chiede a git una credenziale dello stesso archivio, che resta bloccato durante l'esecuzione dell'hook. Conservare la credenziale di quel remoto in un altro archivio.
git-credential-failed = Impossibile rispondere a git dall'archivio '{ $store }': { $error }
git-credential-several-matches = Più segreti dell'archivio '{ $store }' corrispondono a '{ $host }': { $names }. Indicare l'utente nell'URL del remoto o in credential.<url>.username per sceglierne uno.
git-credential-needs-confirmation = Il segreto '{ $name }' dell'archivio '{ $store }' richiede una conferma prima della compilazione, cosa non possibile per git.
git-credential-unsafe-value = Il segreto '{ $name }' dell'archivio '{ $store }' contiene un'interruzione di riga o un carattere NUL nel nome utente o nella password, che git non può ricevere.

# File-store integrity
error-store-changed = L'archivio '{ $store }' è stato modificato in modi che non provengono da questo dispositivo, quindi pasejo non lo legge né lo scrive:
error-store-changed-in-merge = L'altra versione dell'archivio '{ $store }' è stata modificata in modi che non provengono da questo dispositivo, quindi l'unione si ferma:
error-store-changed-hint = Se ti fidi della modifica, esegui 'pasejo store ack --store { $store }'. Altrimenti ripristina il file dell'archivio dalla sua cronologia, per esempio con 'git revert'.
error-store-unconfirmed = L'archivio '{ $store }' è stato aggiunto da un file esistente e nessuno ha ancora confermato i suoi destinatari su questo dispositivo. Esegui 'pasejo store ack --store { $store }' per controllarli.
store-changed-recipient-added = destinatario aggiunto: { $recipient }
store-changed-recipient-removed = destinatario rimosso: { $recipient }
store-changed-store-key-missing = manca la sua chiave di archivio: una versione di pasejo precedente a questa ha riscritto l'archivio, oppure qualcuno l'ha scritto da zero
store-changed-store-key-replaced = la sua chiave di archivio è stata sostituita: qualcuno che non ha mai letto questo archivio l'ha scritto, oppure un altro dispositivo ha rimosso un destinatario
store-changed-rolled-back = è tornato dalla generazione { $pinned } alla { $found }
error-pin-unreadable = Impossibile leggere lo stato fissato di un archivio: { $path }
error-pin-unwritable = Impossibile scrivere lo stato fissato di un archivio: { $path }
store-ack-recipients = L'archivio '{ $store }' è cifrato per:
store-ack-changes = L'archivio '{ $store }' è cambiato dall'ultima volta che questo dispositivo l'ha visto:
store-ack-other-version = Un'unione ha rifiutato un'altra versione dell'archivio '{ $store }', che è cambiata:
prompt-store-ack = Fidarsi dell'archivio '{ $store }' come mostrato?
store-ack-success = L'archivio '{ $store }' è considerato affidabile come mostrato
store-ack-nothing = L'archivio '{ $store }' corrisponde a quanto questo dispositivo ha visto per ultimo; niente da confermare
error-store-ack-declined = L'archivio '{ $store }' resta non affidabile
error-store-ack-needs-yes = Senza terminale, passa --yes per fidarti dell'archivio '{ $store }'
store-add-unconfirmed = Il file dell'archivio esiste già: conferma i suoi destinatari con 'pasejo store ack --store { $store }' prima di usarlo
error-file-store-not-a-store = Qui non c'è alcun archivio di file.
error-file-store-unknown-format = Questo archivio di file ha un formato che questa versione di pasejo non conosce. Aggiorna pasejo.
error-file-store-format-changed = Il file FORMAT di questo archivio è stato rimosso o sostituito dall'ultima volta che questo dispositivo lo ha aperto. Qualcuno potrebbe aver manomesso l'archivio: ripristina il file da un backup o da un altro dispositivo.
error-file-store-occupied = { $path } esiste già e non è una directory vuota. Scegli un altro posto per l'archivio.
error-file-store-missing-keys = Questo dispositivo non ha chiavi per l'archivio{ $known ->
        [yes] { " " }(epoca delle chiavi { $epoch })
       *[no] { "" }
    }. Attendi che siano arrivati tutti i file dell'archivio. Se non basta, chiedi alla persona che ti ha dato accesso di dare di nuovo le chiavi a questo dispositivo.
error-file-store-genesis-mismatch = L'archivio è stato fondato da qualcuno diverso da quello che questo dispositivo si aspetta. Non usarlo prima di averne confrontato l'impronta con la persona che lo ha fondato.
error-file-store-ambiguous-genesis = I file contengono l'inizio di più di un archivio. Chiedi l'impronta di quello giusto alla persona che lo ha fondato.
error-file-store-forked = Il registro degli accessi dell'archivio ha { $count } rami che si contraddicono. Chiedi alle persone che hanno modificato gli accessi per ultime quale ramo è quello giusto e continua su quello.
error-file-store-pin-gone = La voce { $seq } del registro degli accessi era presente quando questo dispositivo ha aperto l'archivio l'ultima volta e ora manca. O l'ha ritirata chi l'ha creata, o qualcuno ha riportato l'archivio a uno stato precedente. Chiedi prima di accettare l'archivio così com'è.
error-file-store-pinned-version-gone = Manca una versione dell'archivio che questo dispositivo aveva già visto. Qualcuno potrebbe aver riportato l'archivio a uno stato precedente: ripristina i file mancanti oppure accetta l'archivio così com'è dopo aver chiesto alle altre persone che lo usano.
error-file-store-withheld = Mancano voci precedenti alla voce { $seq } del registro degli accessi. Attendi che siano arrivati tutti i file. Se non basta, la persona che usa il dispositivo { $device } deve fornire i file mancanti.
error-file-store-newer-log = La voce { $seq } del registro degli accessi è stata scritta da una versione più recente di pasejo o segue una voce di questo tipo, quindi questa versione non può aprire l'archivio. Aggiorna pasejo.
error-file-store-keys-differ = Le chiavi dell'epoca { $epoch } non sono quelle indicate dal registro degli accessi. Chiedi a un amministratore dell'archivio di dare di nuovo le chiavi a questo dispositivo.
error-file-store-not-entitled = Questo dispositivo non ha più accesso all'archivio. Un amministratore dell'archivio può darglielo di nuovo.
error-file-store-read-only = { $reason ->
        [keyholder] Queste chiavi aprono l'archivio solo in lettura. Per modificarlo usa il dispositivo di una persona con accesso in scrittura.
        [names] Questo dispositivo può leggere i nomi nell'archivio, ma nessun valore. Usa un altro dispositivo per modificare l'archivio.
        [paper] Una chiave cartacea non modifica un archivio. Usa un altro dispositivo.
       *[role] Puoi leggere questo archivio ma non modificarlo. Un amministratore dell'archivio può darti l'accesso in scrittura.
    }
error-file-store-foreign-branch = Qualcun altro ha modificato gli accessi all'archivio nello stesso momento e le due modifiche si contraddicono. L'archivio si può leggere, ma nessuno dovrebbe scriverci finché una delle due modifiche non viene ritirata.
error-file-store-files-missing = Alcuni file dell'archivio non sono ancora arrivati. Attendi la fine della sincronizzazione e riprova.
error-file-store-rotation-due = Qualcuno che ha perso l'accesso all'archivio potrebbe averne ancora le chiavi, quindi non viene scritto nulla finché non sono sostituite. Possono farlo queste persone: { $people }.
error-file-store-rotation-due-no-admin = Qualcuno che ha perso l'accesso all'archivio potrebbe averne ancora le chiavi, e l'archivio non ha un amministratore che possa sostituirle. Queste persone possono nominarne uno: { $people }.
error-file-store-unseen-rotation = { $count ->
        [one] Un file dell'archivio appartiene
       *[other] { $count } file dell'archivio appartengono
    } a chiavi che questo dispositivo non ha, quindi non viene scritto nulla: qualcuno potrebbe aver perso l'accesso senza che questo dispositivo lo sappia, oppure due amministratori potrebbero aver sostituito le chiavi nello stesso momento. Attendi che siano arrivati tutti i file oppure chiedi a un amministratore dell'archivio di dare le chiavi a questo dispositivo.
error-file-store-newer-release = { $count ->
        [one] Una voce del registro dell'archivio è stata scritta da una versione più recente di pasejo o segue
       *[other] { $count } voci del registro dell'archivio sono state scritte da una versione più recente di pasejo o seguono
    } una voce di questo tipo, quindi non viene scritto nulla: questa versione non può sapere chi ha accesso all'archivio. Aggiorna pasejo.
error-file-store-only-waiting = Le persone che hanno scritto in questo archivio non hanno più il diritto di farlo e nessuno ha ancora ripreso le loro versioni. Scegli la versione da cui continuare.
error-file-store-not-waiting = La versione scelta non è in attesa di essere ripresa. Apri di nuovo l'archivio.
error-file-store-lookup-missing = Il valore di '{ $name }' non è ancora arrivato e scrivere ora farebbe perdere i suoi campi di ricerca. Attendi la fine della sincronizzazione e riprova.
error-file-store-object-missing = Il valore di '{ $name }' non è ancora arrivato. Attendi la fine della sincronizzazione e riprova.
error-file-store-open-again = Le chiavi dell'archivio sono state sostituite mentre era aperto. Apri di nuovo l'archivio.
error-file-store-unsafe = { $path } nell'archivio è un collegamento o un altro file speciale. pasejo non ne segue nessuno: scopri chi l'ha messo lì e rimuovilo.
error-file-store-too-many-files = L'archivio contiene più file di quanti pasejo ne legga. { $junk } di questi non possono mai contare e { $unproven } non sono attribuibili da questo dispositivo. Rimuovi i primi dopo averli esaminati e gli altri solo dopo aver chiesto a tutti quelli che usano l'archivio.
error-file-store-outgrown = L'archivio è cresciuto oltre ciò che questa versione di pasejo legge. Aggiorna pasejo.
error-file-store-too-many-wrappings = I file di chiavi per questo dispositivo non danno alcuna chiave utile e sono più di quanti pasejo ne provi in una volta. { $junk } di questi non possono mai darne e { $unproven } potrebbero essere di qualcuno i cui file sono ancora in arrivo. Rimuovi i primi dopo averli esaminati e gli altri solo se nessuno sa dire da dove vengono. Poi riprova.
error-file-store-too-large = { $part } arriverebbe a { $size } byte, e un archivio ne accetta lì al massimo { $limit }. Non è stato scritto nulla.
error-file-store-io = Impossibile leggere o scrivere il file { $path } dell'archivio: { $reason }
