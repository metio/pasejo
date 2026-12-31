```
$ pasejo store add --path store --name s
Archivio 's' aggiunto in '[CWD]/store'

$ pasejo identity add --file some-identity --store s
Identità con file '[CWD]/some-identity' aggiunta

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Destinatario per 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' aggiunto

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
Segreto generato in 'some-secret'
L'archivio 's' è cifrato per il destinatario classico 'me': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: L'archivio 's' è stato modificato in modi che non provengono da questo dispositivo, quindi pasejo non lo legge né lo scrive:
  è tornato dalla generazione 2 alla 1
Se ti fidi della modifica, esegui 'pasejo store ack --store s'. Altrimenti ripristina il file dell'archivio dalla sua cronologia, per esempio con 'git revert'.

$ pasejo store ack
? 1
L'archivio 's' è cambiato dall'ultima volta che questo dispositivo l'ha visto:
  è tornato dalla generazione 2 alla 1
Error: Senza terminale, passa --yes per fidarti dell'archivio 's'

$ pasejo store ack --yes
L'archivio 's' è cambiato dall'ultima volta che questo dispositivo l'ha visto:
  è tornato dalla generazione 2 alla 1
L'archivio 's' è considerato affidabile come mostrato

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
Archivio 't' aggiunto in '[CWD]/other'
Il file dell'archivio esiste già: conferma i suoi destinatari con 'pasejo store ack --store t' prima di usarlo

$ pasejo identity add --file some-identity --store t
Identità con file '[CWD]/some-identity' aggiunta

$ pasejo secret list --store t
? 1
Error: L'archivio 't' è stato aggiunto da un file esistente e nessuno ha ancora confermato i suoi destinatari su questo dispositivo. Esegui 'pasejo store ack --store t' per controllarli.

$ pasejo store ack --store t --yes
L'archivio 't' è cifrato per:
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
L'archivio 't' è considerato affidabile come mostrato

```
