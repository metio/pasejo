# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## Destinataires

recipient-added = Destinataire pour '{ $public_key }' ajouté
recipient-removed = Destinataire pour '{ $public_key }' supprimé
recipient-does-not-exist-ignored = Le destinataire pour '{ $public_key }' n'existe pas dans le coffre – ignoré
recipient-unsupported-key-skipped = Clé { $provider } de type '{ $key_type }' de l'utilisateur '{ $username }' ignorée : age ne peut pas chiffrer pour elle

## Secrets

secret-added = Secret ajouté à '{ $secret_path }'
secret-edited = Secret modifié à '{ $secret_path }'
secret-unchanged = Le secret à '{ $secret_path }' n'a pas été modifié
secret-generated = Secret généré à '{ $secret_path }'
secret-copied = Secret copié de '{ $source_path }' vers '{ $target_path }'
secret-moved = Secret déplacé de '{ $source_path }' vers '{ $target_path }'
secret-removed = Secret supprimé à '{ $secret_path }'
secret-show-as-qrcode = Affichage du secret à '{ $secret_path }' en code QR
secret-show-as-text = Affichage du secret à '{ $secret_path }' en texte
secret-copy-into-clipboard = Secret '{ $secret_path }' copié dans le presse-papiers — sera effacé dans { $duration } (Ctrl-C pour effacer maintenant)

## Mots de passe à usage unique

one-time-password-added = Mot de passe à usage unique ajouté à '{ $password_path }'
one-time-password-copied = Mot de passe à usage unique copié de '{ $source_path }' vers '{ $target_path }'
one-time-password-moved = Mot de passe à usage unique déplacé de '{ $source_path }' vers '{ $target_path }'
one-time-password-removed = Mot de passe à usage unique supprimé à '{ $password_path }'
one-time-password-show = Affichage du mot de passe à usage unique à '{ $password_path }'
one-time-password-copy-into-clipboard = Mot de passe à usage unique '{ $password_path }' copié dans le presse-papiers — sera effacé dans { $duration } (Ctrl-C pour effacer maintenant)

## Identités

identity-added = Identité avec le fichier '{ $identity_file }' ajoutée
identity-removed = Identité avec le fichier '{ $identity_file }' supprimée
no-identities-exist-yet = Aucune identité dans le coffre '{ $store_name }' pour le moment. Veuillez en ajouter une avec 'pasejo identity add ...'.

## Coffres

store-add-success = Coffre '{ $store_name }' ajouté à '{ $store_path }'
store-set-default = Le coffre '{ $store_name }' est maintenant le coffre par défaut
store-remove-success = Coffre '{ $store_name }' supprimé
store-remove-success-with-data = Magasin '{ $store_name }' supprimé et son fichier de données chiffré effacé

## Exécution des hooks

execute-pull-hooks = Exécution des hooks pull pour le coffre '{ $store_name }'
execute-push-hooks = Exécution des hooks push pour le coffre '{ $store_name }'
hook-run-nothing-selected = Rien à exécuter : utilisez --pull et/ou --push pour choisir les hooks à exécuter.
export-plaintext-warning = Avertissement : l'export contient tous les secrets en clair.
store-has-classic-recipients = Le coffre '{ $store_name }' est chiffré pour le destinataire classique '{ $recipient }' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.
export-hotp-omitted = Avertissement : Bitwarden ne peut pas stocker de mots de passe à usage unique HOTP, ceux-ci ne font donc pas partie de l'export : { $names }
export-orphaned-otp-omitted = Avertissement : ces mots de passe à usage unique n'ont pas de secret du même nom et ne font pas partie de l'export : { $names }
export-written-to-file = Export écrit dans '{ $path }'
export-google-csv-no-password-omitted = Avertissement : ces secrets n'ont pas de mot de passe et ne font pas partie de l'export : { $names }
export-google-csv-no-url = Avertissement : ces secrets n'ont pas d'URL, et le Gestionnaire de mots de passe de Google ignore ces lignes lors de l'importation du fichier : { $names }
export-google-csv-otp-omitted = Avertissement : le Gestionnaire de mots de passe de Google ne peut pas stocker de mots de passe à usage unique, ceux-ci ne font donc pas partie de l'export : { $names }
import-finished = Secrets importés : { $count }
import-skipped-existing = Ces secrets existent déjà et ont été conservés : { $names }
import-bitwarden-not-logins = Avertissement : ces éléments ne sont pas des identifiants et ont été ignorés : { $names }
import-bitwarden-no-password = Avertissement : ces identifiants n'ont pas de mot de passe et ont été ignorés : { $names }
import-store-nested-recipients = Avertissement : ces répertoires ont leurs propres destinataires, qui n'ont pas été repris ; tout destinataire du magasin peut désormais lire leurs secrets : { $directories }
import-store-recipients-not-carried = Avertissement : le magasin se trouve sur un serveur pasejo, les destinataires de '{ $path }' n'ont donc pas été repris.

## Conflits de fusion

merge-conflict-recipient-names = Conflit de fusion pour le destinataire avec la clé publique '{ $public_key }' : les noms '{ $first_name }' et '{ $second_name }' diffèrent
merge-conflict-recipient-removed-and-renamed = Conflit de fusion pour le destinataire avec la clé publique '{ $public_key }' : le destinataire a été supprimé dans une version et renommé en '{ $new_name }' dans l'autre
merge-conflict-values = Conflit de fusion pour { $value_type } à '{ $secret_path }' : les valeurs diffèrent entre les deux versions
merge-conflict-removed-and-modified = Conflit de fusion pour { $value_type } à '{ $secret_path }' : { $value_type } a été supprimé dans une version et modifié dans l'autre

## Sortie de liste (stdout)

list-global-identity = global : { $identity_file }
list-store-identity = coffre : { $identity_file }
list-store-identity-also-global = coffre : { $identity_file } (également enregistrée globalement)
list-global-pull-hook = pull global : { $command }
list-global-push-hook = push global : { $command }
list-store-pull-hook = pull coffre : { $command }
list-store-push-hook = push coffre : { $command }
list-store = { $is_default ->
    [true] { $store_name } : { $store_path } (par défaut)
   *[false] { $store_name } : { $store_path }
  }
password-strength = { $secret_path } : { $score }/100
secret-search-match =
    { $key } :
    { $value }

## Presse-papiers

clipboard-read-for-compare-failed = Échec de la lecture du presse-papiers pour comparaison : { $error }
clipboard-ctrlc-handler-install-failed = Échec de l'installation du gestionnaire Ctrl-C : { $error }. Le presse-papiers ne sera effacé qu'après le délai configuré.
clipboard-clear-failed = Échec de l'effacement du presse-papiers : { $error }
clipboard-manual-clear-required = Le presse-papiers n'a pas pu être effacé automatiquement — veuillez l'effacer manuellement maintenant.
clipboard-notification-dispatch-failed = Échec de l'affichage de la notification d'effacement du presse-papiers : { $error }
clipboard-drop-clear-failed = Échec de l'effacement du presse-papiers pendant le nettoyage : { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] Presse-papiers effacé (annulé)
   *[false] Presse-papiers effacé
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] Presse-papiers inchangé (vous avez copié autre chose) (annulé)
   *[false] Presse-papiers inchangé (vous avez copié autre chose)
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] Presse-papiers effacé (contenu non vérifiable) (annulé)
   *[false] Presse-papiers effacé (contenu non vérifiable)
  }
clipboard-notification-failed = { $cancelled ->
    [true] Échec de l'effacement du presse-papiers ! Veuillez l'effacer manuellement. (annulé)
   *[false] Échec de l'effacement du presse-papiers ! Veuillez l'effacer manuellement.
  }

## Invites

prompt-enter-secret = Saisir le secret pour { $secret_path } :
prompt-could-not-read-secret = Impossible de lire le secret pour { $secret_path }
error-editor-launch-failed = Impossible de démarrer l'éditeur '{ $editor }'
error-editor-exited-unsuccessfully = L'éditeur '{ $editor }' ne s'est pas terminé correctement, le secret n'a donc pas été modifié
error-editor-file-not-utf8 = Le secret modifié n'est pas en UTF-8 valide
error-editor-file-create-failed = Impossible de créer un fichier temporaire pour l'éditeur dans '{ $path }'
editor-file-in-temp-dir = Ni $XDG_RUNTIME_DIR ni /dev/shm n'est disponible, le secret est donc écrit dans un fichier dans '{ $path }' pendant que l'éditeur est ouvert. Ce répertoire peut être stocké sur disque.
editor-file-cleanup-failed = Impossible d'écraser et de supprimer le fichier temporaire de l'éditeur '{ $path }' : { $error }
error-editor-exited-with-status = L'éditeur '{ $editor }' s'est terminé avec le statut { $code }, le secret n'a donc pas été modifié
error-editor-killed-by-signal = L'éditeur '{ $editor }' a été arrêté par le signal { $signal }, le secret n'a donc pas été modifié
error-editor-interrupted = pasejo a été interrompu pendant que l'éditeur '{ $editor }' était ouvert, le secret n'a donc pas été modifié
error-editor-file-missing = L'éditeur a supprimé le fichier contenant le secret, le secret n'a donc pas été modifié
error-editor-file-replaced = L'éditeur a remplacé le fichier contenant le secret par quelque chose qui n'est pas un fichier ordinaire, le secret n'a donc pas été modifié
error-editor-file-read-failed = Impossible de lire le secret modifié depuis '{ $path }'
error-editor-secret-empty = Le secret modifié est vide, rien n'a donc été enregistré. Utilisez 'pasejo secret remove' pour supprimer un secret.
editor-ctrlc-handler-install-failed = Échec de l'installation du gestionnaire Ctrl-C : { $error }. Appuyer sur Ctrl-C pendant que l'éditeur est ouvert arrête pasejo sans supprimer le fichier temporaire.
prompt-overwrite-secret = Écraser le secret existant ?
prompt-remove-secret = Supprimer le secret existant ?
prompt-overwrite-one-time-password = Écraser le mot de passe à usage unique existant ?
prompt-remove-one-time-password = Supprimer le mot de passe à usage unique existant ?

## Messages d'erreur

error-cannot-get-user-confirmation = Impossible d'obtenir la confirmation de l'utilisateur
error-no-confirmation-from-non-terminal = Impossible d'obtenir la confirmation depuis une entrée non terminale. Utilisez --force pour ignorer la confirmation.
error-could-not-load-configuration = Impossible de charger la configuration
error-store-does-not-exist = Le coffre nommé '{ $store_name }' n'existe pas dans la configuration
error-invalid-line-number = '{ $input }' n'est pas un numéro de ligne valide
error-line-number-must-not-be-zero = Le numéro de ligne ne doit pas être 0. Utilisez 1 pour la première ligne, -1 pour la dernière
error-invalid-count = '{ $input }' n'est pas un compte valide
error-count-must-not-be-zero = Le compte ne doit pas être 0. Utilisez 1 pour ignorer la première ligne
error-file-does-not-exist = Le fichier '{ $input }' n'existe pas
error-secret-already-exists = Un secret existe déjà à { $secret_path }. Utilisez --force pour l'écraser.
error-secret-already-exists-overwrite-or-inplace = Un secret existe déjà à { $secret_path }. Utilisez --force pour l'écraser entièrement ou --inplace pour modifier sa première ligne sur place.
error-password-length-zero = La longueur du mot de passe ne doit pas être 0
error-password-length-too-short = La longueur du mot de passe est trop courte pour les types de caractères requis
error-password-no-character-kinds = Au moins un type de caractère doit être activé
error-password-generation-failed = Impossible de générer un mot de passe : { $reason }
error-no-secret-found = Aucun secret trouvé à '{ $secret_path }'
error-not-allowed-to-remove-secret = Suppression du secret à { $secret_path } interdite. Utilisez --force pour l'écraser.
error-secret-does-not-exist-for-edit = Le secret à { $secret_path } n'existe pas. Utilisez 'pasejo secret add' pour le créer.
error-one-time-password-already-exists = Un mot de passe à usage unique existe déjà à { $password_path }. Utilisez --force pour l'écraser.
error-not-allowed-to-remove-one-time-password = Suppression du mot de passe à usage unique à { $password_path } interdite. Utilisez --force pour l'écraser.
error-no-one-time-password-found = Aucun mot de passe à usage unique trouvé à '{ $password_path }'
error-invalid-one-time-password-secret = Le secret du mot de passe à usage unique doit être une chaîne base32 non vide (lettres A-Z et chiffres 2-7)
error-invalid-otpauth-url = L'URL otpauth ne décrit pas un mot de passe à usage unique valide
error-hotp-counter-exhausted = Le compteur HOTP a atteint sa valeur maximale et ne peut plus avancer
error-no-store-in-configuration = Aucun coffre trouvé dans la configuration. Exécutez d'abord 'pasejo store add ...' pour en ajouter un
error-unknown-store = Le magasin '{ $store_name }' n'existe pas dans la configuration. Exécutez 'pasejo store list' pour voir les magasins configurés.
error-decrypt-requires-yes-i-know = Déchiffrement refusé : cela affichera tous les secrets en clair sur stdout. Passez --yes-i-know pour confirmer.
error-no-store-or-global = Aucun coffre trouvé dans la configuration et aucune option --global spécifiée. Exécutez d'abord 'pasejo store add ...' pour en ajouter un
error-store-name-already-exists = Le nom du coffre existe déjà. Veuillez utiliser un autre nom.
error-store-path-is-directory = Impossible d'utiliser un répertoire comme chemin de coffre. Veuillez utiliser un chemin de fichier.
error-cannot-create-store-path = Impossible de créer le chemin du coffre. Veuillez vérifier le chemin et réessayer.
error-cannot-get-store-parent = Impossible d'obtenir le répertoire parent du chemin du coffre. Veuillez vérifier le chemin et réessayer.
error-cannot-identify-store = Impossible d'identifier le coffre. Définissez un coffre par défaut, utilisez --store pour spécifier un coffre, ou --global pour définir l'identité globalement.
error-identity-file-already-added = valeur invalide '{ $file }' pour '--file <FILE>' : le fichier a déjà été ajouté comme identité
error-identity-file-not-known = valeur invalide '{ $file }' pour '--file <FILE>' : le fichier ne correspond à aucune identité connue
error-identity-did-you-mean = Vouliez-vous dire '{ $stored }' ? Les chemins d'identité sont comparés à l'identique.
error-no-identity-files-to-decrypt = Aucun fichier d'identité à déchiffrer. Ajoutez au moins une identité pour terminer l'initialisation du coffre.
error-invalid-ssh-public-key-format = Format de clé publique SSH non valide
error-username-empty = Le nom d'utilisateur ne doit pas être vide
error-username-contains-dotdot = Nom d'utilisateur non valide '{ $username }' : ne doit pas contenir '..'
error-username-invalid-character = Nom d'utilisateur non valide '{ $username }' : doit commencer par une lettre ou un chiffre ASCII et ne contenir que des lettres ASCII, chiffres, '-', '_' et '.'
error-no-public-key-found-in-file = Aucune clé publique trouvée dans '{ $filename }'
error-no-public-keys-for-user = L'utilisateur { $provider } '{ $username }' n'a aucune clé SSH publique à ajouter comme destinataire
error-no-public-key-source = Vous devez spécifier au moins une source pour une clé publique
error-no-qrcode-found = Aucun code QR trouvé dans '{ $qrcode }'
error-failed-to-decode-qrcode = Échec du décodage du code QR dans '{ $qrcode }'
error-qr-sandbox-failed = Impossible d'exécuter le décodeur de code QR dans le bac à sable
error-qr-sandbox-child-signal = Le décodeur de code QR a été terminé par le signal { $signal }
error-qr-sandbox-not-enforced = Le bac à sable du décodeur de code QR n'a pas pu être appliqué ; le noyau en cours d'exécution ne prend pas en charge Landlock
error-cannot-determine-store-name = Impossible de déterminer le nom du coffre
error-cannot-parse-hook-command = Impossible d'analyser la commande : { $command }
error-empty-hook-command = Commande de hook vide : { $command }
error-failed-to-run-hook = Échec de l'exécution du hook { $command }
error-hook-failed-no-detail = le hook { $command } a échoué (sortie { $exit })
error-hook-failed-with-detail = le hook { $command } a échoué (sortie { $exit }) : { $detail }
error-cannot-determine-store-parent-path = Impossible de déterminer le parent du chemin du coffre { $path }
error-store-path-not-utf8 = Impossible de substituer %p dans le jeton { $token } : le chemin du coffre { $path } n'est pas UTF-8 valide
error-merge-conflict-recipients = Conflit de fusion détecté dans les destinataires. Veuillez le résoudre manuellement.
error-merge-conflict = Conflit de fusion détecté dans les { $value_type }s. Veuillez le résoudre manuellement.
error-recipient-not-found-in-store = Destinataire introuvable dans le coffre
error-cannot-remove-last-recipient = Impossible de supprimer le dernier destinataire du magasin. Veuillez ajouter un nouveau destinataire avant de supprimer celui-ci.
error-recipients-mix-post-quantum-and-classic = Le destinataire post-quantique '{ $post_quantum }' ne peut pas être combiné avec le destinataire classique '{ $classic }' : quiconque casse la clé du destinataire classique pourrait déchiffrer le coffre. Remplacez tous les destinataires en une fois avec 'pasejo recipient add --replace ...'.
error-replacement-locks-identities-out = Aucune identité du coffre ne peut déchiffrer le coffre chiffré pour les nouveaux destinataires, le coffre n'a donc pas été modifié. Ajoutez d'abord l'identité de l'un des nouveaux destinataires avec 'pasejo identity add ...'.
error-classic-recipient-needs-allow-classic = Le destinataire '{ $recipient }' est classique : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Utilisez un destinataire post-quantique (age1pq1..., age1tagpq1...) ou acceptez un coffre classique avec '--allow-classic'.
error-cannot-decrypt-common-ancestor-store = Impossible de déchiffrer le coffre de l'ancêtre commun
error-cannot-decrypt-current-version-store = Impossible de déchiffrer le coffre de la version actuelle
error-cannot-decrypt-other-version-store = Impossible de déchiffrer le coffre de l'autre version
error-cannot-read-file = Impossible de lire le fichier à '{ $path }'
error-import-csv-unreadable = Le fichier n'est pas un fichier CSV lisible.
error-import-csv-missing-column = Le fichier n'a pas de colonne { $column }.
error-import-csv-duplicate-column = Le fichier a plus d'une colonne { $column }.
error-import-csv-missing-password = Ces lignes n'ont pas de mot de passe (lignes { $lines }). Rien n'a été importé.
error-import-csv-line-break = Ces lignes contiennent un saut de ligne dans le nom, l'URL, le nom d'utilisateur ou le mot de passe (lignes { $lines }). Rien n'a été importé.
error-import-csv-missing-name = Ces lignes n'ont ni nom ni URL avec un hôte (lignes { $lines }). Rien n'a été importé.
error-import-secrets-exist = Ces secrets existent déjà : { $names }. Utilisez --force pour les écraser ou --skip-existing pour les conserver. Rien n'a été importé.
error-import-bitwarden-unreadable = Le fichier n'est pas un export JSON Bitwarden lisible.
error-import-bitwarden-encrypted = Le fichier est un export Bitwarden chiffré. Exportez de nouveau le coffre au format JSON non chiffré.
error-import-missing-password = Ces entrées n'ont pas de mot de passe : { $entries }. Rien n'a été importé.
error-import-line-break = Ces entrées contiennent un saut de ligne dans le nom, l'URL, le nom d'utilisateur, le mot de passe ou le mot de passe à usage unique : { $entries }. Rien n'a été importé.
error-import-missing-name = Ces entrées n'ont ni nom ni URL avec un hôte : { $entries }. Rien n'a été importé.
error-import-invalid-otp = Ces secrets ont un mot de passe à usage unique qui n'est pas une URL otpauth valide : { $names }. Rien n'a été importé.
error-import-store-empty = '{ $path }' ne contient aucun fichier { $extension }. Rien n'a été importé.
error-import-store-cannot-decrypt = Impossible de déchiffrer '{ $path }'. Rien n'a été importé.
error-import-store-not-text = Le contenu déchiffré de '{ $path }' n'est pas du texte UTF-8. Rien n'a été importé.
error-import-gpg-not-started = Impossible d'exécuter '{ $program }'. Installez GnuPG ou indiquez son programme avec --gpg. Rien n'a été importé.
error-import-gpg-failed = gpg n'a pas pu déchiffrer '{ $path }' (code de sortie { $code }). Rien n'a été importé.
error-downloading-public-key-failed = Échec du téléchargement de la clé publique depuis { $provider }
error-download-user-not-found = { $provider } n'a aucun utilisateur '{ $username }'
error-download-rate-limited = { $provider } a limité la requête ; patientez un instant et réessayez
error-download-server-error = { $provider } a renvoyé une erreur (HTTP { $status })
error-download-timeout = Délai dépassé lors du téléchargement de la clé publique depuis { $provider } ; vérifiez votre connexion ou augmentez key-download-timeout-seconds
error-cannot-determine-parent-directory = Impossible de déterminer le répertoire parent de { $path }
error-failed-to-create-directory = Échec de la création du répertoire { $path }
error-failed-to-write-file = Échec de l'écriture de { $path }
error-failed-to-fsync-file = Échec de fsync sur { $path }
error-failed-to-rename-file = Échec du renommage de { $from } en { $to }
error-failed-to-create-file = Échec de la création de { $path }
error-could-not-resolve-config-path = Impossible de résoudre le chemin absolu de la configuration
error-could-not-determine-config-path = Impossible de déterminer le chemin de configuration
error-could-not-resolve-store-path = Impossible de résoudre le chemin absolu du coffre
error-could-not-create-config-dir = Impossible de créer le répertoire de configuration
error-could-not-migrate-legacy-config = Impossible de migrer le fichier de configuration hérité
error-could-not-move-file = Impossible de déplacer le fichier
error-could-not-copy-file = Impossible de copier le fichier
error-could-not-remove-source-after-copy = Impossible de supprimer le fichier source après la copie
error-could-not-read-configuration = Impossible de lire la configuration
error-could-not-serialize-migrated-config = Impossible de sérialiser la configuration migrée
error-could-not-store-configuration = Impossible d'enregistrer la configuration
error-could-not-load-migrated-config = Impossible de charger la configuration migrée
error-could-not-serialize-configuration = Impossible de sérialiser la configuration
error-config-not-valid-toml = Le fichier de configuration à { $path } n'est pas un TOML valide
error-config-invalid-integer = Valeur '{ $value }' invalide pour l'option '{ $option }' : un entier non négatif est attendu
error-config-invalid-boolean = Valeur '{ $value }' invalide pour l'option '{ $option }' : attendu l'un de true, false, 1, 0, yes, no, y, n
error-could-not-open-store-for-lock = Impossible d'ouvrir le fichier du coffre pour le verrouillage : { $path }
error-could-not-acquire-store-lock = Impossible d'acquérir le verrou sur le fichier du coffre : { $path }
error-store-lock-wait-timed-out = Délai dépassé en attendant le verrou du fichier du coffre : { $path }
error-cannot-encrypt-store = Impossible de chiffrer le coffre
error-failed-to-run-command = Échec de l'exécution de la commande { $binary }
error-command-exited-with = La commande { $binary } s'est terminée avec { $exit }
error-no-field-found = Le secret '{ $secret_path }' n'a pas de champ '{ $field }'
error-no-line-found = Le secret '{ $secret_path }' n'a pas de ligne { $line }
error-value-unresolved = Impossible de résoudre la valeur de '{ $name }'
error-env-assignment-invalid = '{ $input }' n'est pas de la forme VARIABLE=SECRET
error-env-field-assignment-invalid = '{ $input }' n'est pas de la forme VARIABLE=SECRET=CHAMP
error-env-variable-name-invalid = '{ $variable }' n'est pas un nom de variable d'environnement valide. Utilisez des lettres, des chiffres et des tirets bas, sans commencer par un chiffre
error-env-variable-duplicate = La variable d'environnement { $variable } est affectée plus d'une fois
error-env-reference-line-and-field = La référence pour { $variable } définit à la fois 'line' et 'field'
error-resolve-input-invalid = Impossible de lire les références aux secrets depuis l'entrée standard
exec-value-too-short-to-redact = La valeur de { $variable } fait moins de { $length } caractères et n'est pas masquée
exec-value-short-may-match-other-output = La valeur de { $variable } fait moins de { $length } caractères ; elle peut donc correspondre à une autre sortie et y être remplacée
error-browser-host-requires-pipe = L'hôte du navigateur nécessite une entrée standard redirigée depuis l'extension du navigateur connectée. Exécutez cette commande via le manifeste de messagerie native de votre navigateur, et non directement depuis un terminal.
error-browser-store-file-missing = Le fichier du coffre n'existe pas : { $path }
error-browser-identity-passphrase-protected = L'hôte du navigateur ne peut pas demander la phrase de passe d'une identité chiffrée. Utilisez une identité non chiffrée ou gérée par un plugin pour ce coffre.
prompt-browser-host-pinentry = PIN ou phrase de passe
prompt-passkey-verify-sign-in = se connecter à { $rp_id } avec la clé d'accès « { $name } »
prompt-passkey-verify-create = créer une clé d'accès pour { $rp_id }
error-browser-message-too-large = Le message de { $length } octets dépasse la limite de messagerie native de { $limit } octets
error-browser-response-too-large = La réponse de { $length } octets dépasse la limite de messagerie native de { $limit } octets
error-browser-install-manifest-no-browser = Spécifiez au moins un --browser pour lequel installer le manifeste de messagerie native.
error-browser-install-manifest-needs-extension-id = Le navigateur '{ $browser }' nécessite --extension-id car les identifiants d'extension des navigateurs de la famille Chromium sont dérivés de la clé publique de l'extension décompressée.
error-browser-install-manifest-extension-id-multiple-browsers = --extension-id ne peut pas être combiné avec plusieurs --browser, car chaque navigateur nécessite son propre identifiant d'extension. Exécutez la commande une fois par navigateur.
error-browser-install-manifest-unsupported-os = L'installation des manifestes de messagerie native n'est pas prise en charge sur '{ $os }'.
error-browser-install-manifest-registry-failed = Impossible d'écrire la clé de registre de native-messaging '{ $key }'
error-browser-install-manifest-no-home-dir = Impossible de déterminer le répertoire personnel de l'utilisateur.
error-browser-install-manifest-no-data-dir = Impossible de déterminer le répertoire de données de l'utilisateur.
error-browser-install-manifest-no-current-exe = Impossible de déterminer le chemin du binaire pasejo en cours d'exécution.
browser-install-manifest-written = Manifeste de messagerie native pour '{ $browser }' écrit dans '{ $path }'
browser-install-manifest-print-wrapper-note = Remarque : le manifeste affiché référence le script wrapper situé à '{ $path }', que cette commande n'a pas installé. Utilisez --binary pour référencer un exécutable existant à la place.
error-browser-install-manifest-invalid-env = L'entrée --env '{ $entry }' n'est pas au format KEY=VALUE.
error-browser-install-manifest-invalid-env-name = Le nom --env '{ $name }' n'est pas un nom de variable d'environnement POSIX valide (doit commencer par une lettre ou un trait de soulignement et ne contenir que des lettres, chiffres et traits de soulignement).
error-browser-install-manifest-invalid-env-value-windows = La valeur --env de '{ $name }' ne peut pas être écrite dans le wrapper Windows : elle contient un guillemet double ou un saut de ligne.
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }' n'est pas un nom d'hôte de messagerie native valide pour { $browser } : il doit être composé de parties séparées par des points, faites de lettres, chiffres et traits de soulignement, en minuscules pour tout navigateur sauf firefox.
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }' n'est pas un identifiant d'extension valide : il ne peut contenir que des lettres ASCII, des chiffres, '@', '.', '_', '-' et des accolades.
error-provider-requires-pipe = pasejo provider communique avec secretspec par l'entrée et la sortie standard, et c'est secretspec qui le lance. Exécutez une fois 'pasejo provider register', puis sélectionnez pasejo dans secretspec avec une URI de fournisseur pasejo://.
error-provider-session-failed = La session du fournisseur secretspec a échoué.
error-provider-register-invalid-scheme = '{ $scheme }' n'est pas un schéma de fournisseur secretspec valide : il doit commencer par une lettre minuscule et ne contenir que des lettres minuscules, des chiffres et '-'.
error-provider-register-no-directory = Impossible de déterminer le répertoire dans lequel secretspec lit les enregistrements de fournisseurs.
error-provider-register-write-failed = Impossible d'écrire l'enregistrement de fournisseur secretspec { $path }
provider-register-writable-directory = secretspec refuse cet enregistrement tant que { $path } est accessible en écriture au groupe ou aux autres ; 'chmod go-w "{ $path }"' corrige cela.
provider-register-foreign-directory = secretspec refuse cet enregistrement tant que { $path } appartient à un autre utilisateur que vous et root.
provider-register-writable-executable = secretspec refuse de lancer { $path } tant que ce fichier est accessible en écriture au groupe ou aux autres ; 'chmod go-w "{ $path }"' corrige cela.
provider-registered = pasejo est enregistré auprès de secretspec pour les URI de fournisseur { $scheme }:// dans { $path }
error-identity-passphrase-needs-terminal = Toutes les identités de ce magasin sont protégées par une phrase secrète, et rien ici ne peut la demander. Utilisez une identité non chiffrée ou fournie par un plugin pour ce magasin.
error-identity-passphrase-needs-pinentry = Toutes les identités de ce magasin sont protégées par une phrase secrète. Sans terminal sur stderr, pasejo la demande via pinentry, et aucun pinentry n'a été trouvé. Installez pinentry, définissez PINENTRY_PROGRAM ou exécutez la commande dans un terminal.
error-browser-release-log-lock = Impossible de verrouiller le journal des transmissions au navigateur : { $path }
error-browser-release-log-no-data-dir = Impossible de déterminer le répertoire de données du journal des transmissions au navigateur.
error-browser-release-log-failed = La transmission n'a pas pu être consignée dans le journal des transmissions au navigateur ; les identifiants n'ont donc pas été envoyés.
error-browser-caller-not-allowed = L'extension de navigateur '{ $caller }' n'est pas autorisée à utiliser cet hôte pasejo. Exécutez `pasejo browser install-manifest` pour cette extension ou ajoutez-la avec --allowed-caller.
error-browser-caller-unnamed = Le navigateur n'a pas indiqué quelle extension a démarré cet hôte pasejo ; elle ne peut donc pas être vérifiée avec --allowed-caller.
browser-log-empty = Aucun identifiant n'a encore été transmis à un navigateur.
browser-log-unreadable-lines = Lignes illisibles ignorées dans le journal des transmissions au navigateur : { $count }
browser-log-header-time = Heure
browser-log-header-domain = Domaine
browser-log-header-store = Coffre
browser-log-header-secret = Secret
browser-log-header-caller = Appelant
browser-log-header-kind = Type
browser-log-kind-password = mot de passe
browser-log-kind-passkey = clé d'accès
browser-log-kind-passkey-prf = clé d'accès (PRF)

## Remote stores
error-invalid-date = '{ $value }' n'est pas une date au format AAAA-MM-JJ.
error-invalid-webhook-url = '{ $value }' n'est pas une URL http ou https.
error-remote-actions-failed = Certaines actions en attente ont échoué.
error-remote-bad-request = Le serveur n'a pas accepté la requête.
error-remote-checkpoint-key-changed = La clé de checkpoint de { $url } diffère de celle enregistrée lors de la première connexion. Le serveur a peut-être été remplacé ; consultez ses opérateurs avant de vous reconnecter.
error-remote-concurrent-change = Quelqu'un d'autre a modifié '{ $name }' au même moment. Relancez la commande pour appliquer votre modification à la nouvelle version.
error-remote-conflict = Le serveur détient une version plus récente. Relancez la commande.
error-remote-attestation-file = { $reason ->
        [unreadable] { $file } ne contient aucun certificat PEM.
        [length] { $file } doit contenir exactement deux certificats : l'attestation de l'emplacement de la YubiKey, puis le certificat propre à la YubiKey de l'emplacement f9.
        [foreign] L'attestation de { $file } concerne une autre clé que le destinataire { $recipient }.
       *[invalid] L'attestation de { $file } ne se vérifie pas avec les ancres PIV de Yubico.
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient } n'est pas un destinataire age-plugin-yubikey, aucune YubiKey ne peut donc l'attester.
        [unsupported] Ce pasejo a été compilé sans prise en charge des YubiKey. Enregistrez l'attestation avec ykman et passez-la avec --attestation.
        [no-yubikey] Aucune YubiKey n'a pu être jointe par PC/SC pour attester { $recipient }.
        [no-slot] Aucune YubiKey connectée ne détient la clé de { $recipient }.
        [refused] La YubiKey qui détient { $recipient } n'a pas attesté son emplacement.
        [foreign] La YubiKey a attesté une autre clé que celle du destinataire { $recipient }.
       *[invalid] L'attestation de { $recipient } par la YubiKey ne se vérifie pas avec les ancres PIV de Yubico.
    }
error-remote-device-attestation = { $device } ne satisfait pas l'attestation exigée par l'organisation : { $reason ->
        [missing] il ne présente aucune attestation de ses clés.
        [invalid] son attestation ne se vérifie pas.
        [foreign] son attestation désigne d'autres clés que les siennes.
        [unbound] son attestation ne lie pas la moitié ML-KEM de sa clé X-Wing.
        [software] son attestation ne place pas ses clés dans du matériel sécurisé.
       *[boot] il n'a pas démarré un système d'exploitation accepté par l'organisation.
    }
error-remote-device-user-not-member = { $email } n'est pas membre de l'organisation. Ajoutez cette personne d'abord avec 'pasejo org role { $email } member'.
error-remote-approval-no-match = Aucun appareil en attente n'a ce code d'approbation ou cette empreinte.
error-remote-fingerprint-mismatch = L'empreinte ne correspond pas. Le serveur indique { $expected }.
error-remote-fingerprint-not-confirmed = L'empreinte n'a pas été confirmée.
error-remote-fingerprint-required = Comparez l'empreinte { $expected } par un autre canal, puis passez-la avec --fingerprint.
error-remote-forbidden = Le serveur a refusé : vous n'avez pas l'autorisation nécessaire.
error-remote-invalid-id = '{ $value }' n'est pas un identifiant valide.
error-remote-invalid-recipient = '{ $recipient }' n'est pas un destinataire age vers lequel le serveur peut chiffrer.
error-remote-login-denied = La connexion a été refusée dans le navigateur.
error-remote-login-expired = La connexion n'a pas été approuvée à temps. Relancez 'pasejo server login'.
error-remote-needs-second-admin = Cette modification nécessite la signature d'un second administrateur.
error-remote-no-data-dir = Aucun répertoire de données local n'existe pour conserver les clés de cet appareil. Définissez PASEJO_DATA_DIR.
error-remote-no-org = Aucune organisation n'est enregistrée. Lancez 'pasejo org create' ou 'pasejo org join'.
error-remote-no-recovery-recipient = L'organisation { $org } n'a pas de destinataire de récupération.
error-remote-no-server = Aucun serveur n'est enregistré. Lancez 'pasejo server login URL'.
error-remote-no-session = Cet appareil n'est pas connecté.
error-remote-not-found = Le serveur ne connaît pas ce qui a été demandé.
error-remote-outdated = Cette organisation utilise une version de pasejo plus récente que celle-ci. Mettez pasejo à jour pour travailler avec elle.
error-remote-server-outdated = Ce serveur est trop ancien pour enregistrer en sécurité les nouvelles clés d'un coffre ; rien n'a été modifié. Son exploitant doit d'abord mettre à jour pasejo-server.
error-remote-rotating-device = Cet appareil ne pourrait pas ouvrir les clés qu'il créerait ; rien n'a été modifié. Donnez-lui une autre clé avec 'pasejo server keys', ou utilisez l'appareil d'un autre administrateur du coffre.
error-remote-recovery-recipient = Les clés du coffre ne peuvent pas être chiffrées pour le destinataire de récupération de l'organisation ; rien n'a été modifié. Exécutez ceci là où son plugin age est installé, ou remplacez-le avec 'pasejo org recovery set'.
error-remote-policy = La politique { $policy } de l'organisation l'interdit.
error-remote-plan-limit = Le forfait de l'organisation n'en permet pas davantage. Un administrateur peut changer de forfait.
error-remote-plan-lapsed = L'abonnement de l'organisation a expiré. Elle est en lecture seule, sauf pour retirer et révoquer des accès et modifier des entrées existantes une à une, jusqu'à un nouveau paiement.
error-remote-plan-lapsed-limit = L'abonnement de l'organisation a expiré et les modifications d'entrées existantes du jour sont épuisées. D'autres seront possibles demain, ou dès un nouveau paiement.
error-remote-plan-disabled = L'organisation est désactivée car son abonnement a expiré. Tant qu'il n'est pas de nouveau payé, ses administrateurs ne peuvent utiliser que 'pasejo org plan', 'pasejo org billing', 'pasejo org export' et 'pasejo org recover'.
error-remote-plan-not-reported = Le serveur à { $url } n'indique pas les forfaits des organisations.
error-remote-billing-no-portal = Le serveur à { $url } n'ouvre aucun portail client.
error-remote-billing-no-subscription = Aucun abonnement ne paie pour cette organisation.
error-remote-billing-unavailable = Le portail client n'a pas pu être ouvert. Réessayez plus tard.
remote-billing-overview = Portail client : { $url }
remote-billing-subscription = Abonnement : { $url }
remote-billing-payment-method = Changer le moyen de paiement : { $url }
remote-billing-cancel = Résilier l'abonnement : { $url }
remote-billing-notice = Ces liens ouvrent une session sans mot de passe sur le portail du prestataire de paiement et expirent bientôt. Ouvrez-en un maintenant et ne les partagez avec personne.
remote-plan-name = Forfait : { $plan }
remote-plan-none = Aucun forfait : le serveur n'impose aucune limite à cette organisation.
remote-plan-unknown = Le catalogue du serveur ne contient pas ce forfait ; rien ne peut être ajouté tant que l'opérateur du serveur ne l'a pas corrigé.
remote-plan-phase = État : { $phase ->
    [active] actif
    [past_due] paiement en retard. Un paiement de renouvellement a échoué ; rien n'est encore restreint.
    [lapsed] expiré depuis { $lapsed }. L'organisation est en lecture seule, sauf pour retirer et révoquer des accès et modifier des entrées existantes une à une. Sans paiement, elle sera désactivée à partir de { $disabled } et ses données pourront être supprimées à partir de { $deletable }.
   *[disabled] désactivé depuis { $disabled }, car l'abonnement a expiré à la date { $lapsed }. Seuls l'exportation des données et le paiement restent possibles. Les données peuvent être supprimées à partir de { $deletable }.
}
remote-plan-usage = { $what } : { $used } sur { $limit }
remote-plan-usage-unlimited = { $what } : { $used }, illimité
remote-plan-seats = Places
remote-plan-devices = Maximum d'appareils d'une même personne
remote-plan-stores = Coffres
remote-plan-storage = Espace de stockage
remote-plan-at-device-limit = À la limite d'appareils : { $users }
error-remote-invitation-other-org = L'invitation concerne l'organisation { $invited }, pas { $org }.
error-remote-not-logged-in = Cet appareil n'est pas connecté à { $url }. Lancez 'pasejo server login { $url }'.
error-remote-org-ambiguous = Plusieurs organisations correspondent à '{ $org }'. Passez l'identifiant de l'organisation.
error-remote-org-required = Plusieurs organisations sont enregistrées. Choisissez-en une avec --org.
error-remote-pending-device = Cet appareil attend l'approbation d'un administrateur ou d'un approbateur de l'organisation.
error-remote-rate-limited = Le serveur demande d'attendre avant de réessayer.
error-remote-recipient-required = Aucune identité globale ne fournit de destinataire age pour cet appareil. Passez-en un avec --recipient.
error-remote-rejected = Le journal des adhésions de l'organisation a refusé la modification.
error-remote-device-not-listed = Aucun administrateur n'a inscrit cet appareil dans la liste de son utilisateur machine. Un administrateur doit d'abord y inscrire son empreinte complète : { $digest }
error-remote-device-keys-refused = L'organisation { $org } refuse les nouvelles clés ; elles n'ont donc été changées dans aucune organisation.
error-remote-workload-role = Cet utilisateur est enregistré comme machine, et une machine enregistrée ne peut être que membre.
error-remote-server-ambiguous = Plusieurs serveurs sont enregistrés. Indiquez l'URL du serveur.
error-remote-server-failed = Le serveur n'a pas pu répondre à la requête.
error-remote-session-rejected = Le serveur n'accepte plus la session de cet appareil. Relancez 'pasejo server login'.
error-remote-signing-key-unreadable = La clé de signature de l'appareil à { $path } ne peut pas être lue.
error-remote-signing-key-outdated = La clé de signature de l'appareil à { $path } n'est pas une clé composite ML-DSA-87 et ECDSA P-384, que ce pasejo exige. Enregistrez à nouveau l'appareil : exécutez 'pasejo server logout --forget' puis 'pasejo server login'.
error-remote-checkpoint-key-outdated = La clé de checkpoint épinglée pour { $url } n'est pas une clé composite ML-DSA-87 et ECDSA P-384, que ce pasejo exige. Enregistrez à nouveau l'appareil : exécutez 'pasejo server logout --forget { $url }' puis 'pasejo server login { $url }'.
error-remote-device-keys-retired = L'organisation { $org } refuse d'inscrire cet appareil : sa clé de signature ou son identifiant appartient à un appareil que l'organisation connaît déjà, par exemple un appareil révoqué, et les clés révoquées ne reviennent jamais. Créez de nouvelles clés d'appareil : exécutez 'pasejo server logout --forget { $url }' puis 'pasejo server login { $url }', puis rejoignez à nouveau l'organisation.
error-remote-store-command-not-applicable = Le coffre '{ $store_name }' est distant ; les destinataires, hooks et fusions ne s'y appliquent pas.
error-remote-store-name-taken = Un coffre nommé '{ $name }' existe déjà.
error-remote-store-not-created = Le coffre n'a pas été créé et il n'en reste rien. Une fois la cause résolue, exécutez : { $command }
error-remote-store-deletion-proposed = Le coffre n'a pas été achevé. Ce qu'il en reste, { $store }, est inutilisable, et la proposition { $proposal } de le supprimer attend un second administrateur. Demandez-lui de la cosigner d'abord avec 'pasejo org cosign' : toute autre modification de l'organisation avant cela annule la proposition. Une fois la suppression cosignée et la cause résolue, exécutez : { $command }
error-remote-store-left-over = Le coffre n'a pas été achevé, et l'organisation contient peut-être encore ce qu'il en reste, { $store }. Il ne contient rien, une nouvelle tentative ne l'achève pas, et il compte comme un coffre du forfait de l'organisation. '{ $list }' l'affiche. Une fois la cause résolue, exécutez : { $command }
error-remote-store-not-registered = Le coffre a été créé mais n'a pas pu être enregistré ici. Une fois la cause résolue, exécutez : { $command }
error-remote-org-created-without-store = L'organisation { $org } a été créée et est enregistrée ici. N'exécutez pas de nouveau 'pasejo org create', ce qui créerait une seconde organisation.
error-remote-store-required = Le coffre '{ $store_name }' n'est pas un coffre distant.
error-remote-team-exists = Une équipe nommée '{ $name }' existe déjà.
error-remote-too-large = La requête est plus volumineuse que ce que le serveur accepte.
error-remote-unavailable = Il manque à cet appareil ce dont la requête a besoin.
error-remote-unknown-device = Aucun appareil de ce type : { $device }.
error-remote-unknown-org = Aucune organisation enregistrée ne correspond à '{ $org }'.
error-remote-unknown-proposal = Aucune proposition ouverte n'a l'identifiant { $proposal }.
error-remote-unknown-server = Aucun serveur n'est enregistré à { $url }. Lancez 'pasejo server login { $url }'.
error-remote-unknown-store = L'organisation n'a pas de coffre { $store }.
error-remote-unknown-team = L'organisation n'a pas d'équipe nommée '{ $name }'.
error-remote-store-delete-needs-force = La suppression du coffre '{ $name }' doit être confirmée ; passez --force lorsqu'aucun terminal n'est attaché.
error-remote-store-delete-not-confirmed = Le coffre '{ $name }' n'a pas été supprimé.
error-remote-unknown-user = Personne dans l'organisation n'utilise l'adresse e-mail { $email }.
error-remote-unreachable = Le serveur est injoignable.
error-remote-verification-failed = Ce que le serveur a renvoyé ne se vérifie pas. Ne faites pas confiance à ce serveur tant que ses opérateurs n'en ont pas expliqué la raison.
error-remote-workload-token-command-empty = La commande du jeton de charge de travail { $program } n'a affiché aucun jeton.
error-remote-workload-token-command-ended = La commande du jeton de charge de travail { $program } a été arrêtée par un signal.
error-remote-workload-token-command-failed = La commande du jeton de charge de travail { $program } a échoué avec le code de sortie { $code }.
error-remote-workload-token-command-malformed = La commande du jeton de charge de travail '{ $command }' ne nomme aucun programme, ou ses guillemets ne sont pas équilibrés.
error-remote-workload-token-command-not-text = La commande du jeton de charge de travail { $program } a affiché quelque chose qui n'est pas du texte.
error-remote-workload-token-command-timed-out = La commande du jeton de charge de travail { $program } ne s'est pas terminée en { $seconds } secondes.
error-remote-workload-token-command-unstartable = La commande du jeton de charge de travail { $program } ne peut pas être lancée.
error-remote-workload-token-sources-conflict = L'enregistrement de { $url } nomme à la fois un fichier et une commande de jeton de charge de travail ; supprimez l'un des deux.
error-remote-workload-token-unreadable = Le jeton de charge de travail à { $path } ne peut pas être lu.
error-remote-workload-source-required = La connexion à une seule organisation nécessite un jeton de charge de travail. Passez --workload-token ou --workload-token-command.
error-remote-workload-refused = Le serveur n'a pas accepté le jeton pour cette organisation et n'en donne pas la raison. Le jeton doit porter l'audience { $audience }
error-remote-workload-unbound = L'organisation ne lie aucune machine à cette charge de travail. Un administrateur la lie avec 'pasejo org workload bind'.
error-remote-workload-origin = { $url } ne nomme pas l'origine d'un serveur, comme le fait https://pasejo.example.
error-remote-workload-account = Cette machine se connecte à des organisations précises sur { $url }, et une telle session n'atteint pas le compte. La commande nécessite un autre appareil.
error-remote-workload-invitation = Une machine qui se connecte par son SPIFFE ID est déjà membre et n'utilise aucune invitation. Omettez --invitation.
error-remote-workload-org-unlisted = Cette machine ne se connecte pas à l'organisation { $org }. Lancez 'pasejo server login { $url } --org { $org }'.
error-remote-workload-not-signed-in = Cet appareil n'est pas connecté à { $url }. Lancez 'pasejo server login { $url } --org { $org }'.
error-remote-workload-org-required = Cette machine se connecte à plusieurs organisations sur { $url }. Nommez-en une avec --org.
error-remote-public-origin-needs-org = --public-origin ne concerne qu'une machine qui se connecte à une organisation. Passez aussi --org.
error-remote-untrusted-domain = L'organisation ne fait pas confiance au domaine { $domain }. Lancez d'abord 'pasejo org workload trust { $domain }'.
error-remote-spiffe-id-in-use = Ce SPIFFE ID est lié à une autre machine. Supprimez d'abord cette liaison.
error-remote-invalid-trust-domain = '{ $domain }' n'est pas un domaine de confiance SPIFFE : 1 à 255 lettres minuscules, chiffres, points, tirets et tirets bas, sans spiffe://.
error-remote-invalid-spiffe-id = '{ $id }' n'est pas le SPIFFE ID d'une charge de travail, comme spiffe://example.org/ci.
error-remote-device-listed = L'appareil figure déjà dans la liste de la machine : { $digest }
error-remote-device-digest-revoked = L'appareil dont c'est l'empreinte complète a été révoqué, et ses clés ne reviennent jamais : { $digest }
error-remote-not-workload = Cet utilisateur n'est pas enregistré comme machine.
error-remote-unknown-fingerprint = '{ $fingerprint }' ne correspond à aucun appareil actif ou en attente de cette machine. Avant l'inscription de l'appareil, désignez-le par son empreinte complète de 64 chiffres, que 'pasejo server status' y affiche.
error-remote-user-ambiguous = Plusieurs utilisateurs portent le nom '{ $name }'. Passez plutôt l'un de ces identifiants : { $ids }
error-remote-unknown-machine = L'organisation n'a aucune machine '{ $name }'. Créez-la avec 'pasejo org workload create', et nommez-la machine:NAME ou par son identifiant.
error-remote-machine-not-member = { $machine } n'est pas encore membre de l'organisation. Lancez d'abord 'pasejo org workload create' avec son nom.
error-remote-machine-name-empty = Le nom de la machine est vide.
error-remote-machines-not-offered = Le serveur à { $url } ne propose pas d'utilisateurs machine pour une organisation.
error-remote-spiffe-id-unbound = L'organisation ne lie aucune machine à { $id }.
error-remote-trust-not-confirmed = Rien n'a été modifié.
error-remote-trust-needs-yes = C'est la première entrée de l'organisation à propos de SPIFFE. Dès lors, tout pasejo jusqu'à la version 2026.12.31, sur n'importe quel appareil, refuse l'organisation entière, et aucune entrée ultérieure n'y remédie. Mettez les appareils à jour, puis passez --yes.
error-remote-wrong-object-kind = L'entrée '{ $name }' contient des données d'un type inattendu.
prompt-remote-confirm-fingerprint = { $code ->
        [none] L'empreinte { $fingerprint } correspond-elle à celle affichée de l'autre côté ?
       *[other] L'empreinte { $fingerprint } (code d'approbation { $code }) correspond-elle à celle affichée de l'autre côté ?
    }
prompt-remote-delete-store = Supprimer le coffre '{ $name }' sur le serveur pour tous les appareils ?
remote-action-approve-device = approuver l'appareil '{ $label }' de { $user } (empreinte { $fingerprint })
remote-action-cosign-checkpoint = cosigner le checkpoint d'audit { $seq }
remote-action-join-member = ajouter { $user } comme membre
remote-action-remove-member = retirer { $user } de l'organisation
remote-action-revoke-grant = révoquer l'accès de { $principal } au coffre { $store }
remote-action-rotate-epoch = renouveler les clés du coffre { $store }
remote-action-replace-device = { $reason ->
        [attestation-age] remplacer l’appareil { $device } de { $user }, ajouté depuis plus longtemps que ne le permet la politique attestation_max_age_seconds
       *[key-protection] remplacer l’appareil { $device } de { $user }, dont la protection des clés ne satisfait pas la politique key_protection
    }
remote-action-sync-team = mettre à jour les membres de l'équipe { $team }
remote-action-wrap-keys = donner à { $count } appareils les clés du coffre { $store }
remote-device-state-active = actif
remote-device-state-pending = en attente
remote-action-done = fait : { $action }
remote-action-skipped = ignoré : { $action } ({ $reason })
remote-action-unlisted-device = aucun administrateur n'a inscrit l'appareil dont l'empreinte complète est { $digest } dans la liste de son utilisateur machine
remote-action-failed = échec : { $action } : { $error }
remote-action-pending = en attente : { $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (compte { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url } : appareil { $device } ({ $label }), empreinte { $fingerprint }, { $session ->
    [yes] connecté
   *[other] non connecté
}
remote-status-account = Clés d’accès et codes de récupération : { $url }
remote-status-org = - organisation { $name } ({ $org }), empreinte { $fingerprint }
remote-audit-verified = { $events } événements d'audit et { $checkpoints } checkpoints vérifiés.
remote-audit-anchored = La chaîne jusqu'à l'événement { $seq } fait partie de la tête d'arbre d'audit { $tree }.
remote-audit-not-anchored = Le serveur n'a encore signé aucune tête d'arbre d'audit qui inclut cette chaîne.
remote-change-proposed = La modification { $kind } nécessite un second administrateur. La proposition { $proposal } attend 'pasejo org cosign'.
remote-change-recorded = { $kind } inscrit dans le journal des adhésions.
prompt-remote-trust-older-releases = C'est la première entrée de l'organisation à propos de SPIFFE. Dès lors, tout pasejo jusqu'à la version 2026.12.31, sur n'importe quel appareil, refuse l'organisation entière, et aucune entrée ultérieure n'y remédie. Continuer ?
remote-workload-audience = Audience du jeton : { $audience }
remote-device-digest = Empreinte complète de cet appareil : { $digest }
remote-device-fingerprint = Empreinte de cet appareil : { $fingerprint }
remote-status-workload = - connexion à l'organisation { $org } : { $session ->
    [yes] connecté
   *[other] non connecté
}
remote-no-second-admin = Cette modification nécessite la signature d'un second administrateur, et aucun autre administrateur n'a d'appareil capable de la donner.
remote-drops-workload = Retirer { $machine } supprime aussi son enregistrement avec son SPIFFE ID et sa liste d'appareils. Si elle revient, c'est un utilisateur ordinaire.
remote-distrust-unbinds = { $machine } perd sa liaison à { $id }.
remote-machine-created = L'utilisateur machine { $machine } a l'identifiant { $id }.
remote-machine-is-member = { $machine } est déjà membre.
remote-workload-unchanged = Le journal des adhésions l'indique déjà ; rien n'a été modifié.
remote-change-waiting = La même modification { $kind } est déjà proposée. La proposition { $proposal } attend 'pasejo org cosign'.
remote-no-workloads = L'organisation ne fait confiance à aucun domaine SPIFFE et n'enregistre aucune machine.
remote-trusted-domain-line = domaine de confiance { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = non liée
remote-workload-device-line = - appareil { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = Cet appareil est actif dans { $org }.
remote-device-pending = Cet appareil attend une approbation dans { $org }. Donnez à un administrateur ou approbateur son identifiant { $device } et son empreinte { $fingerprint }.
remote-device-approval-code = Le code d'approbation de cet appareil est { $code }. Approuvez-le sur un autre de vos appareils avec 'pasejo org approve --fingerprint { $code }', ou donnez le code à un administrateur ou approbateur.
remote-enrollment-refused = L'appareil en attente { $device } a été refusé.
remote-own-device-pending = Votre appareil '{ $label }' attend une approbation dans { $org } depuis { $requested }. S'il affiche le code d'approbation { $code }, approuvez-le avec 'pasejo org approve --org { $id } --fingerprint { $code }'. S'il n'est pas à vous, quelqu'un d'autre s'est connecté à votre place : refusez-le avec 'pasejo org refuse --org { $id } { $device }'.
remote-own-device-pending-automatic = Votre appareil '{ $label }' (code d'approbation { $code }) a demandé à rejoindre { $org } le { $requested } et sera approuvé sans que personne ne compare son empreinte, car l'organisation approuve les appareils automatiquement. S'il n'est pas à vous, quelqu'un d'autre s'est connecté à votre place : refusez-le avec 'pasejo org refuse --org { $id } { $device }'.
remote-own-devices-more = { $count } autres de vos appareils attendent une approbation dans { $org }. Listez-les avec 'pasejo org devices --org { $id }'.
remote-own-devices-unchecked = Impossible de rechercher les appareils en attente : { $error }
remote-logged-in = Connecté à { $url } en tant que { $user }.
remote-next-create-with-store = Vous n'appartenez encore à aucune organisation sur ce serveur. Pour créer la vôtre avec son premier coffre, exécutez : { $command }
remote-next-change-keys = Ce serveur n'accepte que des appareils dotés de clés post-quantiques, et la clé de cet appareil est classique. Avant de créer une organisation ou d'en rejoindre une, donnez à l'appareil le destinataire d'une identité post-quantique. Pour cela, exécutez : { $command }
remote-next-create = Vous n'appartenez encore à aucune organisation sur ce serveur. Pour créer la vôtre, exécutez : { $command }
remote-next-buy = Vous n'appartenez encore à aucune organisation sur ce serveur. Vous pouvez en acheter une dans la console : { $url }
remote-next-request-access = Sur ce serveur, les organisations sont créées sur invitation. Demandez un accès anticipé dans la console : { $url }
remote-next-request-again = Votre demande d'accès anticipé a été refusée. Vous pouvez la renouveler dans la console : { $url }
remote-next-request-pending = Votre demande d'accès anticipé attend l'opérateur du serveur. Une fois qu'elle est accordée, reconnectez-vous pour savoir comment créer votre organisation.
remote-next-ask-operator = Ce serveur ne permet pas à votre compte de créer des organisations. Demandez à son opérateur de l'autoriser en indiquant votre compte : { $account }
remote-next-join-invited = Si quelqu'un vous a invité dans son organisation, demandez-lui l'identifiant et l'empreinte de celle-ci. Ajoutez '--invitation TOKEN' uniquement pour un jeton qui n'a pas servi ; s'inscrire avec un jeton le consomme. Exécutez : { $command }
remote-next-join = Si quelqu'un veut vous accueillir dans son organisation, demandez-lui l'identifiant et l'empreinte de celle-ci, puis exécutez : { $command }
remote-org-only-device = Cet appareil est le seul de l'organisation : si vous le perdez, vous perdez l'accès à l'organisation. Pour garder sur papier un moyen d'y revenir, exécutez : { $command }
remote-logged-out = Déconnecté de { $url }.
remote-login-key-fingerprint = N'approuvez que si la page d'approbation affiche l'empreinte de la clé de connexion { $fingerprint }.
remote-login-visit = Ouvrez { $url } dans un navigateur et confirmez le code { $code }.
remote-no-actions = Aucune action en attente.
remote-no-proposals = Aucune proposition ouverte.
remote-no-servers = Aucun serveur n'est enregistré.
remote-no-stores = L'organisation n'a aucun coffre visible pour cet appareil.
remote-no-teams = L'organisation n'a aucune équipe.
remote-org-created = Organisation { $name } créée avec l'identifiant { $org } et l'empreinte { $fingerprint }.
remote-rotation-access-continues = { $user } a toujours accès au coffre.
remote-rotation-nothing = { $user } n'a rien récupéré qui doive encore être renouvelé.
remote-settings-unchanged = Les paramètres ont déjà ces valeurs.
remote-recovery-unchanged = C'est déjà le destinataire de récupération de l'organisation.
remote-automatic-approval-warning = Avec l'approbation automatique, `pasejo org actions --run` ajoute chaque appareil qu'un membre de l'organisation inscrit, sans que personne ne compare son empreinte. Un serveur ou un fournisseur d'identité compromis peut alors inscrire son propre appareil et recevoir les clés des magasins. Vérifiez régulièrement `pasejo org devices`.
remote-offline-reads-warning = Les lectures hors ligne permettent aux appareils de garder une copie des secrets et de la lire sans le serveur. Une telle lecture n'atteint le journal d'audit que lorsque l'appareil la signale après s'être reconnecté ; un appareil perdu ou compromis ne signale rien, et retirer un membre laisse les copies sur ses appareils. Ne les autorisez que là où lire sans réseau compte plus qu'un journal d'audit complet.
remote-audit-offline-reads-open = Les lectures hors ligne sont autorisées depuis { $from }. Les lectures de copies hors ligne n'apparaissent dans ce journal que dans la mesure où les appareils les ont signalées.
remote-audit-offline-reads-closed = Les lectures hors ligne étaient autorisées du { $from } au { $until }. Les lectures de copies hors ligne pendant cette période n'apparaissent dans ce journal que dans la mesure où les appareils les ont signalées.
remote-device-approved-automatically = L'appareil '{ $label }' a été approuvé sans que personne ne compare son empreinte, car l'organisation approuve les appareils automatiquement.
remote-store-added = Coffre distant { $label } enregistré sous '{ $name }'.
remote-store-created = Coffre distant '{ $name }' créé avec l'identifiant { $store }.
remote-store-deleted = Coffre distant '{ $name }' supprimé et son enregistrement retiré.
remote-store-migrated = { $count } entrées de '{ $name }' copiées sur le serveur. Le coffre désigne désormais la copie distante ; le fichier { $path } est inchangé.
remote-store-recovered = { $count } entrées de { $label } récupérées dans { $path }.
remote-store-rekeyed = { $count } entrées réécrites avec les clés actuelles.
remote-pq-wrappings-classic-devices = { $count } appareils actifs ont des destinataires classiques et ne reçoivent aucune clé de coffre tant qu'ils ne changent pas leurs clés avec 'pasejo server keys --recipient age1pq1...'.
remote-classic-key-exchange = Le serveur '{ $server }' a convenu de l'échange de clés classique { $group } : quiconque enregistre la connexion pourrait la déchiffrer avec un ordinateur quantique. Demandez à son opérateur de proposer X25519MLKEM768, ou refusez de telles connexions avec 'pasejo config set require-post-quantum-tls true'.
remote-store-has-classic-wrappings = Le serveur détient encore des enveloppes des clés du coffre distant '{ $store_name }' qu'une clé classique ouvre : quiconque casse cette clé avec un ordinateur quantique pourrait déchiffrer le coffre. Supprimez-les avec 'pasejo store purge'.
remote-store-purged = { $wrappings } enveloppes classiques et { $objects } versions d'objets du coffre '{ $store_name }' supprimées.
remote-device-keys-changed = Les clés de coffre de cet appareil dans l'organisation '{ $org }' vont désormais au nouveau destinataire ; les coffres dont il détenait les clés reçoivent de nouvelles clés dès que leurs actions en attente s'exécutent.
remote-recovery-recipient-label = le destinataire de récupération
error-remote-purge-classic-devices = Le coffre '{ $store_name }' enveloppe encore ses clés pour des destinataires classiques : { $devices }. Ces appareils changent leurs clés avec 'pasejo server keys', ou l'organisation exige des enveloppes post-quantiques avec 'pasejo org settings --pq-wrappings true', avant que le coffre puisse être purgé.
error-remote-classic-recipient = L'organisation exige des enveloppes post-quantiques : utilisez un destinataire post-quantique (age1pq1..., age1tagpq1...).
error-classic-device-recipient-needs-allow-classic = Le destinataire '{ $recipient }' est classique : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer chaque clé de coffre que reçoit cet appareil. Utilisez une identité ou un destinataire post-quantique (age1pq1..., age1tagpq1...) ou acceptez un appareil classique avec '--allow-classic'.
error-classic-recovery-recipient-needs-allow-classic = Le destinataire de récupération '{ $recipient }' est classique : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer chaque coffre de l'organisation. Utilisez un destinataire post-quantique (age1pq1..., age1tagpq1...) ou acceptez un destinataire de récupération classique avec '--allow-classic'.
error-founder-classic-recipient-needs-pq-wrappings-false = Le destinataire de cet appareil '{ $recipient }' est classique, et une nouvelle organisation n'accepte que des appareils post-quantiques. Changez les clés de cet appareil avec 'pasejo server keys --recipient age1pq1...' ou fondez une organisation qui admet les clés classiques avec '--pq-wrappings false'.
remote-org-classic-keys = L'organisation '{ $org }' donne encore des clés de coffre à { $count } clés classiques d'appareils ou de son destinataire de récupération : quiconque en casse une avec un ordinateur quantique pourrait déchiffrer les coffres qu'elle reçoit. Changez les appareils avec 'pasejo server keys --recipient age1pq1...' et le destinataire de récupération avec 'pasejo org recovery set age1pq1...', puis exigez des enveloppes post-quantiques avec 'pasejo org settings --pq-wrappings true' et supprimez les anciennes enveloppes avec 'pasejo store purge'.
remote-org-admits-classic-keys = L'organisation '{ $org }' admet encore des appareils et des destinataires de récupération à clés classiques. Exigez des enveloppes post-quantiques avec 'pasejo org settings --pq-wrappings true'.
error-org-export-output-exists = { $path } existe. Passez --force pour le remplacer.
error-org-export-admin-only = Seul un administrateur de l'organisation { $org } peut l'exporter.
error-org-export-download-failed = La lecture de l'archive depuis le serveur a échoué.
error-org-export-not-an-archive = Le serveur a répondu quelque chose qui n'est pas une archive d'organisation pasejo.
error-org-export-key-mismatch = L'archive indique une clé de serveur différente de celle épinglée pour { $url }.
org-exported = Organisation { $org } exportée vers { $path }. 'pasejo-server import' a besoin de la clé source affichée ci-dessous.

## Remote administration
error-remote-emergency-unregistered = La connexion d'urgence nécessite un appareil déjà enregistré auprès de { $url }.
error-remote-unknown-review = Aucune revue d'accès n'a l'identifiant { $review }.
error-remote-not-under-review = { $principal } n'a aucune autorisation dans la revue { $review }.
remote-emergency-logged-in = Connecté à { $url } en tant que { $user } via la fenêtre d'urgence, jusqu'à { $expires }.
remote-paper-device-created = L'appareil papier { $device } d'empreinte { $fingerprint } a été écrit dans { $path } et les clés de { $count } coffres ont été enveloppées pour lui. Imprimez le fichier, conservez-le hors ligne et supprimez-le de cet ordinateur.
remote-paper-device-approved = { $device } a été approuvé avec l'appareil papier et les clés de { $count } coffres ont été enveloppées pour lui.
remote-paper-device-revoked = { $device } a été révoqué avec l'appareil papier.
remote-device-keys-waiting = { $count } coffres n'ont pas encore remis leurs clés à { $device } ; exécutez 'pasejo org actions --run' sur un appareil qui les détient.
remote-device-left-out = { $device } n'a pas reçu les clés du coffre : { $reason ->
        [plugin] le plugin age de son destinataire n'est pas installé ici. Exécutez 'pasejo org actions --run' sur un appareil qui le possède.
        [classic] son destinataire est classique, alors que des destinataires post-quantiques sont exigés. Son propriétaire en définit un autre avec 'pasejo server keys'.
       *[unusable] pasejo ne peut pas chiffrer pour son destinataire. Son propriétaire en définit un autre avec 'pasejo server keys'.
    }
remote-recovery-left-out = Le destinataire de récupération de l'organisation n'a pas reçu les clés du coffre, 'pasejo org recover' ne peut donc pas ouvrir ce coffre : { $reason ->
        [plugin] son plugin age n'est pas installé ici. Exécutez 'pasejo org actions --run' sur un appareil qui le possède.
        [classic] il est classique, alors que des destinataires post-quantiques sont exigés. Remplacez-le avec 'pasejo org recovery set'.
       *[unusable] pasejo ne peut pas chiffrer pour lui. Remplacez-le avec 'pasejo org recovery set'.
    }
remote-paper-keys-not-wrapped = Les clés du coffre { $store } n'ont pas été enveloppées pour { $device } ; exécutez 'pasejo org actions --run' sur un appareil qui les détient.
remote-paper-keys-excluded = L'appareil papier ne détient aucune clé actuelle du coffre { $store }, car la politique key_protection exclut les appareils papier. { $device } les reçoit lorsqu'un appareil qui les détient exécute 'pasejo org actions --run'. S'il n'en reste aucun, un administrateur déchiffre le coffre avec l'identité de récupération : 'pasejo org recover'.
error-remote-paper-key-exists = { $path } existe déjà ; une clé papier n'écrase jamais un autre fichier.
error-remote-paper-key-unwritable = Impossible d'écrire le fichier de clé papier { $path }.
error-remote-paper-key-unreadable = Impossible de lire le fichier de clé papier { $path }.
error-remote-paper-key-invalid = { $path } n'est pas un fichier de clé papier.
error-remote-paper-requires-admin = Seuls les administrateurs de { $org } ajoutent des appareils papier.
error-remote-paper-device-inactive = L'appareil papier { $device } n'est pas actif dans { $org }.
error-remote-paper-other-user = L'appareil { $device } appartient à une autre personne ; un appareil papier n'approuve et ne révoque que les appareils de son propriétaire.
error-remote-paper-outcome-unknown = On ne sait pas si l'appareil papier { $device } a été ajouté. { $path } a été conservé : si 'pasejo org devices' affiche l'appareil, le fichier contient ses clés ; sinon, supprimez le fichier.
remote-scim-token-created = Jeton SCIM { $id } créé. Il est affiché ci-dessous une seule fois et ne pourra plus être montré.
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = Aucun jeton SCIM valide.
remote-scim-token-revoked = Jeton SCIM { $id } révoqué.
remote-webhook-set = Le webhook de l'organisation envoie vers { $url }.
remote-webhook-secret = Conservez maintenant le secret de signature affiché ci-dessous ; il ne peut plus être affiché.
remote-webhook-line = { $url }  créé { $created }  secret généré { $rotated }
remote-no-webhook = L'organisation n'a pas de webhook.
remote-webhook-removed = Webhook de l'organisation supprimé ; plus aucun événement ne lui est envoyé.
remote-webhook-rotated = Nouveau secret de signature généré, affiché une seule fois ci-dessous ; l'ancien secret ne signe plus les envois.
remote-invitation-created = Invitation { $id } créée, valable jusqu'au { $expires }. Son jeton est affiché ci-dessous une seule fois et ne pourra plus être affiché.
remote-invitation-usage = Transmettez le jeton avec l'empreinte { $fingerprint }. Une personne qui a un compte ouvre { $url }/console/#invitation=TOKEN ou exécute : pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN. Une nouvelle personne s'inscrit sur { $url }/auth/signup?invitation=TOKEN, ce qui consomme le jeton, puis ouvre l'organisation dans la console sur { $url }/console/ ou exécute : pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = Aucune invitation.
remote-invitation-revoked = Invitation { $id } révoquée.
remote-invitation-open = ouverte
remote-invitation-used = utilisée
remote-invitation-revoked-state = révoquée
remote-invitation-expired = expirée
remote-invitation-redeemed = L'invitation à { $org } a été utilisée ; un administrateur vous ajoute comme membre.
remote-review-opened = Revue d'accès { $review } ouverte pour le coffre { $store }, échéance le { $due }.
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = ouverte
remote-review-state-complete = terminée
remote-review-decision-keep = conserver
remote-review-decision-revoke = révoquer
remote-review-decision-pending = en attente
remote-no-reviews = Aucune revue d'accès.
remote-review-decided = « { $decision } » enregistré pour { $principal } dans la revue { $review }.
remote-review-revokes-pending = Les décisions de révocation prennent effet lorsqu'un administrateur de l'organisation ou du coffre exécute 'pasejo org actions --run'.

error-policy-device-file = Impossible de lire la politique de l'appareil { $path }.
error-policy-unsupported = { $org } utilise la politique { $policy }, que ce pasejo ne connaît pas. Mettez pasejo à jour pour lire à nouveau les secrets de { $org }.
error-policy-min-client-version = { $org } exige pasejo { $version } ou une version ultérieure, et celui-ci est pasejo { $current }. Mettez pasejo à jour.
error-policy-key-protection-hardware = { $org } exige des identités conservées sur une clé matérielle, ce qui n'est pas le cas de l'identité de cet appareil.
error-policy-key-protection-verified = { $org } exige des identités protégées par une phrase secrète ou une clé matérielle, et l'identité de cet appareil est un fichier non protégé.
error-policy-unlock-max-seconds = { $org } autorise le déverrouillage pour { $seconds } secondes au plus.
error-policy-device-approval = { $org } exige de comparer l'empreinte d'un appareil avant de l'approuver.
error-policy-clipboard-allowed = { $org } n'autorise pas la copie de secrets dans le presse-papiers.
error-policy-export-allowed = { $org } n'autorise pas l'exportation ni le déchiffrement de ses magasins.
error-policy-file-stores-allowed = { $org } n'autorise pas les magasins fichiers sur une installation qui détient ses magasins.
error-policy-stdout-reveal-allowed = { $org } n'autorise pas l'affichage des valeurs secrètes ; copiez-les avec `pasejo secret show --clip`.
error-policy-offline-reads = { $org } n'autorise pas les copies hors ligne des valeurs secrètes.
error-policy-forbidden = La politique { $policy } de { $org } l'interdit.
policy-source-organization = Un administrateur l'a défini dans l'entrée { $seq } du journal le { $date }.
policy-source-device = L'administrateur de cet ordinateur l'a défini.
policy-source-operator = L'opérateur du serveur l'a défini.
error-policy-assignment = { $setting } n'a pas la forme KEY=VALUE.
error-policy-invalid-key = { $policy } n'est pas un nom de politique : les noms sont faits de lettres minuscules, de chiffres et de tirets bas, et commencent par une lettre.
error-policy-invalid-value = { $value } n'est pas une valeur valide pour la politique { $policy }.
error-policy-unknown-key = Ce pasejo ne connaît pas la politique { $policy }. Passez --server pour une politique appliquée par le serveur.
error-policy-repeated-key = La politique { $policy } est nommée plus d'une fois.
policy-source-short-organization = entrée { $seq } du journal, { $date }
policy-source-short-device = cet ordinateur
policy-source-short-operator = opérateur du serveur
policy-source-short-default = par défaut
policy-value-none = aucune
policy-direction-tightened = renforcée
policy-direction-loosened = assouplie
policy-direction-unchanged = inchangée
policy-direction-unknown = non comparable
policy-show-value = { $policy } = { $value } ({ $source })
policy-show-unsupported = { $policy } : inconnue de ce pasejo, qui refuse de livrer des secrets jusqu'à sa mise à jour
policy-show-server = { $policy } = { $value } (appliquée par le serveur)
policy-history-change = Entrée { $seq } du journal le { $date }, signée par { $signers } :
policy-history-set =   { $policy } = { $value } définie ({ $direction })
policy-history-unset =   { $policy } supprimée ({ $direction })
error-systemd-credential-not-a-socket = L'entrée standard n'est pas un socket unix connecté. Lancez 'pasejo systemd-credential serve' depuis une unité socket avec Accept=yes.
error-systemd-credential-output-is-connection = La sortie standard ou la sortie d'erreur est la connexion elle-même : une ligne de journal arriverait à l'unité comme identifiant. Définissez StandardOutput=journal et StandardError=journal dans l'unité de service.
error-systemd-credential-unsupported-os = Les identifiants systemd ne peuvent être servis que sous Linux.
error-systemd-credential-address-absent = Le pair n'est lié à aucune adresse abstraite ; ce n'est donc pas systemd qui charge un identifiant.
error-systemd-credential-address-malformed = L'adresse '{ $address }' du pair n'est pas celle que systemd lie pour charger un identifiant.
error-systemd-credential-peer-unverifiable = Impossible de vérifier dans quelle unité s'exécute le processus du pair.
error-systemd-credential-peer-user = Le pair s'exécute en tant qu'utilisateur { $peer }, et non en tant qu'utilisateur { $own }.
error-systemd-credential-cgroup-not-a-unit = Le groupe de contrôle '{ $cgroup }' du pair n'est pas une unité du gestionnaire de services de cet utilisateur.
error-systemd-credential-cgroup-mismatch = Le pair demande un identifiant de { $unit } mais s'exécute dans le groupe de contrôle '{ $cgroup }'.
error-systemd-credential-not-allowed = L'identifiant '{ $credential }' de { $unit } ne figure pas dans la liste d'autorisation.
error-systemd-credential-ambiguous = La liste d'autorisation nomme l'identifiant '{ $credential }' de { $unit } plus d'une fois.
error-systemd-credential-remote-store = Le magasin '{ $store }' se trouve sur un serveur ; les identifiants systemd ne sont servis qu'à partir de magasins de fichiers.
error-systemd-credential-identity-passphrase-protected = Personne ne peut saisir la phrase secrète d'une identité chiffrée pour un identifiant systemd. Utilisez une identité non chiffrée ou fournie par un plugin pour ce magasin.
error-systemd-credential-write-failed = Impossible d'envoyer l'identifiant '{ $credential }' à { $unit }.
error-systemd-credential-empty-secret = Le secret de l'identifiant '{ $credential }' de { $unit } est vide, et une unité ne peut pas distinguer un identifiant vide d'un identifiant manquant.
systemd-credential-released = Identifiant '{ $credential }' envoyé à { $unit }.

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = Clé d'accès '{ $name }' supprimée. La partie de confiance l'accepte encore tant que vous ne la supprimez pas dans votre compte chez elle.
prompt-remove-passkey = Supprimer la clé d'accès ?
error-no-passkey-found = Aucune clé d'accès trouvée à '{ $name }'
error-not-allowed-to-remove-passkey = Suppression de la clé d'accès à '{ $name }' non autorisée
passkey-setting-allowed = Le coffre accepte les clés d'accès.
passkey-setting-allowed-prf = Chaque lecteur obtient aussi les mêmes résultats PRF d'une clé d'accès ; les données qu'un site a chiffrées avec une telle clé s'ouvrent donc pour chacun d'eux.
passkey-setting-refused = Le coffre refuse les nouvelles clés d'accès.
passkey-setting-default-accepts = Le coffre n'a pas de réglage des clés d'accès et les accepte tant qu'une seule personne le lit.
passkey-setting-default-refuses = Le coffre n'a pas de réglage des clés d'accès et les refuse parce que plus d'une personne le lit.
error-passkeys-refused = Le coffre refuse les clés d'accès, rien n'a donc été écrit : { $names }. Une clé d'accès dans un coffre est un identifiant que chaque lecteur détient ; n'exécutez 'pasejo passkey setting allow' que si chaque lecteur peut la détenir.
passkey-shared-warning = Attention : plus d'une personne lit ce coffre, et chacune peut se connecter avec ces clés d'accès : { $names }. Retirer un lecteur ne reprend pas une clé d'accès ; seul l'enregistrement d'une nouvelle clé auprès de la partie de confiance et la suppression de l'ancienne là-bas le font. Chaque lecteur obtient aussi les mêmes résultats PRF d'une clé d'accès ; les données qu'un site a chiffrées avec une telle clé s'ouvrent donc pour chacun d'eux.
error-invalid-passkey = La clé d'accès '{ $name }' est inutilisable : { $reason ->
    [rp-id] sa partie de confiance n'est pas un domaine.
    [credential-id] son identifiant d'identifiant n'est pas de 1 à 1023 octets en base64url.
    [user-handle] son identifiant utilisateur n'est pas de 1 à 64 octets en base64url.
    [user-name] un nom d'utilisateur contient des caractères de contrôle ou plus de 1024 caractères.
    [algorithm] son algorithme n'est ni ML-DSA-87, ni ML-DSA-65, ni ES256, ni EdDSA.
    [prf] un secret PRF n'est pas de 32 octets en base64url.
   *[key] sa clé n'est pas une clé privée de son algorithme.
}
error-store-format = Le coffre est écrit dans un format que cette version de pasejo ne connaît pas, ou son contenu contredit son format. Mettez pasejo à jour.
import-bitwarden-unreadable-passkeys = Attention : ces identifiants ont été importés sans leurs clés d'accès, qui ne sont pas des clés ES256 uniques : { $names }
export-passkeys-not-requested = Ces clés d'accès ne font pas partie de l'export ; passez --passkeys pour les exporter avec leurs clés privées : { $names }
export-passkeys-unsupported = Attention : Bitwarden ne stocke que des clés d'accès ES256, celles-ci ne font donc pas partie de l'export : { $names }
export-passkeys-prf-omitted = Attention : Bitwarden ne stocke pas de secrets PRF, ces clés d'accès ont donc été exportées sans le leur : { $names }. Les données qu'un site a chiffrées avec l'une d'elles ne s'ouvrent pas avec la copie exportée.
export-passkeys-warning = Attention : l'export contient les clés privées de { $count } clés d'accès. Quiconque le détient peut se connecter avec elles.
export-google-csv-passkeys-omitted = Attention : le format CSV de Google n'a pas de clés d'accès, celles-ci ne font donc pas partie de l'export : { $names }
remote-rotation-passkey = { $name } : clé d'accès chez { $rp_id }. Enregistrez-y une nouvelle clé et supprimez celle-ci ; pasejo ne peut pas la reprendre.

## Secret Service
error-secret-service-no-collections = Aucun coffre n'est exporté vers le Secret Service. Listez les coffres à exporter sous [[secret_service.collections]] dans la configuration et nommez l'un d'eux comme default dans la table [secret_service].
error-secret-service-no-default = La table [secret_service] ne nomme aucune collection par défaut. Donnez à default l'un des coffres listés sous [[secret_service.collections]].
error-secret-service-default-not-listed = La collection par défaut '{ $store }' n'est pas listée sous [[secret_service.collections]].
error-secret-service-duplicate-collection = Le coffre '{ $store }' est listé plus d'une fois sous [[secret_service.collections]].
error-secret-service-remote-store = Le coffre '{ $store }' se trouve sur un serveur. Le Secret Service n'exporte que des fichiers de coffre.
error-secret-service-unsupported-platform = Le Secret Service n'est disponible que sous Linux.
error-secret-service-name-taken = Un autre processus possède org.freedesktop.secrets : { $owner }. Arrêtez-le, ou démarrez avec --replace pour reprendre le nom.
error-secret-service-replace-refused = Un autre processus possède org.freedesktop.secrets et n'autorise pas sa reprise : { $owner }. Arrêtez ce processus, puis redémarrez le Secret Service.
secret-service-owner-unknown = un processus inconnu
error-secret-service-name-lost = Un autre processus a repris org.freedesktop.secrets, le Secret Service s'est donc arrêté.
error-secret-service-bus = Impossible de servir sur le bus de session D-Bus.
error-secret-service-signal-handler = Impossible d'installer le gestionnaire qui arrête le Secret Service lors d'une interruption.
error-secret-service-release-log-lock = Impossible de verrouiller le journal des remises du Secret Service : { $path }
error-secret-service-release-log-no-data-dir = Impossible de déterminer le répertoire de données du journal des remises du Secret Service.
error-secret-service-release-log-failed = L'accès n'a pas pu être consigné dans le journal des remises du Secret Service, il a donc été refusé.
error-secret-service-identity-passphrase-protected = Le Secret Service ne peut pas demander la phrase de passe d'une identité chiffrée. Utilisez une identité non chiffrée ou fournie par un plugin pour ce coffre.
error-secret-service-current-exe = Impossible de déterminer le chemin de ce binaire pasejo ; indiquez --binary.
error-secret-service-no-home = Impossible de déterminer le répertoire personnel où installer les fichiers du Secret Service.
secret-service-serving = org.freedesktop.secrets est servi sur le bus de session.
secret-service-unlocked = La collection '{ $collection }' est déverrouillée.
secret-service-unlock-failed = Impossible de déverrouiller la collection '{ $collection }' : { $reason }
secret-service-locked-requested = La collection '{ $collection }' a été verrouillée sur demande.
secret-service-locked-idle = La collection '{ $collection }' a été verrouillée après une période d'inactivité.
secret-service-locked-screen-lock = La collection '{ $collection }' a été verrouillée parce que l'écran s'est verrouillé.
secret-service-locked-sleep = La collection '{ $collection }' a été verrouillée avant la mise en veille du système.
secret-service-locked-shutdown = La collection '{ $collection }' a été verrouillée parce que le Secret Service s'arrête.
secret-service-push-failed = Les hooks de push du coffre '{ $store }' ont échoué : { $error }
secret-service-install-written = '{ $path }' écrit
secret-service-install-hint = Aucun des fichiers n'est activé. Le fichier D-Bus démarre le Secret Service dès qu'une première application le demande ; 'systemctl --user enable { $unit }' le démarre plutôt avec la session graphique.
secret-service-log-empty = Le Secret Service n'a encore remis ni modifié aucune valeur.
secret-service-log-unreadable-lines = Lignes illisibles ignorées dans le journal des remises du Secret Service : { $count }
secret-service-log-header-time = Heure
secret-service-log-header-action = Action
secret-service-log-header-store = Coffre
secret-service-log-header-secret = Secret
secret-service-log-header-label = Libellé
secret-service-log-header-process = Processus
secret-service-log-action-read = lecture
secret-service-log-action-create = création
secret-service-log-action-write = écriture
secret-service-log-action-delete = suppression

transfer-secret-copied = Secret '{ $source_path }' copié du coffre '{ $source_store }' vers '{ $target_path }' dans le coffre '{ $target_store }'
transfer-secret-moved = Secret '{ $source_path }' déplacé du coffre '{ $source_store }' vers '{ $target_path }' dans le coffre '{ $target_store }'
transfer-one-time-password-copied = Mot de passe à usage unique '{ $source_path }' copié du coffre '{ $source_store }' vers '{ $target_path }' dans le coffre '{ $target_store }'
transfer-one-time-password-moved = Mot de passe à usage unique '{ $source_path }' déplacé du coffre '{ $source_store }' vers '{ $target_path }' dans le coffre '{ $target_store }'
transfer-target-readers = Le coffre '{ $target_store }' a d'autres lecteurs que le coffre '{ $source_store }' : { $readers }
error-transfer-same-store-file = Les coffres '{ $source_store }' et '{ $target_store }' utilisent le même fichier '{ $path }'. Copiez au sein d'un seul coffre en omettant --to-store.
error-transfer-source-kept = '{ $target_path }' a été écrit dans le coffre '{ $target_store }', mais '{ $source_path }' n'a pas pu être supprimé du coffre '{ $source_store }' : l'entrée existe maintenant dans les deux coffres.

docker-credential-refused = pasejo n'a pas fourni d'identifiants de registre ; la raison figure sur la sortie d'erreur standard.
docker-credential-read-only = pasejo n'enregistre ni ne supprime d'identifiants de registre. Modifiez plutôt le secret avec pasejo.
docker-credential-failed = Impossible de répondre à la demande d'identifiants de registre depuis le coffre '{ $store }' : { $error }
docker-credential-several-matches = Plusieurs secrets du coffre '{ $store }' nomment le registre '{ $registry }' : { $names }. Ne conservez son champ pasejo-registry que dans l'un d'eux.
docker-credential-needs-confirmation = Le secret '{ $name }' du coffre '{ $store }' demande une confirmation avant d'être rempli, ce qui n'est pas possible pour la connexion à un registre.
docker-credential-no-username = Le secret '{ $name }' du coffre '{ $store }' nomme un registre mais aucun nom d'utilisateur, nécessaire pour se connecter à un registre.
docker-credential-store-in-pull-hook = Un hook de pull du coffre '{ $store }' demande des identifiants de registre du même coffre, qui reste verrouillé pendant l'exécution du hook. Conservez ces identifiants dans un autre coffre.

git-credential-store-in-pull-hook = Un hook de pull du coffre '{ $store }' demande à git un identifiant du même coffre, qui reste verrouillé pendant l'exécution du hook. Conservez l'identifiant de ce dépôt distant dans un autre coffre.
git-credential-failed = Impossible de répondre à git depuis le coffre '{ $store }' : { $error }
git-credential-several-matches = Plusieurs secrets du coffre '{ $store }' correspondent à '{ $host }' : { $names }. Indiquez l'utilisateur dans l'URL du dépôt distant ou dans credential.<url>.username pour en choisir un.
git-credential-needs-confirmation = Le secret '{ $name }' du coffre '{ $store }' demande une confirmation avant d'être rempli, ce qui n'est pas possible pour git.
git-credential-unsafe-value = Le secret '{ $name }' du coffre '{ $store }' contient un saut de ligne ou un caractère NUL dans son nom d'utilisateur ou son mot de passe, que git ne peut pas recevoir.

# File-store integrity
error-store-changed = Le coffre '{ $store }' a été modifié d'une manière qui ne vient pas de cet appareil, donc pasejo ne le lit ni ne l'écrit :
error-store-changed-in-merge = L'autre version du coffre '{ $store }' a été modifiée d'une manière qui ne vient pas de cet appareil, donc la fusion s'arrête :
error-store-changed-hint = Si vous faites confiance à la modification, exécutez 'pasejo store ack --store { $store }'. Sinon, restaurez le fichier du coffre depuis son historique, par exemple avec 'git revert'.
error-store-unconfirmed = Le coffre '{ $store }' a été ajouté depuis un fichier existant et personne n'a encore confirmé ses destinataires sur cet appareil. Exécutez 'pasejo store ack --store { $store }' pour les vérifier.
store-changed-recipient-added = destinataire ajouté : { $recipient }
store-changed-recipient-removed = destinataire supprimé : { $recipient }
store-changed-store-key-missing = sa clé de coffre manque : une version de pasejo antérieure à celle-ci a réécrit le coffre, ou quelqu'un l'a écrit de zéro
store-changed-store-key-replaced = sa clé de coffre a été remplacée : quelqu'un qui n'a jamais lu ce coffre l'a écrit, ou un autre appareil a supprimé un destinataire
store-changed-rolled-back = il est revenu de la génération { $pinned } à { $found }
error-pin-unreadable = Impossible de lire l'état épinglé d'un coffre : { $path }
error-pin-unwritable = Impossible d'écrire l'état épinglé d'un coffre : { $path }
store-ack-recipients = Le coffre '{ $store }' est chiffré pour :
store-ack-changes = Le coffre '{ $store }' a changé depuis la dernière fois que cet appareil l'a vu :
store-ack-other-version = Une fusion a refusé une autre version du coffre '{ $store }', qui a changé :
prompt-store-ack = Faire confiance au coffre '{ $store }' tel qu'affiché ?
store-ack-success = Le coffre '{ $store }' est approuvé tel qu'affiché
store-ack-nothing = Le coffre '{ $store }' correspond à ce que cet appareil a vu en dernier ; rien à confirmer
error-store-ack-declined = Le coffre '{ $store }' reste non approuvé
error-store-ack-needs-yes = Sans terminal, passez --yes pour faire confiance au coffre '{ $store }'
store-add-unconfirmed = Le fichier du coffre existe déjà : confirmez ses destinataires avec 'pasejo store ack --store { $store }' avant de l'utiliser
error-file-store-not-a-store = Il n'y a pas de coffre de fichiers ici.
error-file-store-unknown-format = Ce coffre de fichiers a un format que cette version de pasejo ne connaît pas. Mettez pasejo à jour.
error-file-store-format-changed = Le fichier FORMAT de ce coffre a été supprimé ou remplacé depuis la dernière ouverture sur cet appareil. Quelqu'un a peut-être altéré le coffre : restaurez le fichier depuis une sauvegarde ou depuis un autre appareil.
error-file-store-occupied = { $path } existe déjà et n'est pas un répertoire vide. Choisissez un autre emplacement pour le coffre.
error-file-store-missing-keys = Cet appareil n'a pas de clés pour le coffre{ $known ->
        [yes] { " " }(époque de clés { $epoch })
       *[no] { "" }
    }. Attendez que tous les fichiers du coffre soient arrivés. Si cela ne suffit pas, demandez à la personne qui vous a donné accès de redonner les clés à cet appareil.
error-file-store-genesis-mismatch = Le coffre a été fondé par quelqu'un d'autre que ce que cet appareil attend. Ne l'utilisez pas avant d'avoir comparé son empreinte avec la personne qui l'a fondé.
error-file-store-ambiguous-genesis = Les fichiers contiennent le début de plusieurs coffres. Demandez l'empreinte du bon coffre à la personne qui l'a fondé.
error-file-store-forked = Le registre des accès du coffre a { $count } branches qui se contredisent. Demandez aux personnes qui ont modifié les accès en dernier quelle branche est la bonne, et continuez sur celle-ci.
error-file-store-pin-gone = L'entrée { $seq } du registre des accès était présente lors de la dernière ouverture du coffre sur cet appareil et a disparu. Soit la personne qui l'a créée l'a retirée, soit quelqu'un a ramené le coffre à un état antérieur. Posez la question avant d'accepter le coffre tel quel.
error-file-store-pinned-version-gone = Une version du coffre que cet appareil avait vue a disparu. Quelqu'un a peut-être ramené le coffre à un état antérieur : restaurez les fichiers manquants, ou acceptez le coffre tel quel après avoir demandé aux autres personnes qui l'utilisent.
error-file-store-withheld = Des entrées antérieures à l'entrée { $seq } du registre des accès manquent. Attendez que tous les fichiers soient arrivés. Si cela ne suffit pas, la personne qui utilise l'appareil { $device } doit fournir les fichiers manquants.
error-file-store-newer-log = L'entrée { $seq } du registre des accès a été écrite par une version plus récente de pasejo ou suit une telle entrée ; cette version ne peut donc pas ouvrir le coffre. Mettez pasejo à jour.
error-file-store-keys-differ = Les clés de l'époque { $epoch } ne sont pas celles que nomme le registre des accès. Demandez à un administrateur du coffre de redonner les clés à cet appareil.
error-file-store-not-entitled = Cet appareil n'a plus accès au coffre. Un administrateur du coffre peut le lui redonner.
error-file-store-read-only = { $reason ->
        [keyholder] Ces clés n'ouvrent le coffre qu'en lecture. Pour le modifier, utilisez l'appareil d'une personne qui a le droit d'écrire.
        [names] Cet appareil peut lire les noms du coffre, mais aucune valeur. Utilisez un autre appareil pour modifier le coffre.
        [paper] Une clé papier ne modifie pas un coffre. Utilisez un autre appareil.
       *[role] Vous pouvez lire ce coffre, mais pas le modifier. Un administrateur du coffre peut vous donner le droit d'écrire.
    }
error-file-store-foreign-branch = Quelqu'un d'autre a modifié les accès au coffre au même moment, et les deux modifications se contredisent. Le coffre peut être lu, mais personne ne devrait y écrire tant que l'une des deux modifications n'est pas retirée.
error-file-store-files-missing = Des fichiers du coffre ne sont pas encore arrivés. Attendez la fin de la synchronisation, puis réessayez.
error-file-store-rotation-due = Quelqu'un qui a perdu l'accès au coffre a peut-être encore ses clés ; rien n'est écrit tant qu'elles ne sont pas remplacées. Ces personnes peuvent le faire : { $people }.
error-file-store-rotation-due-no-admin = Quelqu'un qui a perdu l'accès au coffre a peut-être encore ses clés, et le coffre n'a aucun administrateur qui pourrait les remplacer. Ces personnes peuvent en désigner un : { $people }.
error-file-store-unseen-rotation = { $count ->
        [one] Un fichier du coffre relève
       *[other] { $count } fichiers du coffre relèvent
    } de clés que cet appareil n'a pas ; rien n'est écrit, car quelqu'un a peut-être perdu l'accès sans que cet appareil le sache, ou deux administrateurs ont remplacé les clés en même temps. Attendez que tous les fichiers soient arrivés, ou demandez à un administrateur du coffre de donner les clés à cet appareil.
error-file-store-newer-release = { $count ->
        [one] Une entrée du journal du coffre a été écrite par une version plus récente de pasejo ou suit
       *[other] { $count } entrées du journal du coffre ont été écrites par une version plus récente de pasejo ou suivent
    } une telle entrée ; rien n'est écrit, car cette version ne peut pas savoir qui a accès au coffre. Mettez pasejo à jour.
error-file-store-only-waiting = Les personnes qui ont écrit dans ce coffre n'en ont plus le droit, et personne n'a encore repris leurs versions. Choisissez la version à partir de laquelle continuer.
error-file-store-not-waiting = La version choisie n'attend pas d'être reprise. Ouvrez à nouveau le coffre.
error-file-store-lookup-missing = La valeur de '{ $name }' n'est pas encore arrivée, et écrire maintenant ferait perdre ses champs de recherche. Attendez la fin de la synchronisation, puis réessayez.
error-file-store-object-missing = La valeur de '{ $name }' n'est pas encore arrivée. Attendez la fin de la synchronisation, puis réessayez.
error-file-store-open-again = Les clés du coffre ont été remplacées pendant qu'il était ouvert. Ouvrez à nouveau le coffre.
error-file-store-unsafe = { $path } dans le coffre est un lien ou un autre fichier spécial. pasejo n'en suit aucun : cherchez qui l'a placé là et supprimez-le.
error-file-store-too-many-files = Le coffre contient plus de fichiers que pasejo n'en lit. { $junk } d'entre eux ne peuvent jamais compter, et cet appareil ne peut pas en attribuer { $unproven }. Supprimez les premiers après les avoir examinés, et les autres seulement après avoir demandé à toutes les personnes qui utilisent le coffre.
error-file-store-outgrown = Le coffre a dépassé ce que cette version de pasejo lit. Mettez pasejo à jour.
error-file-store-too-many-wrappings = Les fichiers de clés pour cet appareil ne donnent aucune clé utile, et il y en a plus que pasejo n'en essaie en une fois. { $junk } d'entre eux ne peuvent jamais en donner, et { $unproven } appartiennent peut-être à quelqu'un dont les fichiers sont encore en route. Supprimez les premiers après les avoir examinés, et les autres seulement si personne ne peut dire d'où ils viennent. Réessayez ensuite.
error-file-store-too-large = { $part } atteindrait { $size } octets, alors qu'un coffre en accepte au plus { $limit } à cet endroit. Rien n'a été écrit.
error-file-store-io = Le fichier { $path } du coffre n'a pas pu être lu ou écrit : { $reason }
