# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## Recipients

recipient-added = Recipient for '{ $public_key }' added
recipient-removed = Recipient for '{ $public_key }' removed
recipient-does-not-exist-ignored = Recipient for '{ $public_key }' does not exist in store - ignoring
recipient-unsupported-key-skipped = Skipping { $provider } key of type '{ $key_type }' for user '{ $username }': age cannot encrypt to it

## Secrets

secret-added = Added secret at '{ $secret_path }'
secret-edited = Edited secret at '{ $secret_path }'
secret-unchanged = Secret at '{ $secret_path }' was not changed
secret-generated = Generated secret at '{ $secret_path }'
secret-copied = Copied secret from '{ $source_path }' to '{ $target_path }'
secret-moved = Moved secret from '{ $source_path }' to '{ $target_path }'
secret-removed = Removed secret at '{ $secret_path }'
secret-show-as-qrcode = Showing secret at '{ $secret_path }' as QR code
secret-show-as-text = Showing secret at '{ $secret_path }' as text
secret-copy-into-clipboard = Secret '{ $secret_path }' copied to clipboard — will be cleared in { $duration } (Ctrl-C to clear now)

## One-time passwords

one-time-password-added = Added one-time password at '{ $password_path }'
one-time-password-copied = Copied one-time password from '{ $source_path }' to '{ $target_path }'
one-time-password-moved = Moved one-time password from '{ $source_path }' to '{ $target_path }'
one-time-password-removed = Removed one-time password at '{ $password_path }'
one-time-password-show = Showing one-time password at '{ $password_path }'
one-time-password-copy-into-clipboard = One-time password '{ $password_path }' copied to clipboard — will be cleared in { $duration } (Ctrl-C to clear now)

## Identities

identity-added = Identity using file '{ $identity_file }' added
identity-removed = Identity using file '{ $identity_file }' removed
no-identities-exist-yet = There are no identities in the store '{ $store_name }' yet. Please add one using 'pasejo identity add ...'

## Stores

store-add-success = Store '{ $store_name }' added at '{ $store_path }'
store-set-default = Store '{ $store_name }' is now the default
store-remove-success = Store '{ $store_name }' removed
store-remove-success-with-data = Store '{ $store_name }' removed and its encrypted data file deleted

## Hook execution

execute-pull-hooks = Executing pull hooks for store '{ $store_name }'
execute-push-hooks = Executing push hooks for store '{ $store_name }'
hook-run-nothing-selected = Nothing to run: pass --pull and/or --push to select which hooks to execute.
export-plaintext-warning = Warning: the export contains every secret in plaintext.
store-has-classic-recipients = The store '{ $store_name }' is encrypted to the classic recipient '{ $recipient }': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
export-hotp-omitted = Warning: Bitwarden cannot store HOTP one-time passwords, so these are not part of the export: { $names }
export-orphaned-otp-omitted = Warning: these one-time passwords have no secret of the same name and are not part of the export: { $names }
export-written-to-file = Wrote the export to '{ $path }'
export-google-csv-no-password-omitted = Warning: these secrets have no password and are not part of the export: { $names }
export-google-csv-no-url = Warning: these secrets have no URL, and Google Password Manager skips such rows when it imports the file: { $names }
export-google-csv-otp-omitted = Warning: Google Password Manager cannot store one-time passwords, so these are not part of the export: { $names }
import-finished = Secrets imported: { $count }
import-skipped-existing = These secrets already exist and were kept: { $names }
import-bitwarden-not-logins = Warning: these items are not logins and were left out: { $names }
import-bitwarden-no-password = Warning: these logins have no password and were left out: { $names }
import-store-nested-recipients = Warning: these directories have recipients of their own, which were not carried over, so every recipient of the store can read their secrets now: { $directories }
import-store-recipients-not-carried = Warning: the store is on a pasejo server, so the recipients in '{ $path }' were not carried over.

## Merge conflicts

merge-conflict-recipient-names = Merge conflict for recipient with public key '{ $public_key }': names '{ $first_name }' and '{ $second_name }' differ
merge-conflict-recipient-removed-and-renamed = Merge conflict for recipient with public key '{ $public_key }': recipient was removed in one version and renamed to '{ $new_name }' in the other
merge-conflict-values = Merge conflict for { $value_type } at '{ $secret_path }': values differ in the two versions
merge-conflict-removed-and-modified = Merge conflict for { $value_type } at '{ $secret_path }': { $value_type } was removed in one version and modified in the other

## List output (stdout)

list-global-identity = global: { $identity_file }
list-store-identity = store: { $identity_file }
list-store-identity-also-global = store: { $identity_file } (also registered globally)
list-global-pull-hook = global pull: { $command }
list-global-push-hook = global push: { $command }
list-store-pull-hook = store pull: { $command }
list-store-push-hook = store push: { $command }
list-store = { $is_default ->
    [true] { $store_name }: { $store_path } (default)
   *[false] { $store_name }: { $store_path }
  }
password-strength = { $secret_path }: { $score }/100
secret-search-match =
    { $key }:
    { $value }

## Clipboard helpers

clipboard-read-for-compare-failed = Failed to read clipboard for compare: { $error }
clipboard-ctrlc-handler-install-failed = Failed to install Ctrl-C handler: { $error }. Clipboard will only clear after the configured timeout.
clipboard-clear-failed = Failed to clear clipboard: { $error }
clipboard-manual-clear-required = Clipboard could not be cleared automatically — please clear it manually now.
clipboard-notification-dispatch-failed = Failed to show clipboard-cleared notification: { $error }
clipboard-drop-clear-failed = Failed to clear clipboard during cleanup: { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] Clipboard cleared (cancelled)
   *[false] Clipboard cleared
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] Clipboard left untouched (you copied something else) (cancelled)
   *[false] Clipboard left untouched (you copied something else)
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] Clipboard cleared (couldn't verify contents) (cancelled)
   *[false] Clipboard cleared (couldn't verify contents)
  }
clipboard-notification-failed = { $cancelled ->
    [true] Failed to clear clipboard! Please clear it manually. (cancelled)
   *[false] Failed to clear clipboard! Please clear it manually.
  }

## Prompts

prompt-enter-secret = Enter secret for { $secret_path }:
prompt-could-not-read-secret = Could not read secret for { $secret_path }
error-editor-launch-failed = Could not start the editor '{ $editor }'
error-editor-exited-unsuccessfully = The editor '{ $editor }' did not exit successfully, so the secret was left unchanged
error-editor-file-not-utf8 = The edited secret is not valid UTF-8
error-editor-file-create-failed = Could not create a temporary file for the editor in '{ $path }'
editor-file-in-temp-dir = Neither $XDG_RUNTIME_DIR nor /dev/shm is available, so the secret is written to a file in '{ $path }' while the editor runs. That directory may be stored on disk.
editor-file-cleanup-failed = Could not wipe and remove the temporary editor file '{ $path }': { $error }
error-editor-exited-with-status = The editor '{ $editor }' exited with status { $code }, so the secret was left unchanged
error-editor-killed-by-signal = The editor '{ $editor }' was ended by signal { $signal }, so the secret was left unchanged
error-editor-interrupted = pasejo was interrupted while the editor '{ $editor }' was open, so the secret was left unchanged
error-editor-file-missing = The editor removed the file holding the secret, so the secret was left unchanged
error-editor-file-replaced = The editor replaced the file holding the secret with something that is not a regular file, so the secret was left unchanged
error-editor-file-read-failed = Could not read the edited secret from '{ $path }'
error-editor-secret-empty = The edited secret is empty, so nothing was stored. Use 'pasejo secret remove' to remove a secret.
editor-ctrlc-handler-install-failed = Failed to install Ctrl-C handler: { $error }. Pressing Ctrl-C while the editor is open ends pasejo without removing the temporary file.
prompt-overwrite-secret = Overwrite existing secret?
prompt-remove-secret = Remove existing secret?
prompt-overwrite-one-time-password = Overwrite existing one-time password?
prompt-remove-one-time-password = Remove existing one-time password?

## Error messages

error-cannot-get-user-confirmation = Cannot get user confirmation
error-no-confirmation-from-non-terminal = Cannot get user confirmation from non-terminal input. Use --force to skip confirmation.
error-could-not-load-configuration = Could not load configuration
error-store-does-not-exist = Store with name '{ $store_name }' does not exist in configuration
error-invalid-line-number = '{ $input }' is not a valid line number
error-line-number-must-not-be-zero = Line number must not be 0. Use 1 for the first line, -1 for the last
error-invalid-count = '{ $input }' is not a valid count
error-count-must-not-be-zero = Count must not be 0. Use 1 to skip the first line
error-file-does-not-exist = The file '{ $input }' does not exist
error-secret-already-exists = Secret already exists at { $secret_path }. Use --force to overwrite.
error-secret-already-exists-overwrite-or-inplace = Secret already exists at { $secret_path }. Use --force to overwrite entirely or --inplace to modify its first line in-place.
error-password-length-zero = The password length must not be 0
error-password-length-too-short = The password length is too short for the required character kinds
error-password-no-character-kinds = At least one kind of character must be enabled
error-password-generation-failed = Cannot generate a password: { $reason }
error-no-secret-found = No secret found at '{ $secret_path }'
error-not-allowed-to-remove-secret = Not allowed to remove secret at { $secret_path }. Use --force to overwrite.
error-secret-does-not-exist-for-edit = Secret does not exist at { $secret_path }. Use 'pasejo secret add' to create it.
error-one-time-password-already-exists = One-time password already exists at { $password_path }. Use --force to overwrite.
error-not-allowed-to-remove-one-time-password = Not allowed to remove one-time password at { $password_path }. Use --force to overwrite.
error-no-one-time-password-found = No one-time password found at '{ $password_path }'
error-invalid-one-time-password-secret = The one-time password secret must be a non-empty base32 string (letters A-Z and digits 2-7)
error-invalid-otpauth-url = The otpauth URL does not describe a valid one-time password
error-hotp-counter-exhausted = The HOTP counter has reached its maximum value and cannot advance
error-no-store-in-configuration = No store found in configuration. Run 'pasejo store add ...' first to add one
error-unknown-store = Store '{ $store_name }' does not exist in the configuration. Run 'pasejo store list' to see the configured stores.
error-decrypt-requires-yes-i-know = Refusing to decrypt: this prints every secret in plaintext to stdout. Pass --yes-i-know to confirm.
error-no-store-or-global = No store found in configuration and no --global flag specified. Run 'pasejo store add ...' first to add one
error-store-name-already-exists = Store name already exists. Please use a different name.
error-store-path-is-directory = Cannot use directory as store path. Please use a file path.
error-cannot-create-store-path = Cannot create store path. Please check the path and try again.
error-cannot-get-store-parent = Cannot get parent directory of store path. Please check the path and try again.
error-cannot-identify-store = Cannot identify store. Set a default store, use --store to specify a store or use --global to set the identity globally.
error-identity-file-already-added = invalid value '{ $file }' for '--file <FILE>': file was already added as an identity
error-identity-file-not-known = invalid value '{ $file }' for '--file <FILE>': file does not match any known identity
error-identity-did-you-mean = Did you mean '{ $stored }'? Identity paths are matched exactly.
error-no-identity-files-to-decrypt = No identity files to decrypt. Add at least one identity to complete store initialization.
error-invalid-ssh-public-key-format = Invalid SSH public key format
error-username-empty = Username must not be empty
error-username-contains-dotdot = Invalid username '{ $username }': must not contain '..'
error-username-invalid-character = Invalid username '{ $username }': must start with an ASCII letter or digit and contain only ASCII letters, digits, '-', '_' and '.'
error-no-public-key-found-in-file = No public key found in '{ $filename }'
error-no-public-keys-for-user = { $provider } user '{ $username }' has no public SSH keys to add as recipients
error-no-public-key-source = You must specify at least one source for a public key
error-no-qrcode-found = No QR code found in '{ $qrcode }'
error-failed-to-decode-qrcode = Failed to decode QR code in '{ $qrcode }'
error-qr-sandbox-failed = Failed to run QR code decoder in sandbox
error-qr-sandbox-child-signal = QR code decoder terminated by signal { $signal }
error-qr-sandbox-not-enforced = QR code decoder sandbox could not be enforced; running kernel lacks Landlock support
error-cannot-determine-store-name = Cannot determine store name
error-cannot-parse-hook-command = Cannot parse command: { $command }
error-empty-hook-command = Empty hook command: { $command }
error-failed-to-run-hook = Failed to run hook { $command }
error-hook-failed-no-detail = hook { $command } failed (exit { $exit })
error-hook-failed-with-detail = hook { $command } failed (exit { $exit }): { $detail }
error-cannot-determine-store-parent-path = Cannot determine parent of store path { $path }
error-store-path-not-utf8 = Cannot substitute %p in token { $token }: store path { $path } is not valid UTF-8
error-merge-conflict-recipients = Merge conflict detected in recipients. Please resolve manually.
error-merge-conflict = Merge conflict detected in { $value_type }s. Please resolve manually.
error-recipient-not-found-in-store = Recipient not found in the store
error-cannot-remove-last-recipient = Cannot remove the last recipient from the store. Please add a new recipient before removing this one.
error-recipients-mix-post-quantum-and-classic = The post-quantum recipient '{ $post_quantum }' cannot be combined with the classic recipient '{ $classic }': whoever breaks the classic recipient's key could decrypt the store. Replace every recipient at once with 'pasejo recipient add --replace ...'.
error-replacement-locks-identities-out = None of the store's identities can decrypt the store encrypted to the new recipients, so the store was left unchanged. Add the identity of one of the new recipients with 'pasejo identity add ...' first.
error-classic-recipient-needs-allow-classic = The recipient '{ $recipient }' is classic: whoever breaks its key with a quantum computer could decrypt the store. Use a post-quantum recipient (age1pq1..., age1tagpq1...) or accept a classic store with '--allow-classic'.
error-cannot-decrypt-common-ancestor-store = Cannot decrypt common ancestor store
error-cannot-decrypt-current-version-store = Cannot decrypt current version store
error-cannot-decrypt-other-version-store = Cannot decrypt other version store
error-cannot-read-file = Cannot read file at '{ $path }'
error-import-csv-unreadable = The file is not a readable CSV file.
error-import-csv-missing-column = The file has no { $column } column.
error-import-csv-duplicate-column = The file has more than one { $column } column.
error-import-csv-missing-password = These rows have no password (lines { $lines }). Nothing was imported.
error-import-csv-line-break = These rows have a line break in their name, URL, username or password (lines { $lines }). Nothing was imported.
error-import-csv-missing-name = These rows have neither a name nor a URL with a host (lines { $lines }). Nothing was imported.
error-import-secrets-exist = These secrets already exist: { $names }. Use --force to overwrite them or --skip-existing to keep them. Nothing was imported.
error-import-bitwarden-unreadable = The file is not a readable Bitwarden JSON export.
error-import-bitwarden-encrypted = The file is an encrypted Bitwarden export. Export the vault again in the unencrypted JSON format.
error-import-missing-password = These entries have no password: { $entries }. Nothing was imported.
error-import-line-break = These entries have a line break in their name, URL, username, password or one-time password: { $entries }. Nothing was imported.
error-import-missing-name = These entries have neither a name nor a URL with a host: { $entries }. Nothing was imported.
error-import-invalid-otp = These secrets have a one-time password that is not a valid otpauth URL: { $names }. Nothing was imported.
error-import-store-empty = '{ $path }' holds no { $extension } files. Nothing was imported.
error-import-store-cannot-decrypt = Cannot decrypt '{ $path }'. Nothing was imported.
error-import-store-not-text = The decrypted content of '{ $path }' is not UTF-8 text. Nothing was imported.
error-import-gpg-not-started = Cannot run '{ $program }'. Install GnuPG or name its program with --gpg. Nothing was imported.
error-import-gpg-failed = gpg could not decrypt '{ $path }' (exit code { $code }). Nothing was imported.
error-downloading-public-key-failed = Downloading public key from { $provider } failed
error-download-user-not-found = { $provider } has no user '{ $username }'
error-download-rate-limited = { $provider } rate-limited the request; wait a moment and try again
error-download-server-error = { $provider } returned an error (HTTP { $status })
error-download-timeout = Downloading public key from { $provider } timed out; check your connection or raise key-download-timeout-seconds
error-cannot-determine-parent-directory = Cannot determine parent directory of { $path }
error-failed-to-create-directory = Failed to create directory { $path }
error-failed-to-write-file = Failed to write { $path }
error-failed-to-fsync-file = Failed to fsync { $path }
error-failed-to-rename-file = Failed to rename { $from } to { $to }
error-failed-to-create-file = Failed to create { $path }
error-could-not-resolve-config-path = Could not resolve absolute path to configuration
error-could-not-determine-config-path = Could not determine configuration path
error-could-not-resolve-store-path = Could not resolve absolute store path
error-could-not-create-config-dir = Could not create configuration directory
error-could-not-migrate-legacy-config = Could not migrate legacy configuration file
error-could-not-move-file = Could not move file
error-could-not-copy-file = Could not copy file
error-could-not-remove-source-after-copy = Could not remove source file after copy
error-could-not-read-configuration = Could not read configuration
error-could-not-serialize-migrated-config = Could not serialize migrated configuration
error-could-not-store-configuration = Could not store configuration
error-could-not-load-migrated-config = Could not load migrated configuration
error-could-not-serialize-configuration = Could not serialize configuration
error-config-not-valid-toml = Configuration file at { $path } is not valid TOML
error-config-invalid-integer = Invalid value '{ $value }' for option '{ $option }': expected a non-negative integer
error-config-invalid-boolean = Invalid value '{ $value }' for option '{ $option }': expected one of true, false, 1, 0, yes, no, y, n
error-could-not-open-store-for-lock = Could not open store file for locking: { $path }
error-could-not-acquire-store-lock = Could not acquire lock on store file: { $path }
error-store-lock-wait-timed-out = Timed out waiting for the lock on store file: { $path }
error-cannot-encrypt-store = Cannot encrypt store
error-failed-to-run-command = Failed to run command { $binary }
error-command-exited-with = Command { $binary } exited with { $exit }
error-no-field-found = Secret '{ $secret_path }' has no field '{ $field }'
error-no-line-found = Secret '{ $secret_path }' has no line { $line }
error-value-unresolved = Cannot resolve the value of '{ $name }'
error-env-assignment-invalid = '{ $input }' is not of the form VARIABLE=SECRET
error-env-field-assignment-invalid = '{ $input }' is not of the form VARIABLE=SECRET=FIELD
error-env-variable-name-invalid = '{ $variable }' is not a valid environment variable name. Use letters, digits and underscores, and do not start with a digit
error-env-variable-duplicate = The environment variable { $variable } is assigned more than once
error-env-reference-line-and-field = The reference for { $variable } sets both 'line' and 'field'
error-resolve-input-invalid = Cannot read the secret references from stdin
exec-value-too-short-to-redact = The value of { $variable } is shorter than { $length } characters and is not redacted
exec-value-short-may-match-other-output = The value of { $variable } is shorter than { $length } characters, so it can match unrelated output and be replaced there
error-browser-host-requires-pipe = Browser host requires a piped stdin from the connecting browser extension. Run this command via your browser's native-messaging manifest, not directly from a terminal.
error-browser-store-file-missing = Store file does not exist: { $path }
error-browser-identity-passphrase-protected = The browser host cannot ask for the passphrase of an encrypted identity. Use an unencrypted or plugin-backed identity for this store.
prompt-browser-host-pinentry = PIN or passphrase
prompt-passkey-verify-sign-in = sign in to { $rp_id } with the passkey '{ $name }'
prompt-passkey-verify-create = create a passkey for { $rp_id }
error-browser-message-too-large = Message of { $length } bytes exceeds the native-messaging limit of { $limit } bytes
error-browser-response-too-large = Response of { $length } bytes exceeds the native-messaging limit of { $limit } bytes
error-browser-install-manifest-no-browser = Specify at least one --browser to install the native-messaging manifest for.
error-browser-install-manifest-needs-extension-id = Browser '{ $browser }' requires --extension-id because chromium-family extension ids are derived from the unpacked extension's public key.
error-browser-install-manifest-extension-id-multiple-browsers = --extension-id cannot be combined with more than one --browser, because each browser needs its own extension id. Run the command once per browser.
error-browser-install-manifest-unsupported-os = Installing native-messaging manifests is not supported on '{ $os }'.
error-browser-install-manifest-registry-failed = Could not write the native-messaging registry key '{ $key }'
error-browser-install-manifest-no-home-dir = Could not determine the user's home directory.
error-browser-install-manifest-no-data-dir = Could not determine the user's data directory.
error-browser-install-manifest-no-current-exe = Could not determine the path of the running pasejo binary.
browser-install-manifest-written = Wrote '{ $browser }' native-messaging manifest to '{ $path }'
browser-install-manifest-print-wrapper-note = Note: the printed manifest references the wrapper script at '{ $path }', which this command did not install. Pass --binary to reference an existing executable instead.
error-browser-install-manifest-invalid-env = --env entry '{ $entry }' is not in KEY=VALUE form.
error-browser-install-manifest-invalid-env-name = --env name '{ $name }' is not a valid POSIX environment variable name (must start with a letter or underscore and contain only letters, digits, and underscores).
error-browser-install-manifest-invalid-env-value-windows = --env value of '{ $name }' cannot be written into the Windows wrapper: it contains a double quote or a line break.
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }' is not a valid native-messaging host name for { $browser }: it must be dot-separated parts of letters, digits, and underscores, in lowercase for every browser except firefox.
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }' is not a valid extension id: it may contain only ASCII letters, digits, '@', '.', '_', '-' and curly braces.
error-provider-requires-pipe = pasejo provider talks to secretspec over stdin and stdout, and secretspec starts it. Run 'pasejo provider register' once, then select pasejo in secretspec with a pasejo:// provider URI.
error-provider-session-failed = The secretspec provider session failed.
error-provider-register-invalid-scheme = '{ $scheme }' is not a valid secretspec provider scheme: it must start with a lowercase letter and contain only lowercase letters, digits and '-'.
error-provider-register-no-directory = Could not determine the directory secretspec reads provider registrations from.
error-provider-register-write-failed = Could not write the secretspec provider registration { $path }
provider-register-writable-directory = secretspec refuses this registration while { $path } is writable by its group or by others; 'chmod go-w "{ $path }"' fixes it.
provider-register-foreign-directory = secretspec refuses this registration while { $path } belongs to a user other than you and root.
provider-register-writable-executable = secretspec refuses to start { $path } while it is writable by its group or by others; 'chmod go-w "{ $path }"' fixes it.
provider-registered = Registered pasejo with secretspec for { $scheme }:// provider URIs in { $path }
error-identity-passphrase-needs-terminal = Every identity of this store is protected by a passphrase, and nothing can ask for it here. Use an unencrypted or plugin-backed identity for this store.
error-identity-passphrase-needs-pinentry = Every identity of this store is protected by a passphrase. Without a terminal on stderr, pasejo asks for it through pinentry, and no pinentry was found. Install pinentry, set PINENTRY_PROGRAM, or run the command in a terminal.
error-browser-release-log-lock = Could not lock the browser release log: { $path }
error-browser-release-log-no-data-dir = Could not determine the data directory for the browser release log.
error-browser-release-log-failed = The release could not be recorded in the browser release log, so the credential was not sent.
error-browser-caller-not-allowed = The browser extension '{ $caller }' may not use this pasejo host. Run `pasejo browser install-manifest` for this extension, or add it with --allowed-caller.
error-browser-caller-unnamed = The browser did not name the extension that started this pasejo host, so it cannot be checked against --allowed-caller.
browser-log-empty = No credentials have been released to a browser yet.
browser-log-unreadable-lines = Unreadable lines skipped in the browser release log: { $count }
browser-log-header-time = Time
browser-log-header-domain = Domain
browser-log-header-store = Store
browser-log-header-secret = Secret
browser-log-header-caller = Caller
browser-log-header-kind = Kind
browser-log-kind-password = password
browser-log-kind-passkey = passkey
browser-log-kind-passkey-prf = passkey (PRF)

## Remote stores
error-invalid-date = '{ $value }' is not a date in the form YYYY-MM-DD.
error-invalid-webhook-url = '{ $value }' is not an http or https URL.
error-remote-actions-failed = Some pending actions failed.
error-remote-bad-request = The server did not accept the request.
error-remote-checkpoint-key-changed = The checkpoint key of { $url } differs from the one pinned at the first sign-in. The server may have been replaced; ask its operators before signing in again.
error-remote-concurrent-change = Someone else changed '{ $name }' at the same time. Run the command again to apply your change to the new version.
error-remote-conflict = The server holds a newer version. Run the command again.
error-remote-attestation-file = { $reason ->
        [unreadable] { $file } holds no PEM certificates.
        [length] { $file } must hold exactly two certificates: the attestation of the YubiKey's slot, then the YubiKey's own certificate from slot f9.
        [foreign] The attestation in { $file } is for another key than the recipient { $recipient }.
       *[invalid] The attestation in { $file } does not verify against Yubico's PIV anchors.
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient } is not an age-plugin-yubikey recipient, so no YubiKey can attest it.
        [unsupported] This pasejo was built without YubiKey support. Record the attestation with ykman and pass it with --attestation.
        [no-yubikey] No YubiKey could be reached over PC/SC to attest { $recipient }.
        [no-slot] No connected YubiKey holds the key of { $recipient }.
        [refused] The YubiKey holding { $recipient } did not attest its slot.
        [foreign] The YubiKey attested another key than the recipient { $recipient }.
       *[invalid] The YubiKey's attestation of { $recipient } does not verify against Yubico's PIV anchors.
    }
error-remote-device-attestation = { $device } falls short of the attestation the organization requires: { $reason ->
        [missing] it carries no attestation of its keys.
        [invalid] its attestation does not verify.
        [foreign] its attestation names keys other than its own.
        [unbound] its attestation does not bind the ML-KEM half of its X-Wing key.
        [software] its attestation does not place its keys in secure hardware.
       *[boot] it did not boot an operating system the organization accepts.
    }
error-remote-device-user-not-member = { $email } is not a member of the organization. Add them first with 'pasejo org role { $email } member'.
error-remote-approval-no-match = No pending device has this approval code or fingerprint.
error-remote-fingerprint-mismatch = The fingerprint does not match. The server reports { $expected }.
error-remote-fingerprint-not-confirmed = The fingerprint was not confirmed.
error-remote-fingerprint-required = Compare the fingerprint { $expected } over another channel, then pass it with --fingerprint.
error-remote-forbidden = The server refused: you lack the permission for this.
error-remote-invalid-id = '{ $value }' is not a valid identifier.
error-remote-invalid-recipient = '{ $recipient }' is not an age recipient the server can encrypt to.
error-remote-login-denied = The sign-in was denied in the browser.
error-remote-login-expired = The sign-in was not approved in time. Run 'pasejo server login' again.
error-remote-needs-second-admin = This change needs a second admin's signature.
error-remote-no-data-dir = No local data directory exists to keep this device's keys in. Set PASEJO_DATA_DIR.
error-remote-no-org = No organization is registered. Run 'pasejo org create' or 'pasejo org join'.
error-remote-no-recovery-recipient = The organization { $org } has no recovery recipient.
error-remote-no-server = No server is registered. Run 'pasejo server login URL'.
error-remote-no-session = This device is not signed in.
error-remote-not-found = The server does not know what was asked for.
error-remote-outdated = This organization uses a newer pasejo than this one. Upgrade pasejo to work with it.
error-remote-server-outdated = This server is too old to store a store's new keys safely, so nothing was changed. Its operator has to upgrade pasejo-server first.
error-remote-rotating-device = This device could not open the keys it would create, so nothing was changed. Give it another key with 'pasejo server keys', or use the device of another admin of the store.
error-remote-recovery-recipient = The store's keys cannot be encrypted to the organization's recovery recipient, so nothing was changed. Run this where its age plugin is installed, or replace it with 'pasejo org recovery set'.
error-remote-policy = The organization's policy { $policy } forbids this.
error-remote-plan-limit = The organization's plan allows no more of this. An admin can change the plan.
error-remote-plan-lapsed = The organization's subscription lapsed. It is read-only, apart from revoking and removing access and updating existing entries one at a time, until it is paid again.
error-remote-plan-lapsed-limit = The organization's subscription lapsed, and today's updates of existing entries are used up. More are possible tomorrow, or as soon as it is paid again.
error-remote-plan-disabled = The organization is disabled because its subscription lapsed. Until it is paid again, its admins can only use 'pasejo org plan', 'pasejo org billing', 'pasejo org export' and 'pasejo org recover'.
error-remote-plan-not-reported = The server at { $url } does not report the plans of organizations.
error-remote-billing-no-portal = The server at { $url } opens no billing portal.
error-remote-billing-no-subscription = No subscription pays for this organization.
error-remote-billing-unavailable = The billing portal could not be opened. Try again later.
remote-billing-overview = Billing portal: { $url }
remote-billing-subscription = Subscription: { $url }
remote-billing-payment-method = Change the payment method: { $url }
remote-billing-cancel = Cancel the subscription: { $url }
remote-billing-notice = These links sign in to the payment provider's portal without a password and expire soon. Open one now and share them with nobody.
remote-plan-name = Plan: { $plan }
remote-plan-none = No plan: the server sets this organization no limits.
remote-plan-unknown = The server's catalog does not contain this plan, so nothing can be added until the server's operator corrects it.
remote-plan-phase = Status: { $phase ->
    [active] active
    [past_due] payment overdue. A renewal payment failed; nothing is restricted yet.
    [lapsed] lapsed since { $lapsed }. The organization is read-only, apart from revoking and removing access and updating existing entries one at a time. Unless it is paid, it is disabled from { $disabled } and its data may be deleted from { $deletable }.
   *[disabled] disabled since { $disabled }, because the subscription lapsed on { $lapsed }. Only exporting the data and paying remain possible. The data may be deleted from { $deletable }.
}
remote-plan-usage = { $what }: { $used } of { $limit }
remote-plan-usage-unlimited = { $what }: { $used }, unlimited
remote-plan-seats = Seats
remote-plan-devices = Most devices held by one person
remote-plan-stores = Stores
remote-plan-storage = Storage
remote-plan-at-device-limit = At the device limit: { $users }
error-remote-invitation-other-org = The invitation is for organization { $invited }, not { $org }.
error-remote-not-logged-in = This device is not signed in to { $url }. Run 'pasejo server login { $url }'.
error-remote-org-ambiguous = Several organizations match '{ $org }'. Pass the organization's identifier.
error-remote-org-required = Several organizations are registered. Choose one with --org.
error-remote-pending-device = This device waits for approval by an admin or approver of the organization.
error-remote-rate-limited = The server asks to wait before trying again.
error-remote-recipient-required = No global identity provides an age recipient for this device. Pass one with --recipient.
error-remote-rejected = The organization's membership log refused the change.
error-remote-device-not-listed = No admin listed this device for its machine user. An admin has to list its digest first: { $digest }
error-remote-device-keys-refused = The organization { $org } refuses the new keys, so they were changed in no organization.
error-remote-workload-role = This user is recorded as a machine, and a recorded machine can be a member only.
error-remote-server-ambiguous = Several servers are registered. Name the server's URL.
error-remote-server-failed = The server failed to answer the request.
error-remote-session-rejected = The server no longer accepts this device's session. Run 'pasejo server login' again.
error-remote-signing-key-unreadable = The device's signing key at { $path } cannot be read.
error-remote-signing-key-outdated = The device's signing key at { $path } is not a composite ML-DSA-87 and ECDSA P-384 key, which this pasejo requires. Register the device again: run 'pasejo server logout --forget' and then 'pasejo server login'.
error-remote-checkpoint-key-outdated = The checkpoint key pinned for { $url } is not a composite ML-DSA-87 and ECDSA P-384 key, which this pasejo requires. Register the device again: run 'pasejo server logout --forget { $url }' and then 'pasejo server login { $url }'.
error-remote-device-keys-retired = The organization { $org } refuses to enroll this device: its signing key or identifier belongs to a device the organization already knows, such as a revoked one, and revoked keys never return. Create new device keys: run 'pasejo server logout --forget { $url }' and then 'pasejo server login { $url }', then join again.
error-remote-store-command-not-applicable = The store '{ $store_name }' is a remote store; recipients, hooks and merges do not apply to it.
error-remote-store-name-taken = A store named '{ $name }' already exists.
error-remote-store-not-created = The store was not created, and nothing of it is left. Once the cause is resolved, run: { $command }
error-remote-store-deletion-proposed = The store was not finished. What is left of it, { $store }, is unusable, and proposal { $proposal } to delete it waits for a second admin. Have them co-sign it with 'pasejo org cosign' first: any other change to the organization before that voids the proposal. Once the deletion is co-signed and the cause is resolved, run: { $command }
error-remote-store-left-over = The store was not finished, and the organization may still hold what is left of it, { $store }. It contains nothing, a new attempt does not finish it, and it counts as a store of the organization's plan. '{ $list }' lists it. Once the cause is resolved, run: { $command }
error-remote-store-not-registered = The store was created but could not be registered here. Once the cause is resolved, run: { $command }
error-remote-org-created-without-store = The organization { $org } was created and is registered here. Do not run 'pasejo org create' again, which would create a second organization.
error-remote-store-required = The store '{ $store_name }' is not a remote store.
error-remote-team-exists = A team named '{ $name }' already exists.
error-remote-too-large = The request is larger than the server accepts.
error-remote-unavailable = This device lacks what the request needs.
error-remote-unknown-device = No such device: { $device }.
error-remote-unknown-org = No registered organization matches '{ $org }'.
error-remote-unknown-proposal = No open proposal has the identifier { $proposal }.
error-remote-unknown-server = No server is registered at { $url }. Run 'pasejo server login { $url }'.
error-remote-unknown-store = The organization has no store { $store }.
error-remote-unknown-team = The organization has no team named '{ $name }'.
error-remote-store-delete-needs-force = Deleting the store '{ $name }' needs confirmation; pass --force when no terminal is attached.
error-remote-store-delete-not-confirmed = The store '{ $name }' was not deleted.
error-remote-unknown-user = Nobody in the organization uses the email address { $email }.
error-remote-unreachable = The server cannot be reached.
error-remote-verification-failed = What the server returned does not verify. Do not trust this server until its operators explain why.
error-remote-workload-token-command-empty = The workload token command { $program } printed no token.
error-remote-workload-token-command-ended = The workload token command { $program } was ended by a signal.
error-remote-workload-token-command-failed = The workload token command { $program } failed with exit code { $code }.
error-remote-workload-token-command-malformed = The workload token command '{ $command }' names no program, or its quotes are unbalanced.
error-remote-workload-token-command-not-text = The workload token command { $program } printed something that is not text.
error-remote-workload-token-command-timed-out = The workload token command { $program } did not finish within { $seconds } seconds.
error-remote-workload-token-command-unstartable = The workload token command { $program } cannot be started.
error-remote-workload-token-sources-conflict = The registration of { $url } names both a workload token file and a workload token command; remove one of them.
error-remote-workload-token-unreadable = The workload token at { $path } cannot be read.
error-remote-workload-source-required = Signing in to one organization needs a workload token. Pass --workload-token or --workload-token-command.
error-remote-workload-refused = The server did not accept the token for this organization and does not say why. The token must carry the audience { $audience }
error-remote-workload-unbound = The organization binds no machine to this workload. An admin binds it with 'pasejo org workload bind'.
error-remote-workload-origin = { $url } does not name a server's origin, as https://pasejo.example does.
error-remote-workload-account = This machine signs in to single organizations on { $url }, and such a session does not reach the account. The command needs another device.
error-remote-workload-invitation = A machine that signs in by its SPIFFE ID is a member already and redeems no invitation. Leave out --invitation.
error-remote-workload-org-unlisted = This machine does not sign in to the organization { $org }. Run 'pasejo server login { $url } --org { $org }'.
error-remote-workload-not-signed-in = This device is not signed in to { $url }. Run 'pasejo server login { $url } --org { $org }'.
error-remote-workload-org-required = This machine signs in to several organizations on { $url }. Name one with --org.
error-remote-public-origin-needs-org = --public-origin applies only to a machine that signs in to an organization. Pass --org as well.
error-remote-untrusted-domain = The organization does not trust the domain { $domain }. Run 'pasejo org workload trust { $domain }' first.
error-remote-spiffe-id-in-use = This SPIFFE ID is bound to another machine. Unbind it first.
error-remote-invalid-trust-domain = '{ $domain }' is not a SPIFFE trust domain: 1 to 255 lowercase letters, digits, dots, dashes and underscores, without spiffe://.
error-remote-invalid-spiffe-id = '{ $id }' is not the SPIFFE ID of a workload, such as spiffe://example.org/ci.
error-remote-device-listed = The device is on the machine's list already: { $digest }
error-remote-device-digest-revoked = The device with this digest was revoked, and its keys never come back: { $digest }
error-remote-not-workload = This user is not recorded as a machine.
error-remote-unknown-fingerprint = '{ $fingerprint }' matches no active or waiting device of this machine. Before the device enrolls, list it by its digest of 64 digits, which 'pasejo server status' prints there.
error-remote-user-ambiguous = Several users go by '{ $name }'. Pass one of these identifiers instead: { $ids }
error-remote-unknown-machine = The organization has no machine '{ $name }'. Create it with 'pasejo org workload create', and name it as machine:NAME or by its identifier.
error-remote-machine-not-member = { $machine } is not a member of the organization yet. Run 'pasejo org workload create' with its name first.
error-remote-machine-name-empty = The machine's name is empty.
error-remote-machines-not-offered = The server at { $url } does not offer machine users of an organization.
error-remote-spiffe-id-unbound = The organization binds no machine to { $id }.
error-remote-trust-not-confirmed = Nothing was changed.
error-remote-trust-needs-yes = This is the organization's first entry about SPIFFE. Every pasejo up to release 2026.12.31, on any device, refuses the whole organization from then on, and no later entry undoes that. Update the devices, then pass --yes.
error-remote-wrong-object-kind = The entry '{ $name }' holds data of an unexpected kind.
prompt-remote-confirm-fingerprint = { $code ->
        [none] Does the fingerprint { $fingerprint } match the one shown on the other side?
       *[other] Does the fingerprint { $fingerprint } (approval code { $code }) match the one shown on the other side?
    }
prompt-remote-delete-store = Delete the store '{ $name }' on the server for every device?
remote-action-approve-device = approve device '{ $label }' of { $user } (fingerprint { $fingerprint })
remote-action-cosign-checkpoint = co-sign audit checkpoint { $seq }
remote-action-join-member = add { $user } as a member
remote-action-remove-member = remove { $user } from the organization
remote-action-revoke-grant = revoke the grant of { $principal } on store { $store }
remote-action-rotate-epoch = rotate the keys of store { $store }
remote-action-replace-device = { $reason ->
        [attestation-age] replace device { $device } of { $user }, added longer ago than the attestation_max_age_seconds policy allows
       *[key-protection] replace device { $device } of { $user }, whose key protection falls short of the key_protection policy
    }
remote-action-sync-team = update the members of team { $team }
remote-action-wrap-keys = give { $count } devices the keys of store { $store }
remote-device-state-active = active
remote-device-state-pending = pending
remote-action-done = done: { $action }
remote-action-skipped = skipped: { $action } ({ $reason })
remote-action-unlisted-device = no admin listed the device with the digest { $digest } for its machine user
remote-action-failed = failed: { $action }: { $error }
remote-action-pending = pending: { $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (account { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url }: device { $device } ({ $label }), fingerprint { $fingerprint }, { $session ->
    [yes] signed in
   *[other] not signed in
}
remote-status-account = Passkeys and recovery codes: { $url }
remote-status-org = - organization { $name } ({ $org }), fingerprint { $fingerprint }
remote-audit-verified = Verified { $events } audit events and { $checkpoints } checkpoints.
remote-audit-anchored = The chain up to event { $seq } is part of audit tree head { $tree }.
remote-audit-not-anchored = The server has signed no audit tree head that includes this chain yet.
remote-change-proposed = The change { $kind } needs a second admin. Proposal { $proposal } waits for 'pasejo org cosign'.
remote-change-recorded = Recorded { $kind } in the membership log.
prompt-remote-trust-older-releases = This is the organization's first entry about SPIFFE. Every pasejo up to release 2026.12.31, on any device, refuses the whole organization from then on, and no later entry undoes that. Continue?
remote-workload-audience = Audience of the token: { $audience }
remote-device-digest = Digest of this device: { $digest }
remote-device-fingerprint = Fingerprint of this device: { $fingerprint }
remote-status-workload = - signs in to the organization { $org }: { $session ->
    [yes] signed in
   *[other] not signed in
}
remote-no-second-admin = This change needs a second admin's signature, and no other admin has a device that can give one.
remote-drops-workload = Removing { $machine } also removes its record with its SPIFFE ID and its list of devices. If it returns, it is an ordinary user.
remote-distrust-unbinds = { $machine } loses its binding to { $id }.
remote-machine-created = The machine user { $machine } has the identifier { $id }.
remote-machine-is-member = { $machine } is a member already.
remote-workload-unchanged = The membership log says so already; nothing was changed.
remote-change-waiting = The same change { $kind } is proposed already. Proposal { $proposal } waits for 'pasejo org cosign'.
remote-no-workloads = The organization trusts no SPIFFE domain and records no machine.
remote-trusted-domain-line = trusted domain { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = not bound
remote-workload-device-line = - device { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = This device is active in { $org }.
remote-device-pending = This device waits for approval in { $org }. Give an admin or approver its identifier { $device } and fingerprint { $fingerprint }.
remote-device-approval-code = This device's approval code is { $code }. Approve it on another device of yours with 'pasejo org approve --fingerprint { $code }', or give the code to an admin or approver.
remote-enrollment-refused = Refused the pending device { $device }.
remote-own-device-pending = Your device '{ $label }' waits for approval in { $org } since { $requested }. If it shows the approval code { $code }, approve it with 'pasejo org approve --org { $id } --fingerprint { $code }'. If it is not yours, somebody else signed in as you: refuse it with 'pasejo org refuse --org { $id } { $device }'.
remote-own-device-pending-automatic = Your device '{ $label }' (approval code { $code }) asked to join { $org } at { $requested } and will be approved without anyone comparing its fingerprint, because the organization approves devices automatically. If it is not yours, somebody else signed in as you: refuse it with 'pasejo org refuse --org { $id } { $device }'.
remote-own-devices-more = { $count } more devices of yours wait for approval in { $org }. List them with 'pasejo org devices --org { $id }'.
remote-own-devices-unchecked = Could not look for pending devices: { $error }
remote-logged-in = Signed in to { $url } as { $user }.
remote-next-create-with-store = You belong to no organization on this server yet. To create your own with its first store, run: { $command }
remote-next-change-keys = This server accepts only devices with post-quantum keys, and this device's key is classic. Before you create or join an organization, give the device the recipient of a post-quantum identity. To do so, run: { $command }
remote-next-create = You belong to no organization on this server yet. To create your own, run: { $command }
remote-next-buy = You belong to no organization on this server yet. You can buy one in the console: { $url }
remote-next-request-access = Organizations on this server are created by invitation. Request early access in the console: { $url }
remote-next-request-again = Your request for early access was declined. You can ask again in the console: { $url }
remote-next-request-pending = Your request for early access waits for the server's operator. Once it is granted, sign in again to read how to create your organization.
remote-next-ask-operator = This server does not let your account create organizations. Ask its operator to allow it, and name your account: { $account }
remote-next-join-invited = If somebody invited you to their organization, ask them for its identifier and fingerprint. Add '--invitation TOKEN' only for a token that has not been used; signing up with a token uses it. Run: { $command }
remote-next-join = If somebody wants you in their organization, ask them for its identifier and fingerprint, then run: { $command }
remote-org-only-device = This device is the organization's only one: if you lose it, you lose access to the organization. To keep a way back in on paper, run: { $command }
remote-logged-out = Signed out of { $url }.
remote-login-key-fingerprint = Approve only if the approval page shows the sign-in key fingerprint { $fingerprint }.
remote-login-visit = Open { $url } in a browser and confirm the code { $code }.
remote-no-actions = No pending actions.
remote-no-proposals = No open proposals.
remote-no-servers = No server is registered.
remote-no-stores = The organization has no store this device sees.
remote-no-teams = The organization has no teams.
remote-org-created = Created organization { $name } with identifier { $org } and fingerprint { $fingerprint }.
remote-rotation-access-continues = { $user } still has access to the store.
remote-rotation-nothing = { $user } fetched nothing that still needs rotating.
remote-settings-unchanged = The settings already have these values.
remote-recovery-unchanged = This is already the organization's recovery recipient.
remote-automatic-approval-warning = Automatic approval lets `pasejo org actions --run` add every device an organization member enrolls, without anyone comparing its fingerprint. A compromised server or identity provider can then enroll a device of its own and receive store keys. Review `pasejo org devices` regularly.
remote-offline-reads-warning = Offline reads let devices keep a copy of secret values and read it without the server. Such a read reaches the audit log only when the device reports it after reconnecting; a lost or compromised device reports nothing, and removing a member leaves the copies on their devices. Allow them only where reading without a network outweighs a complete audit trail.
remote-audit-offline-reads-open = Offline reads have been allowed since { $from }. Reads from offline copies appear in this log only as far as devices reported them.
remote-audit-offline-reads-closed = Offline reads were allowed from { $from } until { $until }. Reads from offline copies in that time appear in this log only as far as devices reported them.
remote-device-approved-automatically = Device '{ $label }' was approved without anyone comparing its fingerprint, because the organization approves devices automatically.
remote-store-added = Registered the remote store { $label } as '{ $name }'.
remote-store-created = Created the remote store '{ $name }' with identifier { $store }.
remote-store-deleted = Deleted the remote store '{ $name }' and removed its registration.
remote-store-migrated = Copied { $count } entries of '{ $name }' to the server. The store now refers to the remote copy; the file { $path } is unchanged.
remote-store-recovered = Recovered { $count } entries of { $label } into { $path }.
remote-store-rekeyed = Rewrote { $count } entries under the current keys.
remote-pq-wrappings-classic-devices = { $count } active devices have classic recipients and receive no store keys until they change their keys with 'pasejo server keys --recipient age1pq1...'.
remote-classic-key-exchange = The server '{ $server }' agreed on the classic key exchange { $group }: whoever records the connection could decrypt it with a quantum computer. Ask its operator to offer X25519MLKEM768, or refuse such connections with 'pasejo config set require-post-quantum-tls true'.
remote-store-has-classic-wrappings = The server still holds wrappings of the keys of the remote store '{ $store_name }' that a classic key opens: whoever breaks that key with a quantum computer could decrypt the store. Delete them with 'pasejo store purge'.
remote-store-purged = Deleted { $wrappings } classic wrappings and { $objects } object versions of the store '{ $store_name }'.
remote-device-keys-changed = This device's store keys in the organization '{ $org }' now go to the new recipient; stores whose keys it held get new keys once their pending actions run.
remote-recovery-recipient-label = the recovery recipient
error-remote-purge-classic-devices = The store '{ $store_name }' still wraps its keys for classic recipients: { $devices }. Those devices change their keys with 'pasejo server keys', or the organization requires post-quantum wrappings with 'pasejo org settings --pq-wrappings true', before the store can be purged.
error-remote-classic-recipient = The organization requires post-quantum wrappings: use a post-quantum recipient (age1pq1..., age1tagpq1...).
error-classic-device-recipient-needs-allow-classic = The recipient '{ $recipient }' is classic: whoever breaks its key with a quantum computer could decrypt every store key this device receives. Use a post-quantum identity or recipient (age1pq1..., age1tagpq1...) or accept a classic device with '--allow-classic'.
error-classic-recovery-recipient-needs-allow-classic = The recovery recipient '{ $recipient }' is classic: whoever breaks its key with a quantum computer could decrypt every store of the organization. Use a post-quantum recipient (age1pq1..., age1tagpq1...) or accept a classic recovery recipient with '--allow-classic'.
error-founder-classic-recipient-needs-pq-wrappings-false = This device's recipient '{ $recipient }' is classic, and a new organization takes post-quantum devices only. Change this device's keys with 'pasejo server keys --recipient age1pq1...', or found an organization that admits classic keys with '--pq-wrappings false'.
remote-org-classic-keys = The organization '{ $org }' still gives store keys to { $count } classic keys of devices or of its recovery recipient: whoever breaks one with a quantum computer could decrypt the stores it receives. Move devices with 'pasejo server keys --recipient age1pq1...' and the recovery recipient with 'pasejo org recovery set age1pq1...', then require post-quantum wrappings with 'pasejo org settings --pq-wrappings true' and delete the old wrappings with 'pasejo store purge'.
remote-org-admits-classic-keys = The organization '{ $org }' still admits devices and recovery recipients with classic keys. Require post-quantum wrappings with 'pasejo org settings --pq-wrappings true'.
error-org-export-output-exists = { $path } exists. Pass --force to replace it.
error-org-export-admin-only = Only an admin of the organization { $org } can export it.
error-org-export-download-failed = Reading the archive from the server failed.
error-org-export-not-an-archive = The server answered something that is not a pasejo organization archive.
error-org-export-key-mismatch = The archive names a server key other than the one pinned for { $url }.
org-exported = Exported the organization { $org } to { $path }. 'pasejo-server import' needs the source key printed below.

## Remote administration
error-remote-emergency-unregistered = Emergency sign-in needs a device that is already registered at { $url }.
error-remote-unknown-review = No access review has the identifier { $review }.
error-remote-not-under-review = { $principal } has no grant in review { $review }.
remote-emergency-logged-in = Signed in to { $url } as { $user } through the emergency window, until { $expires }.
remote-paper-device-created = Wrote the paper device { $device } with fingerprint { $fingerprint } to { $path } and wrapped the keys of { $count } stores for it. Print the file, keep it offline and delete it from this computer.
remote-paper-device-approved = Approved { $device } with the paper device and wrapped the keys of { $count } stores for it.
remote-paper-device-revoked = Revoked { $device } with the paper device.
remote-device-keys-waiting = { $count } stores have not handed { $device } their keys yet; run 'pasejo org actions --run' on a device that holds them.
remote-device-left-out = { $device } did not receive the store's keys: { $reason ->
        [plugin] the age plugin of its recipient is not installed here. Run 'pasejo org actions --run' on a device that has the plugin.
        [classic] its recipient is classic, and post-quantum ones are required. Its owner sets another one with 'pasejo server keys'.
       *[unusable] pasejo cannot encrypt to its recipient. Its owner sets another one with 'pasejo server keys'.
    }
remote-recovery-left-out = The organization's recovery recipient did not receive the store's keys, so 'pasejo org recover' cannot open this store: { $reason ->
        [plugin] its age plugin is not installed here. Run 'pasejo org actions --run' on a device that has the plugin.
        [classic] it is classic, and post-quantum ones are required. Replace it with 'pasejo org recovery set'.
       *[unusable] pasejo cannot encrypt to it. Replace it with 'pasejo org recovery set'.
    }
remote-paper-keys-not-wrapped = The keys of store { $store } were not wrapped for { $device }; run 'pasejo org actions --run' on a device that holds them.
remote-paper-keys-excluded = The paper device holds no current keys of store { $store }, because the policy key_protection excludes paper devices. { $device } receives them when a device that holds them runs 'pasejo org actions --run'. If no such device is left, an admin decrypts the store with the recovery identity: 'pasejo org recover'.
error-remote-paper-key-exists = { $path } already exists; a paper key is never written over another file.
error-remote-paper-key-unwritable = Could not write the paper key file { $path }.
error-remote-paper-key-unreadable = Could not read the paper key file { $path }.
error-remote-paper-key-invalid = { $path } is not a paper key file.
error-remote-paper-requires-admin = Only admins of { $org } add paper devices.
error-remote-paper-device-inactive = The paper device { $device } is not active in { $org }.
error-remote-paper-other-user = Device { $device } belongs to another person; a paper device approves and revokes only its owner's devices.
error-remote-paper-outcome-unknown = It is not known whether the paper device { $device } was added. { $path } was kept: if 'pasejo org devices' lists the device, the file holds its keys; otherwise delete the file.
remote-scim-token-created = Created SCIM token { $id }. It is printed below once and cannot be shown again.
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = No live SCIM tokens.
remote-scim-token-revoked = Revoked SCIM token { $id }.
remote-webhook-set = The organization's webhook posts to { $url }.
remote-webhook-secret = Store the signing secret printed below now; it cannot be shown again.
remote-webhook-line = { $url }  created { $created }  secret generated { $rotated }
remote-no-webhook = The organization has no webhook.
remote-webhook-removed = Removed the organization's webhook; no further events are sent to it.
remote-webhook-rotated = Generated a new signing secret, printed below once; the previous secret no longer signs deliveries.
remote-invitation-created = Created invitation { $id }, valid until { $expires }. Its token is printed below once and cannot be shown again.
remote-invitation-usage = Pass the token on with the fingerprint { $fingerprint }. Someone with an account opens { $url }/console/#invitation=TOKEN or runs: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN. Someone new signs up at { $url }/auth/signup?invitation=TOKEN, which uses the token up, then opens the organization in the console at { $url }/console/ or runs: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = No invitations.
remote-invitation-revoked = Revoked invitation { $id }.
remote-invitation-open = open
remote-invitation-used = used
remote-invitation-revoked-state = revoked
remote-invitation-expired = expired
remote-invitation-redeemed = Redeemed the invitation to { $org }; an admin adds you as a member.
remote-review-opened = Opened access review { $review } for store { $store }, due { $due }.
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = open
remote-review-state-complete = complete
remote-review-decision-keep = keep
remote-review-decision-revoke = revoke
remote-review-decision-pending = pending
remote-no-reviews = No access reviews.
remote-review-decided = Recorded '{ $decision }' for { $principal } in review { $review }.
remote-review-revokes-pending = Revoke decisions take effect when an organization admin or an admin of the store runs 'pasejo org actions --run'.

error-policy-device-file = Cannot read the device policy { $path }.
error-policy-unsupported = { $org } uses the policy { $policy }, which this pasejo does not know. Upgrade pasejo to read secrets of { $org } again.
error-policy-min-client-version = { $org } requires pasejo { $version } or later, and this is pasejo { $current }. Upgrade pasejo.
error-policy-key-protection-hardware = { $org } requires identities kept on a hardware key, and this device's identity is not.
error-policy-key-protection-verified = { $org } requires identities protected by a passphrase or a hardware key, and this device's identity is a plain file.
error-policy-unlock-max-seconds = { $org } allows unlocking for at most { $seconds } seconds.
error-policy-device-approval = { $org } requires comparing a device's fingerprint before approving it.
error-policy-clipboard-allowed = { $org } does not allow copying secrets to the clipboard.
error-policy-export-allowed = { $org } does not allow exporting or decrypting its stores.
error-policy-file-stores-allowed = { $org } does not allow file stores on an installation holding its stores.
error-policy-stdout-reveal-allowed = { $org } does not allow printing secret values; copy them with `pasejo secret show --clip` instead.
error-policy-offline-reads = { $org } does not allow offline copies of secret values.
error-policy-forbidden = The policy { $policy } of { $org } forbids this.
policy-source-organization = An admin set this in log entry { $seq } on { $date }.
policy-source-device = This computer's administrator set this.
policy-source-operator = The server's operator set this.
error-policy-assignment = { $setting } is not KEY=VALUE.
error-policy-invalid-key = { $policy } is not a policy name: names are lowercase letters, digits and underscores, starting with a letter.
error-policy-invalid-value = { $value } is not a valid value for the policy { $policy }.
error-policy-unknown-key = This pasejo does not know the policy { $policy }. Pass --server for a policy the server enforces.
error-policy-repeated-key = The policy { $policy } is named more than once.
policy-source-short-organization = log entry { $seq }, { $date }
policy-source-short-device = this computer
policy-source-short-operator = server operator
policy-source-short-default = default
policy-value-none = none
policy-direction-tightened = tightened
policy-direction-loosened = loosened
policy-direction-unchanged = unchanged
policy-direction-unknown = not comparable
policy-show-value = { $policy } = { $value } ({ $source })
policy-show-unsupported = { $policy }: unknown to this pasejo, so it refuses to release secrets until it is upgraded
policy-show-server = { $policy } = { $value } (enforced by the server)
policy-history-change = Log entry { $seq } on { $date }, signed by { $signers }:
policy-history-set =   set { $policy } = { $value } ({ $direction })
policy-history-unset =   unset { $policy } ({ $direction })
error-systemd-credential-not-a-socket = Standard input is not a connected unix socket. Run 'pasejo systemd-credential serve' from a socket unit with Accept=yes.
error-systemd-credential-output-is-connection = Standard output or standard error is the connection itself, so a log line would reach the unit as its credential. Set StandardOutput=journal and StandardError=journal in the service unit.
error-systemd-credential-unsupported-os = systemd credentials can only be served on Linux.
error-systemd-credential-address-absent = The peer is not bound to an abstract address, so it is not systemd loading a credential.
error-systemd-credential-address-malformed = The peer's address '{ $address }' is not the address systemd binds to load a credential.
error-systemd-credential-peer-unverifiable = Could not verify which unit the peer process runs in.
error-systemd-credential-peer-user = The peer runs as user { $peer }, not as user { $own }.
error-systemd-credential-cgroup-not-a-unit = The peer's control group '{ $cgroup }' is not a unit of this user's service manager.
error-systemd-credential-cgroup-mismatch = The peer asks for a credential of { $unit } but runs in the control group '{ $cgroup }'.
error-systemd-credential-not-allowed = The credential '{ $credential }' of { $unit } is not in the allowlist.
error-systemd-credential-ambiguous = The allowlist names the credential '{ $credential }' of { $unit } more than once.
error-systemd-credential-remote-store = The store '{ $store }' lives on a server; systemd credentials are served from file stores only.
error-systemd-credential-identity-passphrase-protected = Nobody can type the passphrase of an encrypted identity for a systemd credential. Use an unencrypted or plugin-backed identity for this store.
error-systemd-credential-write-failed = Could not send the credential '{ $credential }' to { $unit }.
error-systemd-credential-empty-secret = The secret for the credential '{ $credential }' of { $unit } is empty, and a unit cannot tell an empty credential from a missing one.
systemd-credential-released = Sent the credential '{ $credential }' to { $unit }.

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = Removed the passkey '{ $name }'. The relying party still accepts it until you delete it in your account there.
prompt-remove-passkey = Remove the passkey?
error-no-passkey-found = No passkey found at '{ $name }'
error-not-allowed-to-remove-passkey = Not allowed to remove the passkey at '{ $name }'
passkey-setting-allowed = The store accepts passkeys.
passkey-setting-allowed-prf = Every reader also gets the same PRF results from a passkey, so data a site encrypted with such a passkey opens for each of them.
passkey-setting-refused = The store refuses new passkeys.
passkey-setting-default-accepts = The store has no passkey setting and accepts passkeys while a single person reads it.
passkey-setting-default-refuses = The store has no passkey setting and refuses passkeys because more than one person reads it.
error-passkeys-refused = The store refuses passkeys, so nothing was written: { $names }. A passkey in a store is a credential every reader holds; run 'pasejo passkey setting allow' only if every reader may hold it.
passkey-shared-warning = Warning: more than one person reads this store, and each of them can sign in with these passkeys: { $names }. Removing a reader does not take a passkey back; only registering a new passkey at the relying party and deleting the old one there does. Every reader also gets the same PRF results from a passkey, so data a site encrypted with such a passkey opens for each of them.
error-invalid-passkey = The passkey '{ $name }' is unusable: { $reason ->
    [rp-id] its relying party is not a domain.
    [credential-id] its credential identifier is not 1 to 1023 bytes of base64url.
    [user-handle] its user handle is not 1 to 64 bytes of base64url.
    [user-name] a user name holds control characters or more than 1024 characters.
    [algorithm] its algorithm is none of ML-DSA-87, ML-DSA-65, ES256 and EdDSA.
    [prf] a PRF secret is not 32 bytes of base64url.
   *[key] its key is not a private key of its algorithm.
}
error-store-format = The store is written in a format this version of pasejo does not know, or its content contradicts its format. Update pasejo.
import-bitwarden-unreadable-passkeys = Warning: these logins were imported without their passkeys, which are not single ES256 passkeys: { $names }
export-passkeys-not-requested = These passkeys are not part of the export; pass --passkeys to export them with their private keys: { $names }
export-passkeys-unsupported = Warning: Bitwarden stores only ES256 passkeys, so these are not part of the export: { $names }
export-passkeys-prf-omitted = Warning: Bitwarden stores no PRF secrets, so these passkeys were exported without theirs: { $names }. Data a site encrypted with one of them does not open with the exported copy.
export-passkeys-warning = Warning: the export holds the private keys of { $count } passkeys. Anybody holding it can sign in with them.
export-google-csv-passkeys-omitted = Warning: Google's CSV format has no passkeys, so these are not part of the export: { $names }
remote-rotation-passkey = { $name }: passkey at { $rp_id }. Register a new passkey there and delete this one; pasejo cannot take it back.

## Secret Service
error-secret-service-no-collections = No store is exported to the Secret Service. List the stores to export under [[secret_service.collections]] in the configuration and name one of them as default in the [secret_service] table.
error-secret-service-no-default = The [secret_service] table names no default collection. Set default to one of the stores listed under [[secret_service.collections]].
error-secret-service-default-not-listed = The default collection '{ $store }' is not listed under [[secret_service.collections]].
error-secret-service-duplicate-collection = The store '{ $store }' is listed more than once under [[secret_service.collections]].
error-secret-service-remote-store = The store '{ $store }' lives on a server. The Secret Service exports only store files.
error-secret-service-unsupported-platform = The Secret Service is available on Linux only.
error-secret-service-name-taken = Another process owns org.freedesktop.secrets: { $owner }. Stop it, or start with --replace to take the name over.
error-secret-service-replace-refused = Another process owns org.freedesktop.secrets and does not allow it to be taken over: { $owner }. Stop that process, then start the Secret Service again.
secret-service-owner-unknown = an unknown process
error-secret-service-name-lost = Another process took org.freedesktop.secrets over, so the Secret Service stopped.
error-secret-service-bus = Could not serve on the D-Bus session bus.
error-secret-service-signal-handler = Could not install the handler that stops the Secret Service on interrupt.
error-secret-service-release-log-lock = Could not lock the Secret Service release log: { $path }
error-secret-service-release-log-no-data-dir = Could not determine the data directory for the Secret Service release log.
error-secret-service-release-log-failed = The access could not be recorded in the Secret Service release log, so it was refused.
error-secret-service-identity-passphrase-protected = The Secret Service cannot ask for the passphrase of an encrypted identity. Use an unencrypted or plugin-backed identity for this store.
error-secret-service-current-exe = Could not determine the path of this pasejo binary; pass --binary.
error-secret-service-no-home = Could not determine the home directory to install the Secret Service files in.
secret-service-serving = Serving org.freedesktop.secrets on the session bus.
secret-service-unlocked = Unlocked the collection '{ $collection }'.
secret-service-unlock-failed = Could not unlock the collection '{ $collection }': { $reason }
secret-service-locked-requested = Locked the collection '{ $collection }' on request.
secret-service-locked-idle = Locked the collection '{ $collection }' after it was idle.
secret-service-locked-screen-lock = Locked the collection '{ $collection }' because the screen locked.
secret-service-locked-sleep = Locked the collection '{ $collection }' before the system went to sleep.
secret-service-locked-shutdown = Locked the collection '{ $collection }' because the Secret Service stops.
secret-service-push-failed = The push hooks of the store '{ $store }' failed: { $error }
secret-service-install-written = Wrote '{ $path }'
secret-service-install-hint = Neither file is enabled. The D-Bus file starts the Secret Service when the first application asks for it; 'systemctl --user enable { $unit }' starts it with the graphical session instead.
secret-service-log-empty = The Secret Service has not released or changed any value yet.
secret-service-log-unreadable-lines = Unreadable lines skipped in the Secret Service release log: { $count }
secret-service-log-header-time = Time
secret-service-log-header-action = Action
secret-service-log-header-store = Store
secret-service-log-header-secret = Secret
secret-service-log-header-label = Label
secret-service-log-header-process = Process
secret-service-log-action-read = read
secret-service-log-action-create = create
secret-service-log-action-write = write
secret-service-log-action-delete = delete

transfer-secret-copied = Copied secret '{ $source_path }' from store '{ $source_store }' to '{ $target_path }' in store '{ $target_store }'
transfer-secret-moved = Moved secret '{ $source_path }' from store '{ $source_store }' to '{ $target_path }' in store '{ $target_store }'
transfer-one-time-password-copied = Copied one-time password '{ $source_path }' from store '{ $source_store }' to '{ $target_path }' in store '{ $target_store }'
transfer-one-time-password-moved = Moved one-time password '{ $source_path }' from store '{ $source_store }' to '{ $target_path }' in store '{ $target_store }'
transfer-target-readers = Store '{ $target_store }' has other readers than store '{ $source_store }': { $readers }
error-transfer-same-store-file = Stores '{ $source_store }' and '{ $target_store }' use the same file '{ $path }'. Copy within one store by leaving out --to-store.
error-transfer-source-kept = Wrote '{ $target_path }' to store '{ $target_store }', but could not remove '{ $source_path }' from store '{ $source_store }': the entry now exists in both stores.

docker-credential-refused = pasejo did not release a registry login; the reason is on standard error.
docker-credential-read-only = pasejo saves and removes no registry logins. Edit the secret with pasejo instead.
docker-credential-failed = Could not answer the registry login request from store '{ $store }': { $error }
docker-credential-several-matches = Several secrets in store '{ $store }' name registry '{ $registry }': { $names }. Keep its pasejo-registry field in one of them.
docker-credential-needs-confirmation = Secret '{ $name }' in store '{ $store }' asks for a confirmation before it is filled, which is not possible for a registry login.
docker-credential-no-username = Secret '{ $name }' in store '{ $store }' names a registry and no username, which a registry login needs.
docker-credential-store-in-pull-hook = A pull hook of store '{ $store }' asks for a registry login of the same store, which stays locked while the hook runs. Keep that login in another store.

git-credential-store-in-pull-hook = A pull hook of store '{ $store }' asks git for a credential of the same store, which stays locked while the hook runs. Keep the credential of that remote in another store.
git-credential-failed = Could not answer git from store '{ $store }': { $error }
git-credential-several-matches = Several secrets in store '{ $store }' match '{ $host }': { $names }. Name the user in the remote's URL or in credential.<url>.username to choose one.
git-credential-needs-confirmation = Secret '{ $name }' in store '{ $store }' asks for a confirmation before it is filled, which is not possible for git.
git-credential-unsafe-value = Secret '{ $name }' in store '{ $store }' holds a line break or a NUL character in its username or password, which git cannot receive.

# File-store integrity
error-store-changed = The store '{ $store }' changed in ways this device did not make, so pasejo neither reads nor writes it:
error-store-changed-in-merge = The other version of the store '{ $store }' changed in ways this device did not make, so the merge stops:
error-store-changed-hint = If you trust the change, run 'pasejo store ack --store { $store }'. Otherwise restore the store file from its history, for example with 'git revert'.
error-store-unconfirmed = The store '{ $store }' was added from an existing file and nobody confirmed its recipients on this device yet. Run 'pasejo store ack --store { $store }' to review them.
store-changed-recipient-added = recipient added: { $recipient }
store-changed-recipient-removed = recipient removed: { $recipient }
store-changed-store-key-missing = its store key is missing: a pasejo release older than this one rewrote the store, or somebody wrote it from scratch
store-changed-store-key-replaced = its store key was replaced: somebody who never read this store wrote it, or another device removed a recipient
store-changed-rolled-back = it went back from generation { $pinned } to { $found }
error-pin-unreadable = Could not read the pinned state of a store: { $path }
error-pin-unwritable = Could not write the pinned state of a store: { $path }
store-ack-recipients = The store '{ $store }' is encrypted to:
store-ack-changes = The store '{ $store }' changed since this device last saw it:
store-ack-other-version = A merge refused another version of the store '{ $store }', which changed:
prompt-store-ack = Trust the store '{ $store }' as shown?
store-ack-success = The store '{ $store }' is trusted as shown
store-ack-nothing = The store '{ $store }' matches what this device saw last; nothing to acknowledge
error-store-ack-declined = The store '{ $store }' stays untrusted
error-store-ack-needs-yes = Without a terminal, pass --yes to trust the store '{ $store }'
store-add-unconfirmed = The store file exists already: confirm its recipients with 'pasejo store ack --store { $store }' before using it
error-file-store-not-a-store = There is no file store here.
error-file-store-unknown-format = This file store has a format this release of pasejo does not know. Upgrade pasejo.
error-file-store-format-changed = The FORMAT file of this store was removed or replaced since this device last opened it. Somebody may have tampered with the store: restore the file from a backup or from another device.
error-file-store-occupied = { $path } exists already and is not an empty directory. Choose another place for the store.
error-file-store-missing-keys = This device has no keys for the store{ $known ->
        [yes] { " " }(key epoch { $epoch })
       *[no] { "" }
    }. Wait until all files of the store have arrived. If that does not help, ask the person who gave you access to give this device the keys again.
error-file-store-genesis-mismatch = The store was founded by somebody else than this device expects. Do not use it before you compared its fingerprint with the person who founded it.
error-file-store-ambiguous-genesis = The files hold the beginnings of more than one store. Get the fingerprint of the right one from the person who founded it.
error-file-store-forked = The store's record of who has access has { $count } branches that contradict each other. Ask the people who changed access last which branch is right, and continue on that one.
error-file-store-pin-gone = Entry { $seq } of the store's record of who has access was there when this device last opened the store, and is gone. Either its author withdrew it or somebody rolled the store back. Ask them before you accept the store as it is.
error-file-store-pinned-version-gone = A version of the store this device has seen is gone. Somebody may have rolled the store back: restore the missing files, or accept the store as it is after you asked the others who use it.
error-file-store-withheld = Entries before entry { $seq } of the store's record of who has access are missing. Wait until all files have arrived. If that does not help, the person using device { $device } has to bring the missing files.
error-file-store-newer-log = Entry { $seq } of the store's record of who has access was written by a newer release of pasejo or follows an entry that was, so this release cannot open the store. Upgrade pasejo.
error-file-store-keys-differ = The store's keys of epoch { $epoch } are not the ones its record of who has access names. Ask an admin of the store to give this device the keys again.
error-file-store-not-entitled = This device has no access to the store any more. An admin of the store can give it access again.
error-file-store-read-only = { $reason ->
        [keyholder] These keys open the store for reading only. Use a device of a person with write access to change it.
        [names] This device may read the names in the store, but no values. Use another device to change the store.
        [paper] A paper key does not change a store. Use another device.
       *[role] You may read this store but not change it. An admin of the store can give you write access.
    }
error-file-store-foreign-branch = Somebody else changed who has access to the store at the same time, and both changes contradict each other. The store can be read, and nobody should write to it until one of the two authors withdraws their change.
error-file-store-files-missing = Files of the store have not arrived yet. Wait until the sync has finished, then try again.
error-file-store-rotation-due = Somebody who lost access to the store may still have its keys, so nothing is written until they are replaced. These people can do that: { $people }.
error-file-store-rotation-due-no-admin = Somebody who lost access to the store may still have its keys, and the store has no admin who could replace them. These people can appoint one: { $people }.
error-file-store-unseen-rotation = { $count ->
        [one] One file of the store belongs
       *[other] { $count } files of the store belong
    } to keys this device does not have, so nothing is written: somebody may have lost access without this device knowing it, or two admins may have replaced the keys at the same time. Wait until all files have arrived, or ask an admin of the store to give this device the keys.
error-file-store-newer-release = { $count ->
        [one] One entry of the store's log was written by a newer release of pasejo or follows
       *[other] { $count } entries of the store's log were written by a newer release of pasejo or follow
    } an entry that was, so nothing is written: this release cannot tell who has access to the store. Upgrade pasejo.
error-file-store-only-waiting = The people who wrote this store have lost the right to do so, and nobody has taken over their versions yet. Choose the version to continue from.
error-file-store-not-waiting = The chosen version does not wait to be taken over. Open the store again.
error-file-store-lookup-missing = The value of '{ $name }' has not arrived yet, and writing now would lose its search fields. Wait until the sync has finished, then try again.
error-file-store-object-missing = The value of '{ $name }' has not arrived yet. Wait until the sync has finished, then try again.
error-file-store-open-again = The store's keys were replaced while it was open. Open the store again.
error-file-store-unsafe = { $path } in the store is a link or another special file. pasejo follows none of them: find out who put it there and remove it.
error-file-store-too-many-files = The store holds more files than pasejo reads. { $junk } of them can never count, and { $unproven } cannot be placed by this device. Remove the first after you looked at them, and the others only after you asked everybody who uses the store.
error-file-store-outgrown = The store has outgrown what this release of pasejo reads. Upgrade pasejo.
error-file-store-too-many-wrappings = The key files for this device give no keys of use, and there are more than pasejo tries at once. { $junk } of them can never give any, and { $unproven } may belong to somebody whose files are still on their way. Remove the first after you looked at them, and the others only if nobody can say where they come from. Then try again.
error-file-store-too-large = { $part } would grow to { $size } bytes, and a store takes at most { $limit } there. Nothing was written.
error-file-store-io = The store's file { $path } could not be read or written: { $reason }
