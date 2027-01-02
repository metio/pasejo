# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## Destinatarios

recipient-added = Destinatario para '{ $public_key }' añadido
recipient-removed = Destinatario para '{ $public_key }' eliminado
recipient-does-not-exist-ignored = El destinatario para '{ $public_key }' no existe en el almacén – se omite
recipient-unsupported-key-skipped = Se omite la clave de { $provider } de tipo '{ $key_type }' del usuario '{ $username }': age no puede cifrar para ella

## Secretos

secret-added = Secreto añadido en '{ $secret_path }'
secret-edited = Secreto editado en '{ $secret_path }'
secret-unchanged = El secreto en '{ $secret_path }' no se modificó
secret-generated = Secreto generado en '{ $secret_path }'
secret-copied = Secreto copiado de '{ $source_path }' a '{ $target_path }'
secret-moved = Secreto movido de '{ $source_path }' a '{ $target_path }'
secret-removed = Secreto eliminado en '{ $secret_path }'
secret-show-as-qrcode = Mostrando secreto en '{ $secret_path }' como código QR
secret-show-as-text = Mostrando secreto en '{ $secret_path }' como texto
secret-copy-into-clipboard = Secreto '{ $secret_path }' copiado al portapapeles — se borrará en { $duration } (Ctrl-C para borrar ahora)

## Contraseñas de un solo uso

one-time-password-added = Contraseña de un solo uso añadida en '{ $password_path }'
one-time-password-copied = Contraseña de un solo uso copiada de '{ $source_path }' a '{ $target_path }'
one-time-password-moved = Contraseña de un solo uso movida de '{ $source_path }' a '{ $target_path }'
one-time-password-removed = Contraseña de un solo uso eliminada en '{ $password_path }'
one-time-password-show = Mostrando contraseña de un solo uso en '{ $password_path }'
one-time-password-copy-into-clipboard = Contraseña de un solo uso '{ $password_path }' copiada al portapapeles — se borrará en { $duration } (Ctrl-C para borrar ahora)

## Identidades

identity-added = Identidad con archivo '{ $identity_file }' añadida
identity-removed = Identidad con archivo '{ $identity_file }' eliminada
no-identities-exist-yet = Aún no hay identidades en el almacén '{ $store_name }'. Por favor, añada una con 'pasejo identity add ...'.

## Almacenes

store-add-success = Almacén '{ $store_name }' añadido en '{ $store_path }'
store-set-default = El almacén '{ $store_name }' ahora es el predeterminado
store-remove-success = Almacén '{ $store_name }' eliminado
store-remove-success-with-data = Almacén '{ $store_name }' eliminado y su archivo de datos cifrado borrado

## Ejecución de hooks

execute-pull-hooks = Ejecutando hooks de pull para el almacén '{ $store_name }'
execute-push-hooks = Ejecutando hooks de push para el almacén '{ $store_name }'
hook-run-nothing-selected = Nada que ejecutar: use --pull o --push para seleccionar qué hooks ejecutar.
export-plaintext-warning = Advertencia: la exportación contiene todos los secretos en texto plano.
store-has-classic-recipients = El almacén '{ $store_name }' está cifrado para el destinatario clásico '{ $recipient }': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.
export-hotp-omitted = Advertencia: Bitwarden no puede almacenar contraseñas de un solo uso HOTP, por lo que estas no forman parte de la exportación: { $names }
export-orphaned-otp-omitted = Advertencia: estas contraseñas de un solo uso no tienen un secreto con el mismo nombre y no forman parte de la exportación: { $names }
export-written-to-file = Exportación escrita en '{ $path }'
export-google-csv-no-password-omitted = Advertencia: estos secretos no tienen contraseña y no forman parte de la exportación: { $names }
export-google-csv-no-url = Advertencia: estos secretos no tienen URL, y el Gestor de contraseñas de Google omite esas filas al importar el archivo: { $names }
export-google-csv-otp-omitted = Advertencia: el Gestor de contraseñas de Google no puede guardar contraseñas de un solo uso, por lo que estas no forman parte de la exportación: { $names }
import-finished = Secretos importados: { $count }
import-skipped-existing = Estos secretos ya existen y se han conservado: { $names }
import-bitwarden-not-logins = Advertencia: estos elementos no son inicios de sesión y se han omitido: { $names }
import-bitwarden-no-password = Advertencia: estos inicios de sesión no tienen contraseña y se han omitido: { $names }
import-store-nested-recipients = Advertencia: estos directorios tienen destinatarios propios, que no se han trasladado, por lo que cualquier destinatario del almacén puede leer ahora sus secretos: { $directories }
import-store-recipients-not-carried = Advertencia: el almacén está en un servidor de pasejo, por lo que los destinatarios de '{ $path }' no se han trasladado.

## Conflictos de fusión

merge-conflict-recipient-names = Conflicto de fusión para destinatario con clave pública '{ $public_key }': los nombres '{ $first_name }' y '{ $second_name }' difieren
merge-conflict-recipient-removed-and-renamed = Conflicto de fusión para destinatario con clave pública '{ $public_key }': el destinatario fue eliminado en una versión y renombrado a '{ $new_name }' en la otra
merge-conflict-values = Conflicto de fusión para { $value_type } en '{ $secret_path }': los valores difieren entre las dos versiones
merge-conflict-removed-and-modified = Conflicto de fusión para { $value_type } en '{ $secret_path }': { $value_type } fue eliminado en una versión y modificado en la otra

## Salida de listas (stdout)

list-global-identity = global: { $identity_file }
list-store-identity = almacén: { $identity_file }
list-store-identity-also-global = almacén: { $identity_file } (también registrada globalmente)
list-global-pull-hook = pull global: { $command }
list-global-push-hook = push global: { $command }
list-store-pull-hook = pull almacén: { $command }
list-store-push-hook = push almacén: { $command }
list-store = { $is_default ->
    [true] { $store_name }: { $store_path } (predeterminado)
   *[false] { $store_name }: { $store_path }
  }
password-strength = { $secret_path }: { $score }/100
secret-search-match =
    { $key }:
    { $value }

## Portapapeles

clipboard-read-for-compare-failed = No se pudo leer el portapapeles para comparar: { $error }
clipboard-ctrlc-handler-install-failed = No se pudo instalar el manejador de Ctrl-C: { $error }. El portapapeles solo se borrará tras el tiempo de espera configurado.
clipboard-clear-failed = No se pudo borrar el portapapeles: { $error }
clipboard-manual-clear-required = El portapapeles no se pudo borrar automáticamente — por favor, bórrelo manualmente ahora.
clipboard-notification-dispatch-failed = No se pudo mostrar la notificación de borrado del portapapeles: { $error }
clipboard-drop-clear-failed = No se pudo borrar el portapapeles durante la limpieza: { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] Portapapeles borrado (cancelado)
   *[false] Portapapeles borrado
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] Portapapeles intacto (copió otra cosa) (cancelado)
   *[false] Portapapeles intacto (copió otra cosa)
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] Portapapeles borrado (no se pudo verificar el contenido) (cancelado)
   *[false] Portapapeles borrado (no se pudo verificar el contenido)
  }
clipboard-notification-failed = { $cancelled ->
    [true] ¡No se pudo borrar el portapapeles! Por favor, bórrelo manualmente. (cancelado)
   *[false] ¡No se pudo borrar el portapapeles! Por favor, bórrelo manualmente.
  }

## Indicaciones

prompt-enter-secret = Introducir secreto para { $secret_path }:
prompt-could-not-read-secret = No se pudo leer el secreto para { $secret_path }
error-editor-launch-failed = No se pudo iniciar el editor '{ $editor }'
error-editor-exited-unsuccessfully = El editor '{ $editor }' no terminó correctamente, por lo que el secreto no se modificó
error-editor-file-not-utf8 = El secreto editado no es UTF-8 válido
error-editor-file-create-failed = No se pudo crear un archivo temporal para el editor en '{ $path }'
editor-file-in-temp-dir = No están disponibles ni $XDG_RUNTIME_DIR ni /dev/shm, por lo que el secreto se escribe en un archivo en '{ $path }' mientras el editor está abierto. Ese directorio puede estar almacenado en disco.
editor-file-cleanup-failed = No se pudo sobrescribir y eliminar el archivo temporal del editor '{ $path }': { $error }
error-editor-exited-with-status = El editor '{ $editor }' terminó con el estado { $code }, por lo que el secreto no se modificó
error-editor-killed-by-signal = El editor '{ $editor }' fue terminado por la señal { $signal }, por lo que el secreto no se modificó
error-editor-interrupted = pasejo fue interrumpido mientras el editor '{ $editor }' estaba abierto, por lo que el secreto no se modificó
error-editor-file-missing = El editor eliminó el archivo que contenía el secreto, por lo que el secreto no se modificó
error-editor-file-replaced = El editor reemplazó el archivo que contenía el secreto por algo que no es un archivo normal, por lo que el secreto no se modificó
error-editor-file-read-failed = No se pudo leer el secreto editado de '{ $path }'
error-editor-secret-empty = El secreto editado está vacío, por lo que no se guardó nada. Use 'pasejo secret remove' para eliminar un secreto.
editor-ctrlc-handler-install-failed = No se pudo instalar el manejador de Ctrl-C: { $error }. Pulsar Ctrl-C con el editor abierto termina pasejo sin eliminar el archivo temporal.
prompt-overwrite-secret = ¿Sobrescribir el secreto existente?
prompt-remove-secret = ¿Eliminar el secreto existente?
prompt-overwrite-one-time-password = ¿Sobrescribir la contraseña de un solo uso existente?
prompt-remove-one-time-password = ¿Eliminar la contraseña de un solo uso existente?

## Mensajes de error

error-cannot-get-user-confirmation = No se puede obtener la confirmación del usuario
error-no-confirmation-from-non-terminal = No se puede obtener la confirmación del usuario desde una entrada no terminal. Use --force para omitir la confirmación.
error-could-not-load-configuration = No se pudo cargar la configuración
error-store-does-not-exist = El almacén con nombre '{ $store_name }' no existe en la configuración
error-invalid-line-number = '{ $input }' no es un número de línea válido
error-line-number-must-not-be-zero = El número de línea no debe ser 0. Use 1 para la primera línea, -1 para la última
error-invalid-count = '{ $input }' no es un recuento válido
error-count-must-not-be-zero = El recuento no debe ser 0. Use 1 para omitir la primera línea
error-file-does-not-exist = El archivo '{ $input }' no existe
error-secret-already-exists = El secreto ya existe en { $secret_path }. Use --force para sobrescribirlo.
error-secret-already-exists-overwrite-or-inplace = El secreto ya existe en { $secret_path }. Use --force para sobrescribirlo completamente o --inplace para modificar solo su primera línea.
error-password-length-zero = La longitud de la contraseña no puede ser 0
error-password-length-too-short = La longitud de la contraseña es demasiado corta para los tipos de caracteres requeridos
error-password-no-character-kinds = Debe habilitarse al menos un tipo de carácter
error-password-generation-failed = No se puede generar una contraseña: { $reason }
error-no-secret-found = No se encontró ningún secreto en '{ $secret_path }'
error-not-allowed-to-remove-secret = No se permite eliminar el secreto en { $secret_path }. Use --force para sobrescribirlo.
error-secret-does-not-exist-for-edit = El secreto en { $secret_path } no existe. Use 'pasejo secret add' para crearlo.
error-one-time-password-already-exists = La contraseña de un solo uso ya existe en { $password_path }. Use --force para sobrescribirla.
error-not-allowed-to-remove-one-time-password = No se permite eliminar la contraseña de un solo uso en { $password_path }. Use --force para sobrescribirla.
error-no-one-time-password-found = No se encontró ninguna contraseña de un solo uso en '{ $password_path }'
error-invalid-one-time-password-secret = El secreto de la contraseña de un solo uso debe ser una cadena base32 no vacía (letras A-Z y dígitos 2-7)
error-invalid-otpauth-url = La URL otpauth no describe una contraseña de un solo uso válida
error-hotp-counter-exhausted = El contador HOTP ha alcanzado su valor máximo y no puede avanzar
error-no-store-in-configuration = No se encontró ningún almacén en la configuración. Ejecute 'pasejo store add ...' primero para añadir uno
error-unknown-store = El almacén '{ $store_name }' no existe en la configuración. Ejecute 'pasejo store list' para ver los almacenes configurados.
error-decrypt-requires-yes-i-know = Descifrado rechazado: esto imprimirá todos los secretos en texto plano en stdout. Pase --yes-i-know para confirmar.
error-no-store-or-global = No se encontró ningún almacén en la configuración y no se especificó la opción --global. Ejecute 'pasejo store add ...' primero para añadir uno
error-store-name-already-exists = El nombre del almacén ya existe. Por favor use un nombre diferente.
error-store-path-is-directory = No se puede usar un directorio como ruta del almacén. Por favor use una ruta de archivo.
error-cannot-create-store-path = No se puede crear la ruta del almacén. Por favor verifique la ruta y vuelva a intentarlo.
error-cannot-get-store-parent = No se puede obtener el directorio padre de la ruta del almacén. Por favor verifique la ruta y vuelva a intentarlo.
error-cannot-identify-store = No se puede identificar el almacén. Establezca un almacén predeterminado, use --store para especificar un almacén o use --global para establecer la identidad globalmente.
error-identity-file-already-added = valor no válido '{ $file }' para '--file <FILE>': el archivo ya se añadió como identidad
error-identity-file-not-known = valor no válido '{ $file }' para '--file <FILE>': el archivo no coincide con ninguna identidad conocida
error-identity-did-you-mean = ¿Quiso decir '{ $stored }'? Las rutas de identidad se comparan de forma exacta.
error-no-identity-files-to-decrypt = No hay archivos de identidad para descifrar. Añada al menos una identidad para completar la inicialización del almacén.
error-invalid-ssh-public-key-format = Formato de clave pública SSH no válido
error-username-empty = El nombre de usuario no debe estar vacío
error-username-contains-dotdot = Nombre de usuario no válido '{ $username }': no debe contener '..'
error-username-invalid-character = Nombre de usuario no válido '{ $username }': debe comenzar con una letra o dígito ASCII y contener solo letras ASCII, dígitos, '-', '_' y '.'
error-no-public-key-found-in-file = No se encontró ninguna clave pública en '{ $filename }'
error-no-public-keys-for-user = El usuario de { $provider } '{ $username }' no tiene claves SSH públicas para añadir como destinatarios
error-no-public-key-source = Debe especificar al menos una fuente para una clave pública
error-no-qrcode-found = No se encontró ningún código QR en '{ $qrcode }'
error-failed-to-decode-qrcode = Falló la decodificación del código QR en '{ $qrcode }'
error-qr-sandbox-failed = No se pudo ejecutar el decodificador de códigos QR en la zona de pruebas
error-qr-sandbox-child-signal = El decodificador de códigos QR fue terminado por la señal { $signal }
error-qr-sandbox-not-enforced = No se pudo aplicar la zona de pruebas del decodificador de códigos QR; el kernel en ejecución no admite Landlock
error-cannot-determine-store-name = No se puede determinar el nombre del almacén
error-cannot-parse-hook-command = No se puede analizar el comando: { $command }
error-empty-hook-command = Comando de hook vacío: { $command }
error-failed-to-run-hook = Falló la ejecución del hook { $command }
error-hook-failed-no-detail = el hook { $command } falló (salida { $exit })
error-hook-failed-with-detail = el hook { $command } falló (salida { $exit }): { $detail }
error-cannot-determine-store-parent-path = No se puede determinar el padre de la ruta del almacén { $path }
error-store-path-not-utf8 = No se puede sustituir %p en el token { $token }: la ruta del almacén { $path } no es UTF-8 válido
error-merge-conflict-recipients = Conflicto de fusión detectado en los destinatarios. Por favor, resuélvalo manualmente.
error-merge-conflict = Conflicto de fusión detectado en { $value_type }s. Por favor, resuélvalo manualmente.
error-recipient-not-found-in-store = Destinatario no encontrado en el almacén
error-cannot-remove-last-recipient = No se puede eliminar el último destinatario del almacén. Añada un nuevo destinatario antes de eliminar este.
error-recipients-mix-post-quantum-and-classic = El destinatario poscuántico '{ $post_quantum }' no se puede combinar con el destinatario clásico '{ $classic }': quien rompa la clave del destinatario clásico podría descifrar el almacén. Sustituya todos los destinatarios a la vez con 'pasejo recipient add --replace ...'.
error-replacement-locks-identities-out = Ninguna identidad del almacén puede descifrar el almacén cifrado para los nuevos destinatarios, así que el almacén no se ha modificado. Añada primero la identidad de uno de los nuevos destinatarios con 'pasejo identity add ...'.
error-classic-recipient-needs-allow-classic = El destinatario '{ $recipient }' es clásico: quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Use un destinatario poscuántico (age1pq1..., age1tagpq1...) o acepte un almacén clásico con '--allow-classic'.
error-cannot-decrypt-common-ancestor-store = No se puede descifrar el almacén ancestro común
error-cannot-decrypt-current-version-store = No se puede descifrar el almacén de la versión actual
error-cannot-decrypt-other-version-store = No se puede descifrar el almacén de la otra versión
error-cannot-read-file = No se puede leer el archivo en '{ $path }'
error-import-csv-unreadable = El archivo no es un archivo CSV legible.
error-import-csv-missing-column = El archivo no tiene una columna { $column }.
error-import-csv-duplicate-column = El archivo tiene más de una columna { $column }.
error-import-csv-missing-password = Estas filas no tienen contraseña (líneas { $lines }). No se ha importado nada.
error-import-csv-line-break = Estas filas tienen un salto de línea en el nombre, la URL, el usuario o la contraseña (líneas { $lines }). No se ha importado nada.
error-import-csv-missing-name = Estas filas no tienen ni nombre ni una URL con host (líneas { $lines }). No se ha importado nada.
error-import-secrets-exist = Estos secretos ya existen: { $names }. Use --force para sobrescribirlos o --skip-existing para conservarlos. No se ha importado nada.
error-import-bitwarden-unreadable = El archivo no es una exportación JSON de Bitwarden legible.
error-import-bitwarden-encrypted = El archivo es una exportación cifrada de Bitwarden. Exporte de nuevo la caja fuerte en el formato JSON sin cifrar.
error-import-missing-password = Estas entradas no tienen contraseña: { $entries }. No se ha importado nada.
error-import-line-break = Estas entradas tienen un salto de línea en el nombre, la URL, el usuario, la contraseña o la contraseña de un solo uso: { $entries }. No se ha importado nada.
error-import-missing-name = Estas entradas no tienen ni nombre ni una URL con host: { $entries }. No se ha importado nada.
error-import-invalid-otp = Estos secretos tienen una contraseña de un solo uso que no es una URL otpauth válida: { $names }. No se ha importado nada.
error-import-store-empty = '{ $path }' no contiene archivos { $extension }. No se ha importado nada.
error-import-store-cannot-decrypt = No se puede descifrar '{ $path }'. No se ha importado nada.
error-import-store-not-text = El contenido descifrado de '{ $path }' no es texto UTF-8. No se ha importado nada.
error-import-gpg-not-started = No se puede ejecutar '{ $program }'. Instale GnuPG o indique su programa con --gpg. No se ha importado nada.
error-import-gpg-failed = gpg no ha podido descifrar '{ $path }' (código de salida { $code }). No se ha importado nada.
error-downloading-public-key-failed = Falló la descarga de la clave pública desde { $provider }
error-download-user-not-found = { $provider } no tiene ningún usuario '{ $username }'
error-download-rate-limited = { $provider } limitó la frecuencia de la solicitud; espera un momento e inténtalo de nuevo
error-download-server-error = { $provider } devolvió un error (HTTP { $status })
error-download-timeout = Se agotó el tiempo de espera al descargar la clave pública desde { $provider }; comprueba tu conexión o aumenta key-download-timeout-seconds
error-cannot-determine-parent-directory = No se puede determinar el directorio padre de { $path }
error-failed-to-create-directory = Falló la creación del directorio { $path }
error-failed-to-write-file = Falló la escritura de { $path }
error-failed-to-fsync-file = Falló fsync en { $path }
error-failed-to-rename-file = Falló el renombrado de { $from } a { $to }
error-failed-to-create-file = Falló la creación de { $path }
error-could-not-resolve-config-path = No se pudo resolver la ruta absoluta de la configuración
error-could-not-determine-config-path = No se pudo determinar la ruta de configuración
error-could-not-resolve-store-path = No se pudo resolver la ruta absoluta del almacén
error-could-not-create-config-dir = No se pudo crear el directorio de configuración
error-could-not-migrate-legacy-config = No se pudo migrar el archivo de configuración heredado
error-could-not-move-file = No se pudo mover el archivo
error-could-not-copy-file = No se pudo copiar el archivo
error-could-not-remove-source-after-copy = No se pudo eliminar el archivo fuente después de copiarlo
error-could-not-read-configuration = No se pudo leer la configuración
error-could-not-serialize-migrated-config = No se pudo serializar la configuración migrada
error-could-not-store-configuration = No se pudo almacenar la configuración
error-could-not-load-migrated-config = No se pudo cargar la configuración migrada
error-could-not-serialize-configuration = No se pudo serializar la configuración
error-config-not-valid-toml = El archivo de configuración en { $path } no es TOML válido
error-config-invalid-integer = Valor '{ $value }' no válido para la opción '{ $option }': se esperaba un entero no negativo
error-config-invalid-boolean = Valor '{ $value }' no válido para la opción '{ $option }': se esperaba uno de true, false, 1, 0, yes, no, y, n
error-could-not-open-store-for-lock = No se pudo abrir el archivo del almacén para bloquearlo: { $path }
error-could-not-acquire-store-lock = No se pudo adquirir el bloqueo del archivo del almacén: { $path }
error-store-lock-wait-timed-out = Se agotó el tiempo de espera del bloqueo del archivo del almacén: { $path }
error-cannot-encrypt-store = No se puede cifrar el almacén
error-failed-to-run-command = Falló la ejecución del comando { $binary }
error-command-exited-with = El comando { $binary } terminó con { $exit }
error-no-field-found = El secreto '{ $secret_path }' no tiene el campo '{ $field }'
error-no-line-found = El secreto '{ $secret_path }' no tiene la línea { $line }
error-value-unresolved = No se puede resolver el valor de '{ $name }'
error-env-assignment-invalid = '{ $input }' no tiene la forma VARIABLE=SECRETO
error-env-field-assignment-invalid = '{ $input }' no tiene la forma VARIABLE=SECRETO=CAMPO
error-env-variable-name-invalid = '{ $variable }' no es un nombre de variable de entorno válido. Use letras, dígitos y guiones bajos, y no empiece con un dígito
error-env-variable-duplicate = La variable de entorno { $variable } se asigna más de una vez
error-env-reference-line-and-field = La referencia para { $variable } define tanto 'line' como 'field'
error-resolve-input-invalid = No se pueden leer las referencias a secretos desde la entrada estándar
exec-value-too-short-to-redact = El valor de { $variable } tiene menos de { $length } caracteres y no se oculta
exec-value-short-may-match-other-output = El valor de { $variable } tiene menos de { $length } caracteres, por lo que puede coincidir con otra salida y reemplazarse allí
error-browser-host-requires-pipe = El host del navegador requiere una entrada estándar redirigida desde la extensión del navegador conectada. Ejecute este comando a través del manifiesto de mensajería nativa de su navegador, no directamente desde una terminal.
error-browser-store-file-missing = El archivo del almacén no existe: { $path }
error-browser-identity-passphrase-protected = El host del navegador no puede pedir la frase de contraseña de una identidad cifrada. Usa una identidad sin cifrar o respaldada por un plugin para este almacén.
prompt-browser-host-pinentry = PIN o frase de contraseña
prompt-passkey-verify-sign-in = iniciar sesión en { $rp_id } con la llave de acceso «{ $name }»
prompt-passkey-verify-create = crear una llave de acceso para { $rp_id }
error-browser-message-too-large = El mensaje de { $length } bytes supera el límite de mensajería nativa de { $limit } bytes
error-browser-response-too-large = La respuesta de { $length } bytes supera el límite de mensajería nativa de { $limit } bytes
error-browser-install-manifest-no-browser = Especifique al menos un --browser para el que instalar el manifiesto de mensajería nativa.
error-browser-install-manifest-needs-extension-id = El navegador '{ $browser }' requiere --extension-id porque los ID de extensión de los navegadores basados en Chromium se derivan de la clave pública de la extensión descomprimida.
error-browser-install-manifest-extension-id-multiple-browsers = --extension-id no puede combinarse con más de un --browser, porque cada navegador necesita su propio id de extensión. Ejecute el comando una vez por navegador.
error-browser-install-manifest-unsupported-os = La instalación de manifiestos de mensajería nativa no está soportada en '{ $os }'.
error-browser-install-manifest-registry-failed = No se pudo escribir la clave de registro de native-messaging '{ $key }'
error-browser-install-manifest-no-home-dir = No se pudo determinar el directorio personal del usuario.
error-browser-install-manifest-no-data-dir = No se pudo determinar el directorio de datos del usuario.
error-browser-install-manifest-no-current-exe = No se pudo determinar la ruta del binario de pasejo en ejecución.
browser-install-manifest-written = Manifiesto de mensajería nativa para '{ $browser }' escrito en '{ $path }'
browser-install-manifest-print-wrapper-note = Nota: el manifiesto impreso hace referencia al script envoltorio en '{ $path }', que este comando no instaló. Use --binary para hacer referencia a un ejecutable existente en su lugar.
error-browser-install-manifest-invalid-env = La entrada --env '{ $entry }' no tiene el formato KEY=VALUE.
error-browser-install-manifest-invalid-env-name = El nombre --env '{ $name }' no es un nombre de variable de entorno POSIX válido (debe comenzar con una letra o guion bajo y contener solo letras, dígitos y guiones bajos).
error-browser-install-manifest-invalid-env-value-windows = El valor --env de '{ $name }' no se puede escribir en el wrapper de Windows: contiene una comilla doble o un salto de línea.
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }' no es un nombre de host de mensajería nativa válido para { $browser }: debe estar formado por partes separadas por puntos de letras, dígitos y guiones bajos, en minúsculas para todos los navegadores excepto firefox.
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }' no es un ID de extensión válido: solo puede contener letras ASCII, dígitos, '@', '.', '_', '-' y llaves.
error-provider-requires-pipe = pasejo provider se comunica con secretspec por la entrada y la salida estándar, y secretspec lo inicia. Ejecute 'pasejo provider register' una vez y luego seleccione pasejo en secretspec con un URI de proveedor pasejo://.
error-provider-session-failed = La sesión del proveedor de secretspec ha fallado.
error-provider-register-invalid-scheme = '{ $scheme }' no es un esquema de proveedor de secretspec válido: debe empezar por una letra minúscula y contener solo letras minúsculas, dígitos y '-'.
error-provider-register-no-directory = No se pudo determinar el directorio del que secretspec lee los registros de proveedores.
error-provider-register-write-failed = No se pudo escribir el registro de proveedor de secretspec { $path }
provider-register-writable-directory = secretspec rechaza este registro mientras el grupo u otros puedan escribir en { $path }; 'chmod go-w "{ $path }"' lo corrige.
provider-register-foreign-directory = secretspec rechaza este registro mientras { $path } pertenezca a un usuario distinto de usted y de root.
provider-register-writable-executable = secretspec se niega a iniciar { $path } mientras el grupo u otros puedan escribir en ese archivo; 'chmod go-w "{ $path }"' lo corrige.
provider-registered = pasejo se registró en secretspec para los URI de proveedor { $scheme }:// en { $path }
error-identity-passphrase-needs-terminal = Todas las identidades de este almacén están protegidas por una frase de contraseña, y aquí nada puede pedirla. Use una identidad sin cifrar o basada en un plugin para este almacén.
error-identity-passphrase-needs-pinentry = Todas las identidades de este almacén están protegidas por una frase de contraseña. Sin un terminal en stderr, pasejo la pide a través de pinentry, y no se encontró ningún pinentry. Instale pinentry, defina PINENTRY_PROGRAM o ejecute el comando en un terminal.
error-browser-release-log-lock = No se pudo bloquear el registro de entregas al navegador: { $path }
error-browser-release-log-no-data-dir = No se pudo determinar el directorio de datos del registro de entregas al navegador.
error-browser-release-log-failed = No se pudo anotar la entrega en el registro de entregas al navegador, así que no se enviaron las credenciales.
error-browser-caller-not-allowed = La extensión del navegador '{ $caller }' no puede usar este host de pasejo. Ejecute `pasejo browser install-manifest` para esta extensión o añádala con --allowed-caller.
error-browser-caller-unnamed = El navegador no indicó qué extensión inició este host de pasejo, por lo que no se puede comprobar con --allowed-caller.
browser-log-empty = Todavía no se han entregado credenciales a ningún navegador.
browser-log-unreadable-lines = Líneas ilegibles omitidas del registro de entregas al navegador: { $count }
browser-log-header-time = Hora
browser-log-header-domain = Dominio
browser-log-header-store = Almacén
browser-log-header-secret = Secreto
browser-log-header-caller = Solicitante
browser-log-header-kind = Tipo
browser-log-kind-password = contraseña
browser-log-kind-passkey = llave de acceso
browser-log-kind-passkey-prf = llave de acceso (PRF)

## Remote stores
error-invalid-date = '{ $value }' no es una fecha con el formato AAAA-MM-DD.
error-invalid-webhook-url = '{ $value }' no es una URL http o https.
error-remote-actions-failed = Algunas acciones pendientes fallaron.
error-remote-bad-request = El servidor no aceptó la solicitud.
error-remote-checkpoint-key-changed = La clave de checkpoint de { $url } difiere de la fijada en el primer inicio de sesión. Es posible que el servidor haya sido sustituido; consulte a sus operadores antes de volver a iniciar sesión.
error-remote-concurrent-change = Otra persona cambió '{ $name }' al mismo tiempo. Ejecute el comando de nuevo para aplicar su cambio a la nueva versión.
error-remote-conflict = El servidor tiene una versión más reciente. Ejecute el comando de nuevo.
error-remote-attestation-file = { $reason ->
        [unreadable] { $file } no contiene certificados PEM.
        [length] { $file } debe contener exactamente dos certificados: la atestación de la ranura de la YubiKey y después el certificado propio de la YubiKey de la ranura f9.
        [foreign] La atestación de { $file } corresponde a una clave distinta del destinatario { $recipient }.
       *[invalid] La atestación de { $file } no se verifica con los anclajes PIV de Yubico.
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient } no es un destinatario de age-plugin-yubikey, así que ninguna YubiKey puede atestarlo.
        [unsupported] Este pasejo se compiló sin soporte para YubiKey. Registra la atestación con ykman y pásala con --attestation.
        [no-yubikey] No se pudo alcanzar ninguna YubiKey por PC/SC para atestar { $recipient }.
        [no-slot] Ninguna YubiKey conectada guarda la clave de { $recipient }.
        [refused] La YubiKey que guarda { $recipient } no atestó su ranura.
        [foreign] La YubiKey atestó una clave distinta de la del destinatario { $recipient }.
       *[invalid] La atestación de { $recipient } por la YubiKey no se verifica frente a las anclas PIV de Yubico.
    }
error-remote-device-attestation = { $device } no cumple la atestación que exige la organización: { $reason ->
        [missing] no presenta ninguna atestación de sus claves.
        [invalid] su atestación no se puede verificar.
        [foreign] su atestación nombra claves distintas de las suyas.
        [unbound] su atestación no vincula la mitad ML-KEM de su clave X-Wing.
        [software] su atestación no sitúa sus claves en hardware seguro.
       *[boot] no arrancó un sistema operativo que la organización acepte.
    }
error-remote-device-user-not-member = { $email } no es miembro de la organización. Añádalo primero con 'pasejo org role { $email } member'.
error-remote-approval-no-match = Ningún dispositivo pendiente tiene este código de aprobación o esta huella.
error-remote-fingerprint-mismatch = La huella no coincide. El servidor indica { $expected }.
error-remote-fingerprint-not-confirmed = La huella no se confirmó.
error-remote-fingerprint-required = Compare la huella { $expected } por otro canal y luego pásela con --fingerprint.
error-remote-forbidden = El servidor lo rechazó: no tiene permiso para esto.
error-remote-invalid-id = '{ $value }' no es un identificador válido.
error-remote-invalid-recipient = '{ $recipient }' no es un destinatario age al que el servidor pueda cifrar.
error-remote-login-denied = El inicio de sesión se denegó en el navegador.
error-remote-login-expired = El inicio de sesión no se aprobó a tiempo. Ejecute 'pasejo server login' de nuevo.
error-remote-needs-second-admin = Este cambio necesita la firma de un segundo administrador.
error-remote-no-data-dir = No existe un directorio de datos local para guardar las claves de este dispositivo. Defina PASEJO_DATA_DIR.
error-remote-no-org = No hay ninguna organización registrada. Ejecute 'pasejo org create' o 'pasejo org join'.
error-remote-no-recovery-recipient = La organización { $org } no tiene destinatario de recuperación.
error-remote-no-server = No hay ningún servidor registrado. Ejecute 'pasejo server login URL'.
error-remote-no-session = Este dispositivo no ha iniciado sesión.
error-remote-not-found = El servidor no conoce lo que se solicitó.
error-remote-outdated = Esta organización usa una versión de pasejo más reciente que esta. Actualice pasejo para trabajar con ella.
error-remote-server-outdated = Este servidor es demasiado antiguo para guardar con seguridad las claves nuevas de un almacén, así que no se ha cambiado nada. Su operador debe actualizar antes pasejo-server.
error-remote-rotating-device = Este dispositivo no podría abrir las claves que crearía, así que no se ha cambiado nada. Asígnele otra clave con 'pasejo server keys' o use el dispositivo de otro administrador del almacén.
error-remote-recovery-recipient = Las claves del almacén no se pueden cifrar para el destinatario de recuperación de la organización, así que no se ha cambiado nada. Ejecute esto donde esté instalado su complemento de age o sustitúyalo con 'pasejo org recovery set'.
error-remote-policy = La política { $policy } de la organización lo prohíbe.
error-remote-plan-limit = El plan de la organización no permite más. Un administrador puede cambiar el plan.
error-remote-plan-lapsed = La suscripción de la organización ha caducado. Es de solo lectura, salvo para revocar y retirar accesos y modificar entradas existentes de una en una, hasta que se vuelva a pagar.
error-remote-plan-lapsed-limit = La suscripción de la organización ha caducado y se han agotado las modificaciones de entradas existentes de hoy. Mañana habrá más, o en cuanto se vuelva a pagar.
error-remote-plan-disabled = La organización está desactivada porque su suscripción caducó. Hasta que se vuelva a pagar, sus administradores solo pueden usar 'pasejo org plan', 'pasejo org billing', 'pasejo org export' y 'pasejo org recover'.
error-remote-plan-not-reported = El servidor en { $url } no informa de los planes de las organizaciones.
error-remote-billing-no-portal = El servidor en { $url } no abre ningún portal de clientes.
error-remote-billing-no-subscription = Ninguna suscripción paga por esta organización.
error-remote-billing-unavailable = No se pudo abrir el portal de clientes. Inténtelo de nuevo más tarde.
remote-billing-overview = Portal de clientes: { $url }
remote-billing-subscription = Suscripción: { $url }
remote-billing-payment-method = Cambiar el método de pago: { $url }
remote-billing-cancel = Cancelar la suscripción: { $url }
remote-billing-notice = Estos enlaces inician sesión sin contraseña en el portal del proveedor de pagos y caducan pronto. Abra uno ahora y no los comparta con nadie.
remote-plan-name = Plan: { $plan }
remote-plan-none = Sin plan: el servidor no impone límites a esta organización.
remote-plan-unknown = El catálogo del servidor no contiene este plan, así que no se puede añadir nada hasta que el operador del servidor lo corrija.
remote-plan-phase = Estado: { $phase ->
    [active] activo
    [past_due] pago pendiente. Falló un pago de renovación; todavía no hay ninguna restricción.
    [lapsed] caducado desde { $lapsed }. La organización es de solo lectura, salvo para revocar y retirar accesos y modificar entradas existentes de una en una. Si no se paga, quedará desactivada a partir de { $disabled } y sus datos podrán eliminarse a partir de { $deletable }.
   *[disabled] desactivado desde { $disabled }, porque la suscripción caducó en { $lapsed }. Solo es posible exportar los datos y pagar. Los datos pueden eliminarse a partir de { $deletable }.
}
remote-plan-usage = { $what }: { $used } de { $limit }
remote-plan-usage-unlimited = { $what }: { $used }, sin límite
remote-plan-seats = Plazas
remote-plan-devices = Máximo de dispositivos de una persona
remote-plan-stores = Almacenes
remote-plan-storage = Espacio de almacenamiento
remote-plan-at-device-limit = En el límite de dispositivos: { $users }
error-remote-invitation-other-org = La invitación es para la organización { $invited }, no para { $org }.
error-remote-not-logged-in = Este dispositivo no ha iniciado sesión en { $url }. Ejecute 'pasejo server login { $url }'.
error-remote-org-ambiguous = Varias organizaciones coinciden con '{ $org }'. Pase el identificador de la organización.
error-remote-org-required = Hay varias organizaciones registradas. Elija una con --org.
error-remote-pending-device = Este dispositivo espera la aprobación de un administrador o aprobador de la organización.
error-remote-rate-limited = El servidor pide esperar antes de volver a intentarlo.
error-remote-recipient-required = Ninguna identidad global proporciona un destinatario age para este dispositivo. Pase uno con --recipient.
error-remote-rejected = El registro de membresía de la organización rechazó el cambio.
error-remote-device-not-listed = Ningún administrador ha incluido este dispositivo en la lista de su usuario máquina. Un administrador debe incluir antes su resumen: { $digest }
error-remote-device-keys-refused = La organización { $org } rechaza las claves nuevas, así que no se han cambiado en ninguna organización.
error-remote-workload-role = Este usuario está registrado como máquina, y una máquina registrada solo puede ser miembro.
error-remote-server-ambiguous = Hay varios servidores registrados. Indique la URL del servidor.
error-remote-server-failed = El servidor no pudo responder a la solicitud.
error-remote-session-rejected = El servidor ya no acepta la sesión de este dispositivo. Ejecute 'pasejo server login' de nuevo.
error-remote-signing-key-unreadable = No se puede leer la clave de firma del dispositivo en { $path }.
error-remote-signing-key-outdated = La clave de firma del dispositivo en { $path } no es una clave compuesta ML-DSA-87 y ECDSA P-384, que este pasejo requiere. Registre el dispositivo de nuevo: ejecute 'pasejo server logout --forget' y después 'pasejo server login'.
error-remote-checkpoint-key-outdated = La clave de checkpoint fijada para { $url } no es una clave compuesta ML-DSA-87 y ECDSA P-384, que este pasejo requiere. Registre el dispositivo de nuevo: ejecute 'pasejo server logout --forget { $url }' y después 'pasejo server login { $url }'.
error-remote-device-keys-retired = La organización { $org } rechaza inscribir este dispositivo: su clave de firma o su identificador pertenece a un dispositivo que la organización ya conoce, por ejemplo uno revocado, y las claves revocadas nunca vuelven. Cree claves de dispositivo nuevas: ejecute 'pasejo server logout --forget { $url }' y después 'pasejo server login { $url }', y vuelva a unirse.
error-remote-store-command-not-applicable = El almacén '{ $store_name }' es remoto; los destinatarios, hooks y fusiones no se aplican a él.
error-remote-store-name-taken = Ya existe un almacén llamado '{ $name }'.
error-remote-store-not-created = El almacén no se creó y no queda nada de él. Cuando se resuelva la causa, ejecute: { $command }
error-remote-store-deletion-proposed = El almacén no se completó. Lo que queda de él, { $store }, es inutilizable, y la propuesta { $proposal } para eliminarlo espera a un segundo administrador. Pídale que la cofirme primero con 'pasejo org cosign': cualquier otro cambio en la organización antes de eso anula la propuesta. Cuando la eliminación esté cofirmada y la causa resuelta, ejecute: { $command }
error-remote-store-left-over = El almacén no se completó, y es posible que la organización aún contenga lo que queda de él, { $store }. No contiene nada, un nuevo intento no lo completa y cuenta como un almacén del plan de la organización. '{ $list }' lo muestra. Cuando se resuelva la causa, ejecute: { $command }
error-remote-store-not-registered = El almacén se creó, pero no se pudo registrar aquí. Cuando se resuelva la causa, ejecute: { $command }
error-remote-org-created-without-store = La organización { $org } se creó y está registrada aquí. No vuelva a ejecutar 'pasejo org create', porque crearía una segunda organización.
error-remote-store-required = El almacén '{ $store_name }' no es un almacén remoto.
error-remote-team-exists = Ya existe un equipo llamado '{ $name }'.
error-remote-too-large = La solicitud es más grande de lo que acepta el servidor.
error-remote-unavailable = A este dispositivo le falta lo que necesita la solicitud.
error-remote-unknown-device = No existe el dispositivo { $device }.
error-remote-unknown-org = Ninguna organización registrada coincide con '{ $org }'.
error-remote-unknown-proposal = Ninguna propuesta abierta tiene el identificador { $proposal }.
error-remote-unknown-server = No hay ningún servidor registrado en { $url }. Ejecute 'pasejo server login { $url }'.
error-remote-unknown-store = La organización no tiene el almacén { $store }.
error-remote-unknown-team = La organización no tiene ningún equipo llamado '{ $name }'.
error-remote-store-delete-needs-force = Eliminar el almacén '{ $name }' requiere confirmación; usa --force cuando no haya un terminal conectado.
error-remote-store-delete-not-confirmed = El almacén '{ $name }' no se eliminó.
error-remote-unknown-user = Nadie en la organización usa la dirección de correo { $email }.
error-remote-unreachable = No se puede contactar con el servidor.
error-remote-verification-failed = Lo que devolvió el servidor no se puede verificar. No confíe en este servidor hasta que sus operadores expliquen el motivo.
error-remote-workload-token-command-empty = El comando del token de carga de trabajo { $program } no imprimió ningún token.
error-remote-workload-token-command-ended = El comando del token de carga de trabajo { $program } terminó por una señal.
error-remote-workload-token-command-failed = El comando del token de carga de trabajo { $program } falló con el código de salida { $code }.
error-remote-workload-token-command-malformed = El comando del token de carga de trabajo '{ $command }' no nombra ningún programa o sus comillas no están equilibradas.
error-remote-workload-token-command-not-text = El comando del token de carga de trabajo { $program } imprimió algo que no es texto.
error-remote-workload-token-command-timed-out = El comando del token de carga de trabajo { $program } no terminó en { $seconds } segundos.
error-remote-workload-token-command-unstartable = No se puede iniciar el comando del token de carga de trabajo { $program }.
error-remote-workload-token-sources-conflict = El registro de { $url } nombra tanto un archivo como un comando de token de carga de trabajo; elimine uno de ellos.
error-remote-workload-token-unreadable = No se puede leer el token de carga de trabajo en { $path }.
error-remote-workload-source-required = Para iniciar sesión en una sola organización se necesita un token de carga de trabajo. Pase --workload-token o --workload-token-command.
error-remote-workload-refused = El servidor no aceptó el token para esta organización y no dice por qué. El token debe llevar la audiencia { $audience }
error-remote-workload-unbound = La organización no vincula ninguna máquina a esta carga de trabajo. Un administrador la vincula con 'pasejo org workload bind'.
error-remote-workload-origin = { $url } no nombra el origen de un servidor, como lo hace https://pasejo.example.
error-remote-workload-account = Esta máquina inicia sesión en organizaciones concretas de { $url }, y una sesión así no alcanza la cuenta. El comando necesita otro dispositivo.
error-remote-workload-invitation = Una máquina que inicia sesión con su SPIFFE ID ya es miembro y no canjea ninguna invitación. Omita --invitation.
error-remote-workload-org-unlisted = Esta máquina no inicia sesión en la organización { $org }. Ejecute 'pasejo server login { $url } --org { $org }'.
error-remote-workload-not-signed-in = Este dispositivo no ha iniciado sesión en { $url }. Ejecute 'pasejo server login { $url } --org { $org }'.
error-remote-workload-org-required = Esta máquina inicia sesión en varias organizaciones de { $url }. Indique una con --org.
error-remote-public-origin-needs-org = --public-origin solo se aplica a una máquina que inicia sesión en una organización. Pase también --org.
error-remote-untrusted-domain = La organización no confía en el dominio { $domain }. Ejecute antes 'pasejo org workload trust { $domain }'.
error-remote-spiffe-id-in-use = Este SPIFFE ID está vinculado a otra máquina. Desvincúlelo antes.
error-remote-invalid-trust-domain = '{ $domain }' no es un dominio de confianza SPIFFE: de 1 a 255 letras minúsculas, dígitos, puntos, guiones y guiones bajos, sin spiffe://.
error-remote-invalid-spiffe-id = '{ $id }' no es el SPIFFE ID de una carga de trabajo, como spiffe://example.org/ci.
error-remote-device-listed = El dispositivo ya está en la lista de la máquina: { $digest }
error-remote-device-digest-revoked = El dispositivo con este resumen fue revocado, y sus claves no vuelven nunca: { $digest }
error-remote-not-workload = Este usuario no está registrado como máquina.
error-remote-unknown-fingerprint = '{ $fingerprint }' no coincide con ningún dispositivo activo o en espera de esta máquina. Antes de que el dispositivo se inscriba, indíquelo por su resumen de 64 dígitos, que 'pasejo server status' imprime allí.
error-remote-user-ambiguous = Varios usuarios responden a '{ $name }'. Pase en su lugar uno de estos identificadores: { $ids }
error-remote-unknown-machine = La organización no tiene ninguna máquina '{ $name }'. Créela con 'pasejo org workload create' y nómbrela como machine:NAME o por su identificador.
error-remote-machine-not-member = { $machine } todavía no es miembro de la organización. Ejecute antes 'pasejo org workload create' con su nombre.
error-remote-machine-name-empty = El nombre de la máquina está vacío.
error-remote-machines-not-offered = El servidor en { $url } no ofrece usuarios máquina de una organización.
error-remote-spiffe-id-unbound = La organización no vincula ninguna máquina a { $id }.
error-remote-trust-not-confirmed = No se ha cambiado nada.
error-remote-trust-needs-yes = Esta es la primera entrada de la organización sobre SPIFFE. A partir de ella, todo pasejo hasta la versión 2026.12.31, en cualquier dispositivo, rechaza la organización entera, y ninguna entrada posterior lo deshace. Actualice los dispositivos y pase después --yes.
error-remote-wrong-object-kind = La entrada '{ $name }' contiene datos de un tipo inesperado.
prompt-remote-confirm-fingerprint = { $code ->
        [none] ¿Coincide la huella { $fingerprint } con la que se muestra en el otro lado?
       *[other] ¿Coincide la huella { $fingerprint } (código de aprobación { $code }) con la que se muestra en el otro lado?
    }
prompt-remote-delete-store = ¿Eliminar el almacén '{ $name }' en el servidor para todos los dispositivos?
remote-action-approve-device = aprobar el dispositivo '{ $label }' de { $user } (huella { $fingerprint })
remote-action-cosign-checkpoint = cofirmar el checkpoint de auditoría { $seq }
remote-action-join-member = añadir a { $user } como miembro
remote-action-remove-member = quitar a { $user } de la organización
remote-action-revoke-grant = revocar el permiso de { $principal } sobre el almacén { $store }
remote-action-rotate-epoch = rotar las claves del almacén { $store }
remote-action-replace-device = { $reason ->
        [attestation-age] reemplazar el dispositivo { $device } de { $user }, añadido hace más tiempo del que permite la política attestation_max_age_seconds
       *[key-protection] reemplazar el dispositivo { $device } de { $user }, cuya protección de claves no cumple la política key_protection
    }
remote-action-sync-team = actualizar los miembros del equipo { $team }
remote-action-wrap-keys = dar a { $count } dispositivos las claves del almacén { $store }
remote-device-state-active = activo
remote-device-state-pending = pendiente
remote-action-done = hecho: { $action }
remote-action-skipped = omitido: { $action } ({ $reason })
remote-action-unlisted-device = ningún administrador ha incluido el dispositivo con el resumen { $digest } en la lista de su usuario máquina
remote-action-failed = falló: { $action }: { $error }
remote-action-pending = pendiente: { $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (cuenta { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url }: dispositivo { $device } ({ $label }), huella { $fingerprint }, { $session ->
    [yes] sesión iniciada
   *[other] sin sesión
}
remote-status-account = Claves de acceso y códigos de recuperación: { $url }
remote-status-org = - organización { $name } ({ $org }), huella { $fingerprint }
remote-audit-verified = Se verificaron { $events } eventos de auditoría y { $checkpoints } checkpoints.
remote-audit-anchored = La cadena hasta el evento { $seq } forma parte de la cabeza del árbol de auditoría { $tree }.
remote-audit-not-anchored = El servidor aún no ha firmado ninguna cabeza del árbol de auditoría que incluya esta cadena.
remote-change-proposed = El cambio { $kind } necesita un segundo administrador. La propuesta { $proposal } espera 'pasejo org cosign'.
remote-change-recorded = Se registró { $kind } en el registro de membresía.
prompt-remote-trust-older-releases = Esta es la primera entrada de la organización sobre SPIFFE. A partir de ella, todo pasejo hasta la versión 2026.12.31, en cualquier dispositivo, rechaza la organización entera, y ninguna entrada posterior lo deshace. ¿Continuar?
remote-workload-audience = Audiencia del token: { $audience }
remote-device-digest = Resumen de este dispositivo: { $digest }
remote-device-fingerprint = Huella de este dispositivo: { $fingerprint }
remote-status-workload = - inicio de sesión en la organización { $org }: { $session ->
    [yes] sesión iniciada
   *[other] sin sesión
}
remote-no-second-admin = Este cambio necesita la firma de un segundo administrador, y ningún otro administrador tiene un dispositivo que pueda darla.
remote-drops-workload = Al quitar { $machine } también se elimina su registro con su SPIFFE ID y su lista de dispositivos. Si vuelve, es un usuario corriente.
remote-distrust-unbinds = { $machine } pierde su vínculo con { $id }.
remote-machine-created = El usuario máquina { $machine } tiene el identificador { $id }.
remote-machine-is-member = { $machine } ya es miembro.
remote-workload-unchanged = El registro de membresía ya lo dice así; no se ha cambiado nada.
remote-change-waiting = El mismo cambio { $kind } ya está propuesto. La propuesta { $proposal } espera 'pasejo org cosign'.
remote-no-workloads = La organización no confía en ningún dominio SPIFFE ni registra ninguna máquina.
remote-trusted-domain-line = dominio de confianza { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = sin vincular
remote-workload-device-line = - dispositivo { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = Este dispositivo está activo en { $org }.
remote-device-pending = Este dispositivo espera aprobación en { $org }. Dé a un administrador o aprobador su identificador { $device } y su huella { $fingerprint }.
remote-device-approval-code = El código de aprobación de este dispositivo es { $code }. Apruébelo en otro de sus dispositivos con 'pasejo org approve --fingerprint { $code }' o dé el código a un administrador o aprobador.
remote-enrollment-refused = Se rechazó el dispositivo pendiente { $device }.
remote-own-device-pending = Su dispositivo '{ $label }' espera aprobación en { $org } desde { $requested }. Si muestra el código de aprobación { $code }, apruébelo con 'pasejo org approve --org { $id } --fingerprint { $code }'. Si no es suyo, otra persona inició sesión en su nombre: rechácelo con 'pasejo org refuse --org { $id } { $device }'.
remote-own-device-pending-automatic = Su dispositivo '{ $label }' (código de aprobación { $code }) pidió unirse a { $org } el { $requested } y se aprobará sin que nadie compare su huella, porque la organización aprueba los dispositivos automáticamente. Si no es suyo, otra persona inició sesión en su nombre: rechácelo con 'pasejo org refuse --org { $id } { $device }'.
remote-own-devices-more = Otros { $count } dispositivos suyos esperan aprobación en { $org }. Enumérelos con 'pasejo org devices --org { $id }'.
remote-own-devices-unchecked = No se pudieron consultar los dispositivos pendientes: { $error }
remote-logged-in = Sesión iniciada en { $url } como { $user }.
remote-next-create-with-store = Todavía no pertenece a ninguna organización en este servidor. Para crear la suya con su primer almacén, ejecute: { $command }
remote-next-change-keys = Este servidor solo acepta dispositivos con claves poscuánticas, y la clave de este dispositivo es clásica. Antes de crear una organización o unirse a una, asigne al dispositivo el destinatario de una identidad poscuántica. Para ello, ejecute: { $command }
remote-next-create = Todavía no pertenece a ninguna organización en este servidor. Para crear la suya, ejecute: { $command }
remote-next-buy = Todavía no pertenece a ninguna organización en este servidor. Puede comprar una en la consola: { $url }
remote-next-request-access = En este servidor las organizaciones se crean por invitación. Solicite acceso anticipado en la consola: { $url }
remote-next-request-again = Su solicitud de acceso anticipado fue rechazada. Puede volver a solicitarlo en la consola: { $url }
remote-next-request-pending = Su solicitud de acceso anticipado espera al operador del servidor. Cuando se conceda, vuelva a iniciar sesión para saber cómo crear su organización.
remote-next-ask-operator = Este servidor no permite que su cuenta cree organizaciones. Pida a su operador que lo permita e indíquele su cuenta: { $account }
remote-next-join-invited = Si alguien le invitó a su organización, pídale el identificador y la huella de esta. Añada '--invitation TOKEN' solo para un token que no se haya usado; registrarse con un token lo consume. Ejecute: { $command }
remote-next-join = Si alguien quiere incluirle en su organización, pídale el identificador y la huella de esta y ejecute: { $command }
remote-org-only-device = Este dispositivo es el único de la organización: si lo pierde, pierde el acceso a la organización. Para conservar en papel una forma de volver a entrar, ejecute: { $command }
remote-logged-out = Sesión cerrada en { $url }.
remote-login-key-fingerprint = Apruebe solo si la página de aprobación muestra la huella de la clave de inicio de sesión { $fingerprint }.
remote-login-visit = Abra { $url } en un navegador y confirme el código { $code }.
remote-no-actions = No hay acciones pendientes.
remote-no-proposals = No hay propuestas abiertas.
remote-no-servers = No hay ningún servidor registrado.
remote-no-stores = La organización no tiene ningún almacén visible para este dispositivo.
remote-no-teams = La organización no tiene equipos.
remote-org-created = Se creó la organización { $name } con el identificador { $org } y la huella { $fingerprint }.
remote-rotation-access-continues = { $user } todavía tiene acceso al almacén.
remote-rotation-nothing = { $user } no obtuvo nada que aún deba rotarse.
remote-settings-unchanged = La configuración ya tiene estos valores.
remote-recovery-unchanged = Este ya es el destinatario de recuperación de la organización.
remote-automatic-approval-warning = Con la aprobación automática, `pasejo org actions --run` añade cada dispositivo que inscribe un miembro de la organización sin que nadie compare su huella. Un servidor o proveedor de identidad comprometido puede entonces inscribir un dispositivo propio y recibir las claves de los almacenes. Revisa `pasejo org devices` con regularidad.
remote-offline-reads-warning = Las lecturas sin conexión permiten a los dispositivos guardar una copia de los secretos y leerla sin el servidor. Esa lectura llega al registro de auditoría solo cuando el dispositivo la informa al volver a conectarse; un dispositivo perdido o comprometido no informa nada, y quitar a un miembro deja las copias en sus dispositivos. Permítelas solo donde leer sin red pese más que un registro de auditoría completo.
remote-audit-offline-reads-open = Las lecturas sin conexión están permitidas desde { $from }. Las lecturas de copias sin conexión aparecen en este registro solo en la medida en que los dispositivos las informaron.
remote-audit-offline-reads-closed = Las lecturas sin conexión estuvieron permitidas desde { $from } hasta { $until }. Las lecturas de copias sin conexión en ese período aparecen en este registro solo en la medida en que los dispositivos las informaron.
remote-device-approved-automatically = El dispositivo '{ $label }' se aprobó sin que nadie comparara su huella, porque la organización aprueba los dispositivos automáticamente.
remote-store-added = Se registró el almacén remoto { $label } como '{ $name }'.
remote-store-created = Se creó el almacén remoto '{ $name }' con el identificador { $store }.
remote-store-deleted = Se eliminó el almacén remoto '{ $name }' y se quitó su registro.
remote-store-migrated = Se copiaron { $count } entradas de '{ $name }' al servidor. El almacén ahora apunta a la copia remota; el archivo { $path } no ha cambiado.
remote-store-recovered = Se recuperaron { $count } entradas de { $label } en { $path }.
remote-store-rekeyed = Se reescribieron { $count } entradas con las claves actuales.
remote-pq-wrappings-classic-devices = { $count } dispositivos activos tienen destinatarios clásicos y no reciben claves de almacén hasta que cambien sus claves con 'pasejo server keys --recipient age1pq1...'.
remote-classic-key-exchange = El servidor '{ $server }' acordó el intercambio de claves clásico { $group }: quien grabe la conexión podría descifrarla con un ordenador cuántico. Pide a su operador que ofrezca X25519MLKEM768, o rechaza tales conexiones con 'pasejo config set require-post-quantum-tls true'.
remote-store-has-classic-wrappings = El servidor aún guarda envolturas de las claves del almacén remoto '{ $store_name }' que abre una clave clásica: quien rompa esa clave con un ordenador cuántico podría descifrar el almacén. Elimínalas con 'pasejo store purge'.
remote-store-purged = Se eliminaron { $wrappings } envolturas clásicas y { $objects } versiones de objetos del almacén '{ $store_name }'.
remote-device-keys-changed = Las claves de almacén de este dispositivo en la organización '{ $org }' van ahora al nuevo destinatario; los almacenes cuyas claves tenía reciben claves nuevas en cuanto se ejecuten sus acciones pendientes.
remote-recovery-recipient-label = el destinatario de recuperación
error-remote-purge-classic-devices = El almacén '{ $store_name }' aún envuelve sus claves para destinatarios clásicos: { $devices }. Esos dispositivos cambian sus claves con 'pasejo server keys', o la organización exige envolturas poscuánticas con 'pasejo org settings --pq-wrappings true', antes de poder purgar el almacén.
error-remote-classic-recipient = La organización exige envolturas poscuánticas: usa un destinatario poscuántico (age1pq1..., age1tagpq1...).
error-classic-device-recipient-needs-allow-classic = El destinatario '{ $recipient }' es clásico: quien rompa su clave con un ordenador cuántico podría descifrar cada clave de almacén que reciba este dispositivo. Use una identidad o un destinatario poscuántico (age1pq1..., age1tagpq1...) o acepte un dispositivo clásico con '--allow-classic'.
error-classic-recovery-recipient-needs-allow-classic = El destinatario de recuperación '{ $recipient }' es clásico: quien rompa su clave con un ordenador cuántico podría descifrar cada almacén de la organización. Use un destinatario poscuántico (age1pq1..., age1tagpq1...) o acepte un destinatario de recuperación clásico con '--allow-classic'.
error-founder-classic-recipient-needs-pq-wrappings-false = El destinatario de este dispositivo '{ $recipient }' es clásico, y una organización nueva solo acepta dispositivos poscuánticos. Cambie las claves de este dispositivo con 'pasejo server keys --recipient age1pq1...' o funde una organización que admita claves clásicas con '--pq-wrappings false'.
remote-org-classic-keys = La organización '{ $org }' aún entrega claves de almacén a { $count } claves clásicas de dispositivos o de su destinatario de recuperación: quien rompa una con un ordenador cuántico podría descifrar los almacenes que recibe. Mueva los dispositivos con 'pasejo server keys --recipient age1pq1...' y el destinatario de recuperación con 'pasejo org recovery set age1pq1...', luego exija envolturas poscuánticas con 'pasejo org settings --pq-wrappings true' y elimine las envolturas antiguas con 'pasejo store purge'.
remote-org-admits-classic-keys = La organización '{ $org }' aún admite dispositivos y destinatarios de recuperación con claves clásicas. Exija envolturas poscuánticas con 'pasejo org settings --pq-wrappings true'.
error-org-export-output-exists = { $path } ya existe. Pase --force para reemplazarlo.
error-org-export-admin-only = Solo un administrador de la organización { $org } puede exportarla.
error-org-export-download-failed = No se pudo leer el archivo desde el servidor.
error-org-export-not-an-archive = El servidor respondió algo que no es un archivo de organización de pasejo.
error-org-export-key-mismatch = El archivo indica una clave de servidor distinta de la fijada para { $url }.
org-exported = Organización { $org } exportada a { $path }. 'pasejo-server import' necesita la clave de origen que se muestra abajo.

## Remote administration
error-remote-emergency-unregistered = El inicio de sesión de emergencia necesita un dispositivo ya registrado en { $url }.
error-remote-unknown-review = Ninguna revisión de acceso tiene el identificador { $review }.
error-remote-not-under-review = { $principal } no tiene ningún permiso en la revisión { $review }.
remote-emergency-logged-in = Sesión iniciada en { $url } como { $user } mediante la ventana de emergencia, hasta { $expires }.
remote-paper-device-created = Se escribió el dispositivo de papel { $device } con la huella { $fingerprint } en { $path } y se envolvieron para él las claves de { $count } almacenes. Imprima el archivo, guárdelo sin conexión y bórrelo de este equipo.
remote-paper-device-approved = Se aprobó { $device } con el dispositivo de papel y se envolvieron para él las claves de { $count } almacenes.
remote-paper-device-revoked = Se revocó { $device } con el dispositivo de papel.
remote-device-keys-waiting = { $count } almacenes aún no han entregado sus claves a { $device }; ejecute 'pasejo org actions --run' en un dispositivo que las tenga.
remote-device-left-out = { $device } no recibió las claves del almacén: { $reason ->
        [plugin] el complemento de age de su destinatario no está instalado aquí. Ejecute 'pasejo org actions --run' en un dispositivo que lo tenga.
        [classic] su destinatario es clásico y se exigen destinatarios poscuánticos. Su propietario establece otro con 'pasejo server keys'.
       *[unusable] pasejo no puede cifrar para su destinatario. Su propietario establece otro con 'pasejo server keys'.
    }
remote-recovery-left-out = El destinatario de recuperación de la organización no recibió las claves del almacén, por lo que 'pasejo org recover' no puede abrir este almacén: { $reason ->
        [plugin] su complemento de age no está instalado aquí. Ejecute 'pasejo org actions --run' en un dispositivo que lo tenga.
        [classic] es clásico y se exigen destinatarios poscuánticos. Sustitúyalo con 'pasejo org recovery set'.
       *[unusable] pasejo no puede cifrar para él. Sustitúyalo con 'pasejo org recovery set'.
    }
remote-paper-keys-not-wrapped = Las claves del almacén { $store } no se envolvieron para { $device }; ejecute 'pasejo org actions --run' en un dispositivo que las tenga.
remote-paper-keys-excluded = El dispositivo de papel no tiene claves actuales del almacén { $store }, porque la política key_protection excluye los dispositivos de papel. { $device } las recibe cuando un dispositivo que las tenga ejecute 'pasejo org actions --run'. Si no queda ninguno, un administrador descifra el almacén con la identidad de recuperación: 'pasejo org recover'.
error-remote-paper-key-exists = { $path } ya existe; una clave de papel nunca se escribe sobre otro archivo.
error-remote-paper-key-unwritable = No se pudo escribir el archivo de clave de papel { $path }.
error-remote-paper-key-unreadable = No se pudo leer el archivo de clave de papel { $path }.
error-remote-paper-key-invalid = { $path } no es un archivo de clave de papel.
error-remote-paper-requires-admin = Solo los administradores de { $org } añaden dispositivos de papel.
error-remote-paper-device-inactive = El dispositivo de papel { $device } no está activo en { $org }.
error-remote-paper-other-user = El dispositivo { $device } pertenece a otra persona; un dispositivo de papel solo aprueba y revoca los dispositivos de su propietario.
error-remote-paper-outcome-unknown = No se sabe si el dispositivo de papel { $device } se añadió. { $path } se conservó: si 'pasejo org devices' muestra el dispositivo, el archivo contiene sus claves; si no, elimine el archivo.
remote-scim-token-created = Token SCIM { $id } creado. Se muestra abajo una sola vez y no puede volver a mostrarse.
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = No hay tokens SCIM vigentes.
remote-scim-token-revoked = Token SCIM { $id } revocado.
remote-webhook-set = El webhook de la organización envía a { $url }.
remote-webhook-secret = Guarda ahora el secreto de firma que se muestra abajo; no se puede volver a mostrar.
remote-webhook-line = { $url }  creado { $created }  secreto generado { $rotated }
remote-no-webhook = La organización no tiene webhook.
remote-webhook-removed = Webhook de la organización eliminado; no se le envían más eventos.
remote-webhook-rotated = Se generó un nuevo secreto de firma, mostrado abajo una sola vez; el secreto anterior ya no firma entregas.
remote-invitation-created = Se creó la invitación { $id }, válida hasta { $expires }. Su token se muestra abajo una sola vez y no se puede volver a mostrar.
remote-invitation-usage = Entrega el token con la huella { $fingerprint }. Quien tenga una cuenta abre { $url }/console/#invitation=TOKEN o ejecuta: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN. Quien sea nuevo se registra en { $url }/auth/signup?invitation=TOKEN, lo que consume el token, y después abre la organización en la consola en { $url }/console/ o ejecuta: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = No hay invitaciones.
remote-invitation-revoked = Se revocó la invitación { $id }.
remote-invitation-open = abierta
remote-invitation-used = usada
remote-invitation-revoked-state = revocada
remote-invitation-expired = caducada
remote-invitation-redeemed = Se canjeó la invitación a { $org }; un administrador te añadirá como miembro.
remote-review-opened = Revisión de acceso { $review } abierta para el almacén { $store }, vence el { $due }.
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = abierta
remote-review-state-complete = completada
remote-review-decision-keep = mantener
remote-review-decision-revoke = revocar
remote-review-decision-pending = pendiente
remote-no-reviews = No hay revisiones de acceso.
remote-review-decided = Se registró '{ $decision }' para { $principal } en la revisión { $review }.
remote-review-revokes-pending = Las decisiones de revocación surten efecto cuando un administrador de la organización o del almacén ejecuta 'pasejo org actions --run'.

error-policy-device-file = No se puede leer la política del dispositivo { $path }.
error-policy-unsupported = { $org } usa la política { $policy }, que este pasejo no conoce. Actualiza pasejo para volver a leer secretos de { $org }.
error-policy-min-client-version = { $org } requiere pasejo { $version } o posterior, y este es pasejo { $current }. Actualiza pasejo.
error-policy-key-protection-hardware = { $org } requiere identidades guardadas en una llave de hardware, y la identidad de este dispositivo no lo está.
error-policy-key-protection-verified = { $org } requiere identidades protegidas por una frase de contraseña o una llave de hardware, y la identidad de este dispositivo es un archivo sin protección.
error-policy-unlock-max-seconds = { $org } permite desbloquear durante { $seconds } segundos como máximo.
error-policy-device-approval = { $org } requiere comparar la huella de un dispositivo antes de aprobarlo.
error-policy-clipboard-allowed = { $org } no permite copiar secretos al portapapeles.
error-policy-export-allowed = { $org } no permite exportar ni descifrar sus almacenes.
error-policy-file-stores-allowed = { $org } no permite almacenes en archivo en una instalación que tiene sus almacenes.
error-policy-stdout-reveal-allowed = { $org } no permite mostrar valores secretos; cópialos con `pasejo secret show --clip`.
error-policy-offline-reads = { $org } no permite copias sin conexión de los valores secretos.
error-policy-forbidden = La política { $policy } de { $org } lo prohíbe.
policy-source-organization = Un administrador lo estableció en la entrada { $seq } del registro el { $date }.
policy-source-device = Lo estableció el administrador de este equipo.
policy-source-operator = Lo estableció el operador del servidor.
error-policy-assignment = { $setting } no tiene la forma KEY=VALUE.
error-policy-invalid-key = { $policy } no es un nombre de política: los nombres son letras minúsculas, dígitos y guiones bajos, y empiezan por una letra.
error-policy-invalid-value = { $value } no es un valor válido para la política { $policy }.
error-policy-unknown-key = Este pasejo no conoce la política { $policy }. Usa --server para una política que aplica el servidor.
error-policy-repeated-key = La política { $policy } aparece más de una vez.
policy-source-short-organization = entrada { $seq } del registro, { $date }
policy-source-short-device = este equipo
policy-source-short-operator = operador del servidor
policy-source-short-default = predeterminado
policy-value-none = ninguno
policy-direction-tightened = más estricta
policy-direction-loosened = más permisiva
policy-direction-unchanged = sin cambios
policy-direction-unknown = no comparable
policy-show-value = { $policy } = { $value } ({ $source })
policy-show-unsupported = { $policy }: desconocida para este pasejo, que no entregará secretos hasta que se actualice
policy-show-server = { $policy } = { $value } (aplicada por el servidor)
policy-history-change = Entrada { $seq } del registro el { $date }, firmada por { $signers }:
policy-history-set =   { $policy } = { $value } establecida ({ $direction })
policy-history-unset =   { $policy } eliminada ({ $direction })
error-systemd-credential-not-a-socket = La entrada estándar no es un socket unix conectado. Ejecuta 'pasejo systemd-credential serve' desde una unidad de socket con Accept=yes.
error-systemd-credential-output-is-connection = La salida estándar o la salida de error es la propia conexión, así que una línea de registro llegaría a la unidad como su credencial. Configura StandardOutput=journal y StandardError=journal en la unidad de servicio.
error-systemd-credential-unsupported-os = Las credenciales de systemd solo pueden servirse en Linux.
error-systemd-credential-address-absent = El otro extremo no está vinculado a una dirección abstracta, así que no es systemd cargando una credencial.
error-systemd-credential-address-malformed = La dirección '{ $address }' del otro extremo no es la que systemd vincula para cargar una credencial.
error-systemd-credential-peer-unverifiable = No se pudo verificar en qué unidad se ejecuta el proceso del otro extremo.
error-systemd-credential-peer-user = El otro extremo se ejecuta como el usuario { $peer }, no como el usuario { $own }.
error-systemd-credential-cgroup-not-a-unit = El grupo de control '{ $cgroup }' del otro extremo no es una unidad del gestor de servicios de este usuario.
error-systemd-credential-cgroup-mismatch = El otro extremo pide una credencial de { $unit } pero se ejecuta en el grupo de control '{ $cgroup }'.
error-systemd-credential-not-allowed = La credencial '{ $credential }' de { $unit } no está en la lista de permitidos.
error-systemd-credential-ambiguous = La lista de permitidos nombra la credencial '{ $credential }' de { $unit } más de una vez.
error-systemd-credential-remote-store = El almacén '{ $store }' reside en un servidor; las credenciales de systemd solo se sirven desde almacenes de archivo.
error-systemd-credential-identity-passphrase-protected = Nadie puede escribir la frase de contraseña de una identidad cifrada para una credencial de systemd. Usa una identidad sin cifrar o respaldada por un plugin para este almacén.
error-systemd-credential-write-failed = No se pudo enviar la credencial '{ $credential }' a { $unit }.
error-systemd-credential-empty-secret = El secreto de la credencial '{ $credential }' de { $unit } está vacío, y una unidad no puede distinguir una credencial vacía de una que falta.
systemd-credential-released = Credencial '{ $credential }' enviada a { $unit }.

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = Se eliminó la llave de acceso '{ $name }'. La parte que confía la sigue aceptando hasta que la elimines en tu cuenta allí.
prompt-remove-passkey = ¿Eliminar la llave de acceso?
error-no-passkey-found = No se encontró ninguna llave de acceso en '{ $name }'
error-not-allowed-to-remove-passkey = No está permitido eliminar la llave de acceso en '{ $name }'
passkey-setting-allowed = El almacén acepta llaves de acceso.
passkey-setting-allowed-prf = Cada lector obtiene además los mismos resultados PRF de una llave de acceso, así que los datos que un sitio cifró con ella se abren para todos ellos.
passkey-setting-refused = El almacén rechaza nuevas llaves de acceso.
passkey-setting-default-accepts = El almacén no tiene ajuste de llaves de acceso y las acepta mientras una sola persona lo lee.
passkey-setting-default-refuses = El almacén no tiene ajuste de llaves de acceso y las rechaza porque más de una persona lo lee.
error-passkeys-refused = El almacén rechaza llaves de acceso, así que no se escribió nada: { $names }. Una llave de acceso en un almacén es una credencial que tiene cada lector; ejecuta 'pasejo passkey setting allow' solo si cada lector puede tenerla.
passkey-shared-warning = Advertencia: más de una persona lee este almacén, y cada una puede iniciar sesión con estas llaves de acceso: { $names }. Quitar a un lector no recupera una llave de acceso; solo lo hace registrar una nueva en la parte que confía y eliminar allí la anterior. Cada lector obtiene además los mismos resultados PRF de una llave de acceso, así que los datos que un sitio cifró con ella se abren para todos ellos.
error-invalid-passkey = La llave de acceso '{ $name }' no es utilizable: { $reason ->
    [rp-id] su parte que confía no es un dominio.
    [credential-id] su identificador de credencial no son de 1 a 1023 bytes en base64url.
    [user-handle] su identificador de usuario no son de 1 a 64 bytes en base64url.
    [user-name] un nombre de usuario contiene caracteres de control o más de 1024 caracteres.
    [algorithm] su algoritmo no es ML-DSA-87, ML-DSA-65, ES256 ni EdDSA.
    [prf] un secreto PRF no son 32 bytes en base64url.
   *[key] su clave no es una clave privada de su algoritmo.
}
error-store-format = El almacén está escrito en un formato que esta versión de pasejo no conoce, o su contenido contradice su formato. Actualiza pasejo.
import-bitwarden-unreadable-passkeys = Advertencia: estos inicios de sesión se importaron sin sus llaves de acceso, que no son llaves ES256 únicas: { $names }
export-passkeys-not-requested = Estas llaves de acceso no forman parte de la exportación; usa --passkeys para exportarlas con sus claves privadas: { $names }
export-passkeys-unsupported = Advertencia: Bitwarden solo guarda llaves de acceso ES256, así que estas no forman parte de la exportación: { $names }
export-passkeys-prf-omitted = Advertencia: Bitwarden no guarda secretos PRF, así que estas llaves de acceso se exportaron sin el suyo: { $names }. Los datos que un sitio cifró con una de ellas no se abren con la copia exportada.
export-passkeys-warning = Advertencia: la exportación contiene las claves privadas de { $count } llaves de acceso. Quien la tenga puede iniciar sesión con ellas.
export-google-csv-passkeys-omitted = Advertencia: el formato CSV de Google no tiene llaves de acceso, así que estas no forman parte de la exportación: { $names }
remote-rotation-passkey = { $name }: llave de acceso en { $rp_id }. Registra allí una nueva y elimina esta; pasejo no puede recuperarla.

## Secret Service
error-secret-service-no-collections = Ningún almacén se exporta al Secret Service. Enumere los almacenes que quieres exportar en [[secret_service.collections]] de la configuración y nombre uno de ellos como default en la tabla [secret_service].
error-secret-service-no-default = La tabla [secret_service] no nombra ninguna colección predeterminada. Asigne a default uno de los almacenes enumerados en [[secret_service.collections]].
error-secret-service-default-not-listed = La colección predeterminada '{ $store }' no está enumerada en [[secret_service.collections]].
error-secret-service-duplicate-collection = El almacén '{ $store }' está enumerado más de una vez en [[secret_service.collections]].
error-secret-service-remote-store = El almacén '{ $store }' está en un servidor. El Secret Service solo exporta archivos de almacén.
error-secret-service-unsupported-platform = El Secret Service solo está disponible en Linux.
error-secret-service-name-taken = Otro proceso posee org.freedesktop.secrets: { $owner }. Deténgalo, o inicie con --replace para quedarse con el nombre.
error-secret-service-replace-refused = Otro proceso posee org.freedesktop.secrets y no permite que otro se quede con él: { $owner }. Detenga ese proceso y luego inicie de nuevo el Secret Service.
secret-service-owner-unknown = un proceso desconocido
error-secret-service-name-lost = Otro proceso se quedó con org.freedesktop.secrets, así que el Secret Service se detuvo.
error-secret-service-bus = No se pudo servir en el bus de sesión de D-Bus.
error-secret-service-signal-handler = No se pudo instalar el manejador que detiene el Secret Service al interrumpirlo.
error-secret-service-release-log-lock = No se pudo bloquear el registro de entregas del Secret Service: { $path }
error-secret-service-release-log-no-data-dir = No se pudo determinar el directorio de datos para el registro de entregas del Secret Service.
error-secret-service-release-log-failed = No se pudo registrar el acceso en el registro de entregas del Secret Service, así que se rechazó.
error-secret-service-identity-passphrase-protected = El Secret Service no puede pedir la frase de contraseña de una identidad cifrada. Use una identidad sin cifrar o basada en un plugin para este almacén.
error-secret-service-current-exe = No se pudo determinar la ruta de este binario de pasejo; indique --binary.
error-secret-service-no-home = No se pudo determinar el directorio personal donde instalar los archivos del Secret Service.
secret-service-serving = Sirviendo org.freedesktop.secrets en el bus de sesión.
secret-service-unlocked = Se desbloqueó la colección '{ $collection }'.
secret-service-unlock-failed = No se pudo desbloquear la colección '{ $collection }': { $reason }
secret-service-locked-requested = Se bloqueó la colección '{ $collection }' a petición.
secret-service-locked-idle = Se bloqueó la colección '{ $collection }' tras un periodo de inactividad.
secret-service-locked-screen-lock = Se bloqueó la colección '{ $collection }' porque la pantalla se bloqueó.
secret-service-locked-sleep = Se bloqueó la colección '{ $collection }' antes de que el sistema entrara en suspensión.
secret-service-locked-shutdown = Se bloqueó la colección '{ $collection }' porque el Secret Service se detiene.
secret-service-push-failed = Fallaron los hooks de push del almacén '{ $store }': { $error }
secret-service-install-written = Se escribió '{ $path }'
secret-service-install-hint = Ningún archivo está habilitado. El archivo de D-Bus inicia el Secret Service cuando la primera aplicación lo solicita; 'systemctl --user enable { $unit }' lo inicia en cambio con la sesión gráfica.
secret-service-log-empty = El Secret Service todavía no ha entregado ni cambiado ningún valor.
secret-service-log-unreadable-lines = Líneas ilegibles omitidas en el registro de entregas del Secret Service: { $count }
secret-service-log-header-time = Hora
secret-service-log-header-action = Acción
secret-service-log-header-store = Almacén
secret-service-log-header-secret = Secreto
secret-service-log-header-label = Etiqueta
secret-service-log-header-process = Proceso
secret-service-log-action-read = lectura
secret-service-log-action-create = creación
secret-service-log-action-write = escritura
secret-service-log-action-delete = borrado

transfer-secret-copied = Secreto '{ $source_path }' copiado del almacén '{ $source_store }' a '{ $target_path }' en el almacén '{ $target_store }'
transfer-secret-moved = Secreto '{ $source_path }' movido del almacén '{ $source_store }' a '{ $target_path }' en el almacén '{ $target_store }'
transfer-one-time-password-copied = Contraseña de un solo uso '{ $source_path }' copiada del almacén '{ $source_store }' a '{ $target_path }' en el almacén '{ $target_store }'
transfer-one-time-password-moved = Contraseña de un solo uso '{ $source_path }' movida del almacén '{ $source_store }' a '{ $target_path }' en el almacén '{ $target_store }'
transfer-target-readers = El almacén '{ $target_store }' tiene otros lectores que el almacén '{ $source_store }': { $readers }
error-transfer-same-store-file = Los almacenes '{ $source_store }' y '{ $target_store }' usan el mismo archivo '{ $path }'. Copie dentro de un almacén omitiendo --to-store.
error-transfer-source-kept = Se escribió '{ $target_path }' en el almacén '{ $target_store }', pero no se pudo eliminar '{ $source_path }' del almacén '{ $source_store }': la entrada existe ahora en ambos almacenes.

docker-credential-refused = pasejo no entregó credenciales de registro; el motivo está en la salida de error estándar.
docker-credential-read-only = pasejo no guarda ni elimina credenciales de registros. Edite el secreto con pasejo.
docker-credential-failed = No se pudo responder a la solicitud de credenciales de registro desde el almacén '{ $store }': { $error }
docker-credential-several-matches = Varios secretos del almacén '{ $store }' nombran el registro '{ $registry }': { $names }. Conserve su campo pasejo-registry solo en uno de ellos.
docker-credential-needs-confirmation = El secreto '{ $name }' del almacén '{ $store }' pide una confirmación antes de rellenarse, lo que no es posible para el acceso a un registro.
docker-credential-no-username = El secreto '{ $name }' del almacén '{ $store }' nombra un registro pero ningún usuario, necesario para acceder a un registro.
docker-credential-store-in-pull-hook = Un hook de pull del almacén '{ $store }' pide credenciales de registro del mismo almacén, que permanece bloqueado mientras se ejecuta el hook. Guarde esas credenciales en otro almacén.

git-credential-store-in-pull-hook = Un hook de pull del almacén '{ $store }' pide a git una credencial del mismo almacén, que permanece bloqueado mientras se ejecuta el hook. Guarde la credencial de ese remoto en otro almacén.
git-credential-failed = No se pudo responder a git desde el almacén '{ $store }': { $error }
git-credential-several-matches = Varios secretos del almacén '{ $store }' coinciden con '{ $host }': { $names }. Indique el usuario en la URL del remoto o en credential.<url>.username para elegir uno.
git-credential-needs-confirmation = El secreto '{ $name }' del almacén '{ $store }' pide una confirmación antes de rellenarse, lo que no es posible para git.
git-credential-unsafe-value = El secreto '{ $name }' del almacén '{ $store }' contiene un salto de línea o un carácter NUL en el usuario o la contraseña, que git no puede recibir.

# File-store integrity
error-store-changed = El almacén '{ $store }' cambió de formas que este dispositivo no hizo, así que pasejo no lo lee ni lo escribe:
error-store-changed-in-merge = La otra versión del almacén '{ $store }' cambió de formas que este dispositivo no hizo, así que la fusión se detiene:
error-store-changed-hint = Si confía en el cambio, ejecute 'pasejo store ack --store { $store }'. Si no, restaure el archivo del almacén desde su historial, por ejemplo con 'git revert'.
error-store-unconfirmed = El almacén '{ $store }' se añadió desde un archivo existente y nadie ha confirmado todavía sus destinatarios en este dispositivo. Ejecute 'pasejo store ack --store { $store }' para revisarlos.
store-changed-recipient-added = destinatario añadido: { $recipient }
store-changed-recipient-removed = destinatario eliminado: { $recipient }
store-changed-store-key-missing = falta su clave de almacén: una versión de pasejo anterior a esta reescribió el almacén, o alguien lo escribió desde cero
store-changed-store-key-replaced = su clave de almacén fue reemplazada: alguien que nunca leyó este almacén lo escribió, u otro dispositivo eliminó un destinatario
store-changed-rolled-back = volvió de la generación { $pinned } a la { $found }
error-pin-unreadable = No se pudo leer el estado fijado de un almacén: { $path }
error-pin-unwritable = No se pudo escribir el estado fijado de un almacén: { $path }
store-ack-recipients = El almacén '{ $store }' está cifrado para:
store-ack-changes = El almacén '{ $store }' cambió desde la última vez que este dispositivo lo vio:
store-ack-other-version = Una fusión rechazó otra versión del almacén '{ $store }', que cambió:
prompt-store-ack = ¿Confiar en el almacén '{ $store }' tal como se muestra?
store-ack-success = Se confía en el almacén '{ $store }' tal como se muestra
store-ack-nothing = El almacén '{ $store }' coincide con lo que este dispositivo vio por última vez; nada que confirmar
error-store-ack-declined = El almacén '{ $store }' sigue sin ser de confianza
error-store-ack-needs-yes = Sin terminal, pase --yes para confiar en el almacén '{ $store }'
store-add-unconfirmed = El archivo del almacén ya existe: confirme sus destinatarios con 'pasejo store ack --store { $store }' antes de usarlo
error-file-store-not-a-store = Aquí no hay ningún almacén de archivos.
error-file-store-unknown-format = Este almacén de archivos tiene un formato que esta versión de pasejo no conoce. Actualice pasejo.
error-file-store-format-changed = El archivo FORMAT de este almacén fue eliminado o sustituido desde la última vez que este dispositivo lo abrió. Es posible que alguien haya manipulado el almacén: restaure el archivo desde una copia de seguridad o desde otro dispositivo.
error-file-store-occupied = { $path } ya existe y no es un directorio vacío. Elija otro lugar para el almacén.
error-file-store-missing-keys = Este dispositivo no tiene claves para el almacén{ $known ->
        [yes] { " " }(época de claves { $epoch })
       *[no] { "" }
    }. Espere a que lleguen todos los archivos del almacén. Si eso no ayuda, pida a la persona que le dio acceso que vuelva a dar las claves a este dispositivo.
error-file-store-genesis-mismatch = El almacén fue fundado por alguien distinto de quien este dispositivo espera. No lo use antes de comparar su huella con la persona que lo fundó.
error-file-store-ambiguous-genesis = Los archivos contienen el comienzo de más de un almacén. Pida la huella del correcto a la persona que lo fundó.
error-file-store-forked = El registro de accesos del almacén tiene { $count } ramas que se contradicen. Pregunte a las personas que cambiaron los accesos por última vez qué rama es la correcta y continúe en ella.
error-file-store-pin-gone = La entrada { $seq } del registro de accesos estaba presente cuando este dispositivo abrió el almacén por última vez y ya no está. O bien la retiró quien la creó, o bien alguien devolvió el almacén a un estado anterior. Pregúnteles antes de aceptar el almacén tal como está.
error-file-store-pinned-version-gone = Falta una versión del almacén que este dispositivo ya había visto. Es posible que alguien haya devuelto el almacén a un estado anterior: restaure los archivos que faltan o acepte el almacén tal como está después de preguntar a quienes lo usan.
error-file-store-withheld = Faltan entradas anteriores a la entrada { $seq } del registro de accesos. Espere a que lleguen todos los archivos. Si eso no ayuda, la persona que usa el dispositivo { $device } tiene que aportar los archivos que faltan.
error-file-store-newer-log = La entrada { $seq } del registro de accesos la escribió una versión más reciente de pasejo o sigue a una entrada así, por lo que esta versión no puede abrir el almacén. Actualice pasejo.
error-file-store-keys-differ = Las claves de la época { $epoch } no son las que nombra el registro de accesos. Pida a un administrador del almacén que vuelva a dar las claves a este dispositivo.
error-file-store-not-entitled = Este dispositivo ya no tiene acceso al almacén. Un administrador del almacén puede volver a dárselo.
error-file-store-read-only = { $reason ->
        [keyholder] Estas claves abren el almacén solo para leer. Para cambiarlo, use el dispositivo de una persona con permiso de escritura.
        [names] Este dispositivo puede leer los nombres del almacén, pero ningún valor. Use otro dispositivo para cambiar el almacén.
        [paper] Una clave en papel no cambia un almacén. Use otro dispositivo.
       *[role] Puede leer este almacén, pero no cambiarlo. Un administrador del almacén puede darle permiso de escritura.
    }
error-file-store-foreign-branch = Otra persona cambió los accesos al almacén al mismo tiempo, y ambos cambios se contradicen. El almacén se puede leer, pero nadie debería escribir en él hasta que se retire uno de los dos cambios.
error-file-store-files-missing = Todavía no han llegado todos los archivos del almacén. Espere a que termine la sincronización e inténtelo de nuevo.
error-file-store-rotation-due = Alguien que perdió el acceso al almacén puede tener todavía sus claves, así que no se escribe nada hasta que se sustituyan. Pueden hacerlo estas personas: { $people }.
error-file-store-rotation-due-no-admin = Alguien que perdió el acceso al almacén puede tener todavía sus claves, y el almacén no tiene ningún administrador que pueda sustituirlas. Estas personas pueden nombrar uno: { $people }.
error-file-store-unseen-rotation = { $count ->
        [one] Un archivo del almacén pertenece
       *[other] { $count } archivos del almacén pertenecen
    } a claves que este dispositivo no tiene, así que no se escribe nada: alguien puede haber perdido el acceso sin que este dispositivo lo sepa, o dos administradores pueden haber reemplazado las claves al mismo tiempo. Espere a que lleguen todos los archivos o pida a un administrador del almacén que dé las claves a este dispositivo.
error-file-store-newer-release = { $count ->
        [one] Una entrada del registro del almacén la escribió una versión más reciente de pasejo o sigue
       *[other] { $count } entradas del registro del almacén las escribió una versión más reciente de pasejo o siguen
    } a una entrada así, por lo que no se escribe nada: esta versión no puede saber quién tiene acceso al almacén. Actualice pasejo.
error-file-store-only-waiting = Las personas que escribieron en este almacén ya no tienen permiso para hacerlo, y nadie ha asumido todavía sus versiones. Elija la versión desde la que continuar.
error-file-store-not-waiting = La versión elegida no espera a que nadie la asuma. Abra el almacén de nuevo.
error-file-store-lookup-missing = El valor de '{ $name }' todavía no ha llegado, y escribir ahora perdería sus campos de búsqueda. Espere a que termine la sincronización e inténtelo de nuevo.
error-file-store-object-missing = El valor de '{ $name }' todavía no ha llegado. Espere a que termine la sincronización e inténtelo de nuevo.
error-file-store-open-again = Las claves del almacén se sustituyeron mientras estaba abierto. Abra el almacén de nuevo.
error-file-store-unsafe = { $path } en el almacén es un enlace u otro archivo especial. pasejo no sigue ninguno: averigüe quién lo puso ahí y elimínelo.
error-file-store-too-many-files = El almacén contiene más archivos de los que pasejo lee. { $junk } de ellos nunca pueden contar y { $unproven } no los puede atribuir este dispositivo. Elimine los primeros después de revisarlos y los demás solo después de preguntar a todos los que usan el almacén.
error-file-store-outgrown = El almacén ha crecido más de lo que lee esta versión de pasejo. Actualice pasejo.
error-file-store-too-many-wrappings = Los archivos de claves para este dispositivo no dan ninguna clave útil y son más de los que pasejo prueba de una vez. { $junk } de ellos nunca pueden darla y { $unproven } pueden ser de alguien cuyos archivos aún están en camino. Elimine los primeros después de revisarlos y los demás solo si nadie puede decir de dónde vienen. Después, inténtelo de nuevo.
error-file-store-too-large = { $part } crecería hasta { $size } bytes, y un almacén admite ahí como máximo { $limit }. No se ha escrito nada.
error-file-store-io = No se pudo leer o escribir el archivo { $path } del almacén: { $reason }
