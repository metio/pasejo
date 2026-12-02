# Using pasejo as the desktop's Secret Service

Desktop applications keep their passwords in the Secret Service, the D-Bus interface GNOME Keyring and KWallet provide. `pasejo secret-service` provides the same interface over your pasejo store files, so those passwords live in an age-encrypted store that you can sync, back up and share like any other. This works on Linux only.

## Choose a store

Use a separate store for application passwords, or a prefix inside an existing store. While the store is unlocked, every program running as your user can read all of its items over D-Bus, the same as with GNOME Keyring, so keep stores holding more than desktop passwords out of it.

```shell
pasejo store add --name desktop --path ~/.local/share/pasejo/desktop.store
pasejo identity add --store desktop --file ~/.config/age/desktop.key
pasejo recipient add --store desktop --file ~/.config/age/desktop.pub
```

## Export it

Add the store to the `[secret_service]` table of your pasejo configuration file:

```toml
[secret_service]
default = "desktop"

[[secret_service.collections]]
store = "desktop"
unlock_at_start = true
```

With `unlock_at_start` the store is decrypted when the service starts, which suits an identity that decrypts without asking anything. Leave it out when your identity asks for a PIN or a touch, so the store unlocks only when an application needs it. [`pasejo secret-service`](../commands/pasejo-cmd-secret-service.md) describes every option.

## Replace the running keyring

Only one program can own the Secret Service name. Stop GNOME Keyring's secrets component or KWallet first, or start pasejo with `--replace` to take the name over. Also keep the desktop from starting its own keyring's Secret Service again at the next login; how to do that depends on the desktop and its version.

```shell
pasejo secret-service install --pinentry /usr/bin/pinentry-gnome3
systemctl --user daemon-reload
systemctl --user enable --now pasejo-secret-service.service
```

`install` writes the D-Bus activation file and the systemd user unit; enabling the unit starts the service with the graphical session, and without it the D-Bus file starts the service when the first application asks.

## Check it

```shell
secret-tool store --label="Test" service example
secret-tool lookup service example
pasejo secret-service log
```

The log names each value the service handed out and to which process. Existing passwords in GNOME Keyring or KWallet are not moved over; store them again through the application or with `secret-tool`.
