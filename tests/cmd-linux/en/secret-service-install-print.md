```
$ HOME=home XDG_DATA_HOME= XDG_CONFIG_HOME= pasejo secret-service install --print --binary /usr/bin/pasejo --pinentry /usr/bin/pinentry-gnome3
# home/.local/share/dbus-1/services/org.freedesktop.secrets.service
[D-BUS Service]
Name=org.freedesktop.secrets
Exec="/usr/bin/pasejo" secret-service serve
SystemdService=pasejo-secret-service.service

# home/.config/systemd/user/pasejo-secret-service.service
[Unit]
Description=pasejo Secret Service
PartOf=graphical-session.target
After=graphical-session.target

[Service]
Type=dbus
BusName=org.freedesktop.secrets
ExecStart="/usr/bin/pasejo" secret-service serve
Environment="PINENTRY_PROGRAM=/usr/bin/pinentry-gnome3"
Environment="PASEJO_CONFIG=[CWD]/config.toml"
Environment="PASEJO_DATA_DIR=[CWD]/data"
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
LockPersonality=yes
ReadWritePaths="-[CWD]/data/pasejo"
Restart=on-failure

[Install]
WantedBy=graphical-session.target

```
