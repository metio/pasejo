# Windows verification checklist

CI runs the Windows binaries end to end in the merge queue, before every merge,
so a person on a real Windows machine checks only what needs a real browser, an
interactive desktop or a fresh user account. The items below name the CI job
that covers each automated part; the unchecked boxes are left for the human run.

## Automated in CI

**`Check x86_64-pc-windows-msvc`** (`.github/workflows/verify.yml`, on
`windows-latest`) runs `cargo test` natively, where the `cfg!(windows)`
branches of `wrapper_path`, `wrapper_content` and `manifest_path_for_browser`
take the Windows side, and its step **Verify Windows native-messaging
registration** runs `dev/verify-windows-install-manifest.ps1`, which asserts
the HKCU registry value, the manifest JSON and the `.cmd` wrapper for Chrome.

**`Windows end-to-end <target>`** (job `windows-e2e`) runs
`dev/verify-windows-e2e.ps1` on the release-mode `pasejo.exe` of each Windows
target: `x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu` on
`windows-latest`, `aarch64-pc-windows-msvc` on `windows-11-arm`. It covers:

- **Install and PATH**: the binary in a directory whose path holds a space and
  a non-ASCII character, found through `PATH`, `pasejo --version`.
- **File stores**: two stores, a global identity, recipients, secrets added
  through PowerShell's piped (CRLF) input, a TOTP entry; `secret show` (whole,
  `--line`, `--field`), `secret list`, `otp show`, `secret resolve`.
- **exec**: `--env` and `--env-field` values reach the command, `--redact`
  replaces them in its output, and pasejo exits with the command's exit code.
- **Host registration** for Chrome, Edge and Firefox: registry value, manifest
  name, allowed origin or add-on id, `.cmd` wrapper, with `PASEJO_CONFIG` and
  `PASEJO_DATA_DIR` baked in through `--env`.
- **The `.cmd` wrapper and binary stdio handshake**: each wrapper started
  through `cmd.exe /d /s /c` with the arguments its browser passes
  (`chrome-extension://<id>/ --parent-window=<handle>`, or the manifest path
  and the add-on id), without the pasejo variables in the environment,
  answering length-prefixed `list_stores`, `query`, `reveal` (password,
  username and TOTP code on an exact host) and refusing a reveal on another
  domain; exit on stdin EOF.
- **Caller check**: a foreign extension origin gets `caller_not_allowed`.
- **Release log**: one entry per reveal naming the secret, store, domain and
  the caller of each browser; `pasejo browser log` prints them.
- **Clipboard**: `secret show --clip` puts the password on the clipboard and
  pasejo clears it after `clipboard-timeout`.

To run either script on your own Windows checkout:

```powershell
pwsh ./dev/verify-windows-install-manifest.ps1
cargo build --release --bin pasejo
pwsh ./dev/verify-windows-e2e.ps1 -Binary target/release/pasejo.exe
```

## Manual on a real Windows machine

Prerequisites: a released Windows build of `pasejo`, installed the way a user
installs it (the zip from the release page, or winget once the package
exists), and a store with an identity, a recipient, and a secret that carries
a `url` field for a site you can log into.

- [ ] **Download and SmartScreen**: download the release zip in a browser,
      extract it in Explorer and run `pasejo.exe`. Note whether SmartScreen or
      the browser warns, and whether the file's properties show a digital
      signature.
- [ ] **Real-user PATH**: after the zip (or winget) install, a new terminal of
      a normal user account finds `pasejo` without editing `PATH` by hand, or
      the install instructions say what to add.
- [ ] **Register the host** for your browser, e.g.
      `pasejo browser install-manifest --browser edge --extension-id <id>`
      (the id is shown on `edge://extensions` after the unpacked
      `dist/chromium` extension loads). Repeat for `chrome` / `firefox` as
      needed.
- [ ] **The browser starts the host**: with the extension installed, opening
      the popup lists matches rather than a connection error. CI covers the
      wrapper started the way the browsers start it; this checks that the
      browser itself finds the registration and starts it.
- [ ] **Popup fill** injects username + password into a login form.
- [ ] **Per-host store memory**: pick a non-default store for a site, fill,
      reopen the popup on that site — the store is restored.
- [ ] **Multi-store streaming**: with more than one store configured, the *All
      stores* entry fans out and renders results as each store answers.
- [ ] **Basic-auth opt-in (default off)**: enable the popup's basic-auth
      toggle, visit a site that returns `401` with a single matching stored
      credential — it is supplied automatically; visit one with zero or
      multiple matches — the browser's native dialog appears instead.
- [ ] **Clipboard on a desktop**: `pasejo secret show --clip <name>` shows the
      desktop notification when the clipboard is cleared, and the secret does
      not appear in the clipboard history (Win+V).
- [ ] **Uninstall is clean**: re-running `install-manifest` re-points the
      registry value; removing the registry key + manifest + `.cmd` stops the
      browser from launching the host.

When all manual boxes pass on a real Windows machine, drop the note in
`CLAUDE.md` that no real browser has been driven through the Windows host,
and the "not yet exercised on a real Windows machine" caveat in the
web-extension README.
