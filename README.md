<!--
SPDX-FileCopyrightText: The pasejo Authors
SPDX-License-Identifier: 0BSD
-->

# pasejo

`pasejo` (esperanto for `passage`) is a re-implementation of [passage](https://github.com/FiloSottile/passage) in Rust for teams. It uses [age](https://age-encryption.org/) keys for encryption and decryption, stores all your passwords locally, and offers a simple command line interface.

Its main features are:

- Support multiple stores with multiple recipients and identities
- Support for SSH and age keys as identities and recipients
- Support for text-based secrets as well as one-time passwords (TOTP/HOTP)
- Clipboard support for secrets and one-time passwords
- Completions for various shells (bash, elvish, fish, powershell, zsh)
- Execute automated commands before/after reading/writing secrets/passwords 

> [!IMPORTANT]
> `pasejo` relies on the [age crate](https://crates.io/crates/age) which itself is in beta and not intended for production use. Therefore, this project is not intended for production use either. Use at your own risk.

![usage](./vhs/demo.gif)

## Usage

Checkout the [docs](./docs/README.md) if you want to learn more about `pasejo` and how to use it.

## Development

[breto](https://github.com/metio/breto) provides the toolchain, and `.breto.edn` defines two gates:

- `breto run ci-local` runs before every push: format check, clippy, a type check of every target, the unit tests and the CLI snapshot suites. It takes 1 to 7 minutes in a warm worktree, depending on the change and the load of the machine, and 45 to 70 minutes on a busy 12-core Mac mini when nothing is compiled yet.
- `breto run ci-full` runs `ci-local` and every other check of CI that one host can run. Run it when a change adds or alters a long-running test, or to analyse a CI failure.

Only CI runs the server on PostgreSQL, the Windows tests, the release targets, the container images and the web extension suite. On macOS the D-Bus, polkit and systemd tests compile to nothing. On Linux `ci-full` needs `dbus`, `libsecret-tools` and `libpcsclite-dev`.

## License

[0BSD](LICENSES/0BSD.txt).
