# `pasejo provider`

The `provider` command lets [secretspec](https://secretspec.dev) read secrets from pasejo stores. secretspec declares the secrets an application needs in `secretspec.toml` and resolves them from a provider; `pasejo provider` is such a provider, speaking secretspec's [Secret Provider Protocol](https://secretspec.dev/reference/provider-protocol) (version 1, secretspec 0.21 or later) on stdin and stdout. secretspec starts it; it is not meant to be run by hand. Its help output looks like this:

```console
$ pasejo provider --help
Serve secrets to secretspec as its provider (secretspec starts this)

Usage: pasejo provider [OPTIONS]
       pasejo provider <COMMAND>

Commands:
  register  Register pasejo with secretspec as a provider
  help      Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

## Registration

secretspec finds external providers through a registration file. `pasejo provider register` writes one for the running `pasejo` executable, so provider URIs starting with `pasejo://` select pasejo:

```console
$ pasejo provider register --help
Register pasejo with secretspec as a provider

Usage: pasejo provider register [OPTIONS]

Options:
      --scheme <SCHEME>  The scheme of the provider URIs that select pasejo, such as `pasejo://work` [default: pasejo]
      --print            Print the registration instead of writing it
  -v, --verbose...       Increase logging verbosity
  -q, --quiet...         Decrease logging verbosity
  -h, --help             Print help

```

The file is `pasejo.secretspec.json` in secretspec's per-user `providers.d` directory: `$XDG_CONFIG_HOME/secretspec/providers.d` (else `~/.config/secretspec/providers.d`) on Linux, `~/Library/Application Support/SecretSpec/providers.d` on macOS and `%APPDATA%\SecretSpec\providers.d` on Windows. `--print` shows it without writing it:

```json
{
  "executable": "/usr/local/bin/pasejo",
  "environment": [
    "PASEJO_*",
    "PINENTRY_PROGRAM"
  ]
}
```

secretspec starts the executable as `<executable> provider` and passes it only a fixed set of environment variables (`PATH`, `HOME`, `XDG_*`, `LANG`, `SSH_AUTH_SOCK`, `DISPLAY` and a few more) plus those the registration lists, which here are pasejo's own (`PASEJO_CONFIG`, `PASEJO_DEFAULT_STORE` and the rest) and `PINENTRY_PROGRAM`. Register again after moving the `pasejo` executable, since the file names its absolute path. `--scheme NAME` registers a second scheme, for example `pasejo-work`, which secretspec then selects with `pasejo-work://` URIs.

secretspec refuses a registration when its group or others can write to the file, the executable or any directory above either of them (sticky directories such as `/tmp` excepted), or when one of them belongs to a user other than you and root. On Linux and macOS, `register` therefore creates missing directories with mode `0700` whatever the umask. It leaves existing directories as they are and warns about each directory that makes secretspec refuse the registration, and about an executable its group or others can write to, so a group-writable `~/.config` or `~/.cargo/bin` needs a `chmod go-w` from you. On Windows, where secretspec checks access control lists, `register` checks nothing.

## Provider URIs

```text
pasejo://[STORE][?template=TEMPLATE&offline=true]
```

- `STORE` is the pasejo store to read. Without it, pasejo's default store applies. Percent-encode characters a URI cannot hold, such as `pasejo://my%20store`.
- `template` is where secretspec's own naming convention puts a secret: `{project}`, `{profile}` and `{key}` are replaced by the project, the profile and the secret's name. The default is `secretspec/{project}/{profile}/{key}`, the layout of secretspec's `pass` and `gopass` providers. A template must contain `{key}`.
- `offline=true` skips the stores' pull hooks.

Select pasejo for a run with `secretspec run --provider pasejo://work -- ./deploy.sh`, or name it in an alias of `secretspec.toml`:

```toml
[providers]
team = "pasejo://work"

[profiles.production]
DATABASE_PASSWORD = { description = "Production database password", providers = ["team"] }
```

## Secrets in a store

A secret without a `ref` in `secretspec.toml` is read from the first line of the secret the template names, where pasejo keeps the password by convention. With the default template, `DATABASE_PASSWORD` of project `payments` and profile `production` is the secret `secretspec/payments/production/DATABASE_PASSWORD`.

A `ref` names an existing secret instead:

| Coordinate | Meaning |
| --- | --- |
| `item` | The secret's path, such as `api/github.com/token`. |
| `field` | The value of a `FIELD: value` line of the secret, without surrounding whitespace. `line:N` reads line `N` instead, counted from the end when negative (`line:-1` is the last line). Without `field`, the first line. |
| `vault` | The store, instead of the one the URI names. |

```toml
[profiles.production]
GITHUB_TOKEN = { description = "GitHub API token", ref = { item = "api/github.com/token" } }
DB_USER = { description = "Database user", ref = { item = "db/prod", field = "username" } }
DEPLOY_KEY = { description = "Deploy key", ref = { item = "ssh/deploy", field = "line:2", vault = "infra" } }
```

A missing secret, line or field is reported to secretspec as missing, so its fallback providers and its own `required` and `default` settings decide what happens next. secretspec's other coordinates (`section`, `version`) are refused.

## Behavior

The provider only reads. secretspec's `set`, and values it generates or prompts for, are not written to pasejo stores; store them with `pasejo secret add`.

Every read goes through the same steps as `pasejo secret show`: the store lock, the pull hooks and one decryption per store, and remote stores work as usual. secretspec asks for several secrets at once, and each store is then decrypted once for all of them, which matters for hardware keys that ask for a touch per decryption.

The provider has no terminal: stdin and stdout carry the protocol. Identities protected by a passphrase are therefore left out, and plugin identities ask for a PIN or a confirmation through `PINENTRY_PROGRAM` (else `pinentry` on `PATH`). A store that only a passphrase-protected identity opens fails with secretspec's `interaction_required` error.

The protocol forbids passing pasejo's own error messages to secretspec, since they name secrets, stores and paths, so secretspec only learns the kind of a failure, and pasejo writes no log output while it serves. When a read fails, run the same read with `pasejo secret show` to see the full error.
