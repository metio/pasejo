# `pasejo docker-credential`

The `docker-credential` command is a [credential helper](https://docs.docker.com/reference/cli/docker/login/#credential-helpers) for container registries: Docker, Podman, Buildah and Skopeo start it when they need the login of a registry, and pasejo answers from a secret. Its help output looks like this:

```console
$ pasejo docker-credential --help
Answer Docker's and Podman's registry credential requests from a store (they start this)

Usage: pasejo docker-credential [OPTIONS] <OPERATION>

Arguments:
  <OPERATION>
          The operation the client appends

          Possible values:
          - get:     Print the login of the registry named on standard input
          - list:    Print the registries `get` answers for, with their usernames
          - store:   Refused: pasejo saves no login a client sends
          - erase:   Refused: pasejo removes no login for a client
          - version: Print the version

Options:
  -s, --store <STORE>
          Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration

      --username-keys <USERNAME_KEYS>
          [default: login email username]

  -v, --verbose...
          Increase logging verbosity

  -q, --quiet...
          Decrease logging verbosity

  -h, --help
          Print help (see a summary with '-h')

```

## Setup

The clients find a helper only as a program named `docker-credential-<name>` on `PATH`. Save this script as `docker-credential-pasejo` in a directory on `PATH` and make it executable:

```sh
#!/bin/sh
exec /path/to/pasejo docker-credential "$@"
```

Write `exec /path/to/pasejo docker-credential --store work "$@"` to answer from a store other than the default one. Clients started by a desktop or a service manager may not see the variables of your shell, so the script is also the place to set `PASEJO_CONFIG` or `PINENTRY_PROGRAM`.

Then name the helper for each registry it answers for, in `~/.docker/config.json` for Docker:

```json
{
  "credHelpers": {
    "registry.example.com:5000": "pasejo",
    "https://index.docker.io/v1/": "pasejo"
  }
}
```

and in `auth.json` for Podman, Buildah and Skopeo:

```json
{
  "credHelpers": {
    "registry.example.com:5000": "pasejo",
    "docker.io": "pasejo"
  }
}
```

Docker Hub has a different key in each of them: Docker looks for `https://index.docker.io/v1/`, Podman for `docker.io`.

`credHelpers` is better than `credsStore`, which sends the requests for every registry to pasejo, those for registries without a login included, and every request decrypts the store. Podman's `credential-helpers` in `registries.conf` does not work with a secret for Docker Hub: Podman then lists every login, and refuses the URL that Docker Hub is listed under.

## Secrets

A secret answers for a registry only when it says so in a `pasejo-registry` field. It holds the password or token on its first line and the user in a username field:

```text
the-password-or-token
username: alice
pasejo-registry: registry.example.com:5000
```

- **Nothing else opts a secret in.** URL fields and the name of a secret are never consulted, so the web password for `gitlab.com` does not reach `registry.gitlab.com`.
- **The field may repeat** when one login is valid for several registries.
- **Host and port have to be the same.** `registry.example.com:5000` and `registry.example.com:6000` are two registries, and a name without a port means port 443. A leading `https://` and a path are ignored; a value with `http://` or a username in it names no registry.
- **`docker.io`, `index.docker.io` and `registry-1.docker.io`** are three names of Docker Hub, and any of them works.
- **One secret per registry.** The clients send no username to choose by, so when several secrets name one registry, pasejo refuses and lists them on standard error.
- **`pasejo-fill: never` takes a secret out**, as it does for the browser. A secret with `pasejo-confirm` is refused, because the helper has nobody to ask, and so is one without a username field.

`--username-keys` selects the names of the username field.

To see which registries are answered, with their usernames, run:

```sh
pasejo docker-credential list
```

A registry that is missing there has a mistyped field, or a secret that would be refused.

## Refusals

When no secret names the registry, pasejo says so in the words the clients know, and they go on without a login. Every other refusal stops them, **pulls of public images from that registry included**: several secrets, a confirmation, a missing username, or a store that does not open.

Clients copy the standard output of a helper into their own messages and logs, so it holds only a short line without names of secrets or paths. The reason follows on standard error.

## Read-only

pasejo saves and removes no logins. `docker login` therefore fails at the end, when it hands over the login to save, even though the registry accepted it: add the secret with [`secret add`](./pasejo-cmd-secret.md) instead. `docker logout` removes nothing. Docker itself warns about that for Docker Hub only, while the message of pasejo on standard error appears for every registry.

## Prompts and parallel pulls

Each request opens the store once, and nothing is cached. `docker compose pull` asks once per image, all at the same time, so a hardware key may ask for one touch per image.

pasejo never reads from the terminal here: plugin PINs and confirmations, and the passphrases of encrypted identity files, are asked for through pinentry. Parallel requests do not wait for each other's prompts, since the store is locked only while its pull hooks run and its file is read.

## Pull hooks

A store's pull hooks run before the store is read, at most once per configured interval. A request waits up to 5 seconds for another pasejo process that holds the store, such as a `secret edit` with an open editor, and is refused then. A pull hook that runs longer than that fails the requests that arrive meanwhile. Add `--offline` to the script to skip pull hooks: `exec /path/to/pasejo --offline docker-credential "$@"`.

A hook that itself needs a registry login from the store it pulls is refused at once, because the store stays locked while the hook runs. Keep that login in another store.

## Remote stores

The organization's policies decide as they do for filling in the browser, and the server records which secret was read. Listing reads no secret.

The registries of a secret are part of what pasejo looks up before it reads the secret itself. Releases that do not know the `pasejo-registry` field leave it out there, so a secret one of them wrote is found only after a newer release wrote it again, for example with `secret edit`.
