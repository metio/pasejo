Passkeys stay out of an export unless it asks for them with `--passkeys`;
then each joins the login of its name with its private key, and a passkey
without a secret becomes a login of its own.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import bitwarden vault.json
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Secrets imported: 3
Warning: these logins were imported without their passkeys, which are not single ES256 passkeys: Old

$ pasejo export bitwarden --pretty
Warning: the export contains every secret in plaintext.
These passkeys are not part of the export; pass --passkeys to export them with their private keys: Forge, work/Mail
{
  "folders": [
    {
      "id": "[..]",
      "name": "work"
    }
  ],
  "items": [
    {
      "id": "[..]",
      "folderId": null,
      "organizationId": null,
      "collectionIds": [],
      "name": "Old",
      "notes": "",
      "fields": [],
      "login": {
        "username": "carol",
        "password": "pw",
        "uris": [
          {
            "match": null,
            "uri": "https://old.example.net/"
          }
        ]
      },
      "type": 1
    },
    {
      "id": "[..]",
      "folderId": "[..]",
      "organizationId": null,
      "collectionIds": [],
      "name": "work/Mail",
      "notes": "",
      "fields": [],
      "login": {
        "username": "alice@example.com",
        "password": "hunter2",
        "uris": [
          {
            "match": null,
            "uri": "https://mail.example.com/"
          }
        ]
      },
      "type": 1
    }
  ]
}

$ pasejo export bitwarden --pretty --passkeys
Warning: the export contains every secret in plaintext.
Warning: the export holds the private keys of 2 passkeys. Anybody holding it can sign in with them.
{
  "folders": [
    {
      "id": "[..]",
      "name": "work"
    }
  ],
  "items": [
    {
      "id": "[..]",
      "folderId": null,
      "organizationId": null,
      "collectionIds": [],
      "name": "Forge",
      "notes": "",
      "fields": [],
      "login": {
        "username": "bob",
        "password": "",
        "uris": [
          {
            "match": null,
            "uri": "https://forge.example.org"
          }
        ],
        "fido2Credentials": [
          {
            "credentialId": "b64.AQIDBAUGBwgJCgsMDQ4PEBESExQ",
            "keyType": "public-key",
            "keyAlgorithm": "ECDSA",
            "keyCurve": "P-256",
            "keyValue": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgRllVrZ50oWVex6JD86t6fJ7Y0_kr0zzUyCUDVzfNr-KhRANCAAQLKc0fZi9LfN5Mt_29jAfMj1TBgV--JVptZRe_F47t2V3eKvaav5hkJEDKvrCRWt5Y8Q9NmFz5gXLhJX9rIg-7",
            "rpId": "forge.example.org",
            "userHandle": "Ym9i",
            "userName": "bob",
            "counter": "0",
            "rpName": "forge.example.org",
            "userDisplayName": "bob",
            "discoverable": "true",
            "creationDate": "2026-11-01T10:00:00.000Z"
          }
        ]
      },
      "type": 1
    },
    {
      "id": "[..]",
      "folderId": null,
      "organizationId": null,
      "collectionIds": [],
      "name": "Old",
      "notes": "",
      "fields": [],
      "login": {
        "username": "carol",
        "password": "pw",
        "uris": [
          {
            "match": null,
            "uri": "https://old.example.net/"
          }
        ]
      },
      "type": 1
    },
    {
      "id": "[..]",
      "folderId": "[..]",
      "organizationId": null,
      "collectionIds": [],
      "name": "work/Mail",
      "notes": "",
      "fields": [],
      "login": {
        "username": "alice@example.com",
        "password": "hunter2",
        "uris": [
          {
            "match": null,
            "uri": "https://mail.example.com/"
          }
        ],
        "fido2Credentials": [
          {
            "credentialId": "0f8e6c3a-1b2d-4e5f-8a9b-0c1d2e3f4a5b",
            "keyType": "public-key",
            "keyAlgorithm": "ECDSA",
            "keyCurve": "P-256",
            "keyValue": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHtZHwfZyc_wnMxw1UHgh9e3ULAL0iInliuHgktijRGChRANCAAS2h4u_1v7swZhU-l9WdaUXYawsSrRgdfev1rgEm4NcvI4AsSUZ-DIb2Ja2SO51H-30CO60HnJrqMksd1tubc1p",
            "rpId": "mail.example.com",
            "userHandle": "YWxpY2U",
            "userName": "alice@example.com",
            "counter": "0",
            "rpName": "mail.example.com",
            "userDisplayName": "alice@example.com",
            "discoverable": "true",
            "creationDate": "2026-11-01T10:00:00.000Z"
          }
        ]
      },
      "type": 1
    }
  ]
}

```
