# VaultOS Provisioning Tool (host side)

`tools/vaultos_provision.py` creates and looks after the **secret bundle** a
VaultOS vault needs: a master secret, a salt and a vault ID. It runs only on
your computer.

> **Host provisioning is not device provisioning.** This tool never talks to
> the board. Creating a bundle does not set up any device, and a bundle file
> is **not proof** that a device was ever provisioned with it. Sending the
> values to the device is a separate step that this tool does not do.

## What is in a bundle

| Field | Size | Secret? | What it is for |
|---|---|---|---|
| `master_secret` | 32 bytes = 64 hex characters | **YES** | The key material that unlocks the vault. |
| `salt` | 32 bytes = 64 hex characters | Not by itself, but keep it with the bundle | Input to the key derivation. |
| `vault_id` | 16 bytes = 32 hex characters | No (an identifier) | Names the vault. |

These match what the VaultOS device expects (`PROV BEGIN <vault_id 32 hex>
<salt 64 hex>`, `PROV SECRET <master 64 hex>`). The bundle always stores
lowercase hex.

All three values come from your operating system's secure random generator
(Python `secrets`, which uses `BCryptGenRandom` on Windows and `getrandom` on
Linux). Each value is drawn separately. No time, counter or seed is used. The
`created_utc` time in the file is only a label.

## Requirements

Python 3.12 or newer, standard library only. Nothing to install.

## How to run it

From the `dabao-sdk` folder:

```
python tools/vaultos_provision.py --help
```

You never type a secret on the command line. Every command takes **file
names only**. If you paste something by mistake, the tool rejects it without
printing it back. It may still be in your shell history, so clear that if it
happens.

## Generate a bundle

1. Pick a folder **outside** this project and outside OneDrive. An encrypted
   USB stick that you keep offline is a good choice.
2. Run:

   ```
   python tools/vaultos_provision.py generate --out E:\vault\my-vault.vaultos-bundle.json
   ```

The file name must end in `.vaultos-bundle.json`. The folder must already
exist. The tool will:

- refuse to replace an existing file (see "Replacing a bundle" below)
- refuse to write inside a git working tree or a OneDrive folder, unless you
  add `--allow-risky-location`
- write the file atomically, with permissions limited to your user account
- read the file back and verify it
- show only non-secret details. The master secret and the salt are never
  printed.

## Validate a bundle

```
python tools/vaultos_provision.py validate my-vault.vaultos-bundle.json
python tools/vaultos_provision.py info     my-vault.vaultos-bundle.json
```

`validate` checks:

- the format name and the version
- that every required field is present, with no unknown or duplicate fields
- exact lengths and lowercase hex
- that no value is all zero
- the timestamp format
- an integrity check

`info` also shows the vault ID, the creation time and whether the file
permissions are restricted. The master secret and the salt are never shown.

The integrity check only catches **accidental damage**, such as a truncated
or edited file. Anyone can recompute it, so it does not prove the file is
genuine.

## Back it up

Make at least two copies, kept in different places, neither of them on the
device:

```
python tools/vaultos_provision.py backup  my-vault.vaultos-bundle.json --out F:\copy\my-vault.vaultos-bundle.json
python tools/vaultos_provision.py compare my-vault.vaultos-bundle.json F:\copy\my-vault.vaultos-bundle.json
```

`backup` validates the source, writes the copy with the same protections, and
reads the copy back to verify it. `compare` reports only MATCH or DIFFERENT.

## Restore from a backup

1. Plug in the backup media.
2. Run `validate` on the backup copy.
3. If you need a working copy, run `backup` from the backup to a new file,
   then `compare` the two.
4. Use the working copy for the separate device step (unlock or provisioning)
   when that is supported.

Run `python tools/vaultos_provision.py recovery-help` for a short summary.

## What you must protect

- **Anyone who has the bundle can potentially unlock the vault.** Treat it
  like the vault's key.
- **If you lose every copy of the master secret, the stored data can be lost
  for good.** Nobody can recover it, including this tool and the device.
- If you lose the salt or the vault ID, the keys or the metadata may not be
  rebuilt correctly. Always keep the complete bundle.
- Keep the backup separate from the device.

## Replacing a bundle

`generate --out FILE --overwrite` asks you to type the file name to confirm.
It warns you first, because replacing the only copy for a provisioned vault
destroys access to it. Without a terminal, an overwrite is always refused.

## File protection, honestly

- **Windows:** the tool removes inherited permissions and gives Full Control
  to your user account only (`icacls`). It does this *before* any secret is
  written. Administrators can still take ownership of the file. Malware
  running as you can read it. Backup tools, sync clients and antivirus may
  copy it. The ACL does not encrypt anything.
- **Linux/macOS:** the file mode is `0600`. root can still read it.
- Writes go through a temporary file named `.vaultos-tmp-*` in the same
  folder, which is then renamed into place, so the file is never partly
  written. If the computer loses power at the wrong moment, a temporary file
  that contains the secrets can be left behind. The next `generate` warns
  about any such files, but does not delete them for you.
- **Deleting a file does not securely erase it.** Copies can remain on the
  disk, in SSD wear-levelling blocks, in backups, in the recycle bin or in
  cloud sync history.
- Python cannot reliably wipe secrets from memory. The values exist in
  process memory while the tool runs.
- `.gitignore` ignores `*.vaultos-bundle.json` and `.vaultos-tmp-*` as a
  second safety net. Never commit a bundle.

### Why the bundle is not encrypted

Encrypting the file with a password only helps if the password is strong and
the key derivation is memory-hard. A weak scheme gives false comfort, and it
adds a second secret that can be lost. Instead, the tool expects you to store
the bundle on media you protect: an encrypted USB drive (for example
BitLocker To Go), a safe, or an offline machine. Encrypted backups can be
evaluated later as a separate feature with its own threat model.

## What this tool does not do

- It does not open serial ports or talk to the board over USB.
- It does not provision, unlock, format or wipe a device.
- It does not touch RRAM.
- It does not store secrets anywhere except the file you name.
- It does not prove that a device holds the same values.
- It does not make backups secure by itself. That depends on where you keep
  them.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | invalid bundle, or the two files are DIFFERENT |
| 2 | wrong command-line arguments (they are not echoed) |
| 3 | refused for safety, or a file error |

## Tests

```
python -m unittest discover -s tests/vault_provision_host -v
```

The tests use synthetic values and temporary folders, and never print a
generated value.
