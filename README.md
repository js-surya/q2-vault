# q2-vault

A card app for the Shanling Q2 running [Q2 Pod](https://github.com/DiamondBond/q2-pod) that keeps other
card apps' logins sealed on the SD card. The one key is in the Q2's internal storage, and each app gets
back only its own login, over a Unix socket. It comes with a small Go package, `vault`, for app makers.

<p>
  <img src="docs/screenshots/vault.png" width="300" alt="The Vault's page: running, one saved login (Tailscale), Erase All Logins, About">
  <img src="docs/screenshots/login.png" width="300" alt="A saved login: when it was saved, and Remove">
</p>
<p>
  <img src="docs/screenshots/apps.png" width="300" alt="Library → Apps, with the Vault's row">
  <img src="docs/screenshots/about.png" width="300" alt="About: version, made by, thanks">
</p>

## Apps that use it

- [**Tailscale**](https://github.com/js-surya/q2-tailscale) (q2-v0.8 and later): its HTTPS certificate's
  private keys and its log key go into the Vault, and its working folder moves to RAM, so nothing of it
  but received files stays on the card. Its login stays in the Q2's internal storage.

- **Q2 Pod's scrobbling** (Q2 Pod 1.9.6 and later): the Last.fm and ListenBrainz logins from `.scrobble.ini` are kept in the Vault, as "Q2 Pod (scrobbling)" on its page. The Vault's `q2app` says `secrets=1`, the key that firmware looks for: it names no app, so any app with that key would be used the same way. Q2 Pod's own program, on the read-only system partition and running as root, is the one caller that isn't a card app.

On 1.9.6, scrobbling starts the Vault when needed. After a successful upload saves and verifies the
logins, **Upload Scrobbles** offers to remove them from `.scrobble.ini`. Last.fm’s API key and secret
stay in that file; the Vault keeps the account’s session key (or password) and ListenBrainz token.

If moving from development firmware that wrote `VAULT=1` in `.scrobble.ini`, back up the file and
change those markers to `SECRETS=1` for 1.9.6. Last.fm also needs its `API_KEY` and `API_SECRET`
in the `[LASTFM]` section; keep any saved account credentials in the Vault.

Your app can too: see [For app makers](#for-app-makers).

## What it does

Card apps keep their logins as plain files on the SD card (a Jellyfin or Plex token, a Deezer cookie,
Subsonic credentials). The card is exFAT, which has no permissions: anyone who reads the card in another
device, uses USB storage, or runs a file manager sees them.

With the Vault, an app that supports it keeps its login sealed (XChaCha20-Poly1305) in
`/.q2vault/<id>.sealed` on the card. The key lives in `/mnt/data/apps/vault`, root only, and never on the
card. A card read anywhere else shows only ciphertext. It is for people who use apps that log in to a
service, and for the makers of those apps. Playback never waits on it: there is no PIN and nothing to unlock.

### How it runs

- **It opens when it is needed.** With `needs=vault` in an app's `q2app`, the firmware starts the Vault
  before the app. Q2 Pod 1.9.6 supports `needs=` and the App Store installs the needed apps with the app.
  On older firmware the Vault starts with Wi-Fi (`wifi=1`), or when you open its row, and apps
  that find no Vault use their own plain file as before.
- **It closes itself only on firmware with `needs=`** (the firmware lists `needs` in
  `/tmp/q2-addon.caps`): 30 seconds after the last app that uses it stops, 60 seconds after you last
  opened its page. That firmware starts it again before the next app that needs it. Apps keep their
  login in memory, so closing signs nothing out, and while an app plays in the background the Vault
  stays. An app that has asked it anything counts as one that uses it until the Vault ends, so an app
  signing in for the first time keeps it open. **On firmware without `needs=` it never closes itself:**
  nothing would start it again for the next app. Wi-Fi going away (its `wifi=1` stop), USB storage and
  shutdown still stop it.
- **Its page** is in Library → Apps → Vault: the apps with a saved login and the date, **Remove** per app
  (it asks to sign in next time) and **Erase All Logins**, which deletes every login and makes a new key,
  for selling or lending the Q2. Both ask first: press twice. Apps already running keep their login in
  memory after Erase All Logins until they stop, and a login one of them saves afterwards is sealed with
  the new key. The page never shows a secret.
- **A removed app's login is deleted** 7 days after the Vault first sees the app missing (a card swap or
  an update moves files briefly, so not at once). The check runs each time the Vault starts. Until then
  the page shows "(not installed)". It never deletes on a clock set before 2026.
- **Updating the Vault** keeps the key and the logins. Removing it while it runs deletes both; removed
  while closed, the key stays, so a reinstall opens the same logins.

## Security

### What it protects

- A card read on a computer, over USB storage, or through a file manager shows no logins, only ciphertext.
- Each app can get only its own login: the request carries no app name; the Vault finds out who asks from
  the kernel (the caller's pid, then `/proc/<pid>/exe`, which must be `/mnt/mmc/.<id>/q2-<id>`, or
  `/mnt/mmc/.q2/apps/<id>/q2-<id>` for an app Q2 Pod 2.0.6 has moved there).
- A sealed file renamed to another app's id does not open. A file that won't open answers "nothing saved"
  and is kept as `<id>.sealed.bad`, never silently deleted.
- Writes are whole or not at all: a power cut or a pulled card leaves the old login.
- No secret or key is ever logged.

### Limits

- **No hardware key.** The key is in internal storage, readable by root. A root shell or a dump of the
  flash reads it.
- **A malicious app already on the Q2 can race for another app's login:** it connects, keeps the
  connection in a forked child, then runs the other app's binary in its own process, so the Vault sees
  that app. There is no cheap complete fix while all card apps share uid 1000 (the same uid can also read an
  app's memory unless the app sets `prctl(PR_SET_DUMPABLE, 0)`). The Vault protects logins from the card
  being read elsewhere, not from a hostile app on the Q2. Only install apps you trust.
- **Identity is the running binary.** An app that starts another app's real binary under its own control
  (a debugger, or `LD_PRELOAD` for a dynamically linked binary) gets past it. An app that overwrites
  another app's binary on the card would be handed that app's login at its next start. So would one
  that puts its own file where the Vault also looks for that app (`.<id>/` or `.q2/apps/<id>/`) and
  runs it.
- **While the Vault isn't running, another app could listen on its socket path.** The client therefore
  refuses a socket not owned by root and sends nothing.
- **Any app can rewrite the Vault's own files on the card** (`.vault/q2-vault`, `run`), which are
  exFAT like the rest of it, and so run as root at the Vault's next start. That is true of every
  `root=1` card app on today's firmware, not only the Vault.
- **Logins only.** Music, settings and caches are not encrypted. Of the firmware's own logins, only
  scrobbling's are kept, and only on firmware that supports it.
- **Swapping cards:** the other card's logins stay on that card; on this one, apps sign in again.

## For app makers

For Q2 Pod 1.9.6, an app that stores its own logins in Vault adds `needs=vault` to its manifest.
Use Vault q2-v0.3 or later for the firmware's scrobbling integration. Existing card-app clients keep
the same Q2VAULT/1 protocol.

### Manifest and app identity

For an app whose id is `example`, install the running binary as `/mnt/mmc/.example/q2-example` and
add this to `/mnt/mmc/.example/q2app` alongside its other settings. With `relocatable=1`, Q2 Pod 2.0.6
moves the folder to `/mnt/mmc/.q2/apps/example/`; the app keeps its id and its saved login there (Vault
q2-v0.5 or later).

```ini
name=Example
needs=vault
```

`needs=vault` is the released dependency key in 1.9.6. Keep it when updating existing apps, including
Tailscale. The App Store can install the dependency with your app, and the firmware starts installed
dependencies before launching it. It follows one level of dependencies and accepts up to four valid,
comma-separated app ids. List Vault directly even if another dependency also needs it. Launching a
dependency does not wait for its socket to become ready; use the client's startup retry below.

Your app does not need `root=1` just to use Vault. Keep your existing network, row and other manifest
settings. Start the real card binary from your launcher and maintain `/tmp/q2-example` with a live
launcher pid, removing it on exit. Vault uses that pid file when deciding whether a client is still
running. Calling from an interpreter or a shell tool identifies that interpreter or tool, not your
app, and is refused.

The app id must be 1–15 lowercase letters, digits or hyphens, and must match both its folder and binary
name. `vault` and `q2pod` are reserved. Requests carry no app id: Vault identifies the running binary
through the kernel and `/proc`, so an app reads and writes only its own entry. Keep your id stable
across updates to keep using the same saved login.

These similarly named settings have different jobs:

| Setting | Where it belongs | Purpose |
|---|---|---|
| `needs=vault` | A client app's `q2app` | Starts Vault before the app; valid in firmware 1.9.6 |
| `secrets=1` with `root=1` | Vault's own `q2app` | Lets firmware discover a provider for Q2 Pod's scrobbling credentials |
| `SECRETS=1` | A migrated service section in `.scrobble.ini` | Tells the firmware to retrieve that service's account credentials from the provider |

Client apps using Vault do not add the provider's `secrets=1` flag or edit `.scrobble.ini`. The old
`VAULT=1` development-firmware marker is not the released scrobbling marker; it never replaces
`needs=vault` in a client manifest.

### Client and startup

The `vault` package is Linux only, uses only the standard library, and can be copied as is (the `vault/`
directory, without its test files). Import it from your own module after copying it, for example
`your-module/internal/vault`. Elsewhere every call that reaches the socket returns `ErrNotVault`.

```go
secret, err := vault.Get()
```

- `Get() ([]byte, error)`, `Put([]byte) error` (1 byte to 16 KB), `Delete() error` (succeeds whether or
  not one existed).
- With no Vault installed (`/mnt/mmc/.vault/q2-vault` missing) the calls return `ErrNoVault` at once. With
  it installed but not answering, they retry every 250 ms for up to 15 s while its launcher runs
  (`/tmp/q2-vault` names a live pid: it may be starting), then return `ErrNoVault`; with no launcher
  running, `ErrNoVault` at once.
- **`ErrNoVault` while the Vault is installed means "not now"** (it is closed: on firmware without
  `needs=` it starts with Wi-Fi or its row). Keep the plain file, don't move it in, and if it was a
  `Delete` (Sign Out), try the `Delete` again later so no login stays sealed on the card.

| Error | Meaning | What to do |
|---|---|---|
| `ErrNone` | nothing saved | sign in, then `Put` the token |
| `ErrCardAway` | the card is not mounted | keep what you hold in memory; ask again later |
| `ErrNoVault`, `ErrUnavailable` | no Vault, the Vault not running now, or it closed the connection with no answer (temporary) | use your own plain file as before; don't migrate; try the Vault (and a pending `Delete`) again later |
| `ErrNotVault` | the socket peer is not root, or its identity could not be checked | use your own plain file, warn, and never migrate into it or delete the plain file |
| `ErrRefused`, `ErrTooLarge`, `ErrBadRequest` | a bug, or an app the Vault doesn't know | don't retry |

### Saving, migrating and signing out

- **Save account credentials:** keep reusable session keys or tokens rather than passwords when the
  service supports them. One app has one opaque entry, so encode multiple account fields in one
  versioned body. `Put` replaces the whole entry; it does not merge fields. The total encoded body
  must fit in 16 KB. Never log credentials or pass them through command-line arguments.
- **Move an existing plain file in:** read its bytes, `Put` them, `Get` them back and compare exact
  bytes, then delete the plain file only after all three steps succeed. Check deletion errors too.
  If saving, reading or comparing fails, keep the original file. If there is no old file, try `Get`
  before asking the user to sign in. Do not overwrite a saved login merely because Vault is temporarily
  unavailable.
- **Sign out:** call `Delete` and clear your in-memory login and any plain fallback copy. A temporary
  failure does not mean the sealed login was deleted. Record a pending deletion in your app's own
  state, retry when Vault is available, and complete it before accepting an old sealed login again.
- **Handle lifecycle changes:** keep the current login in memory while playing. When the card is away
  or Vault is unavailable, retry later. USB storage and shutdown stop card apps; older firmware
  ignores `needs=` and relies on Vault's Wi-Fi startup or its row. Do not launch the root Vault from
  your unprivileged app or change its socket permissions.
- **Reduce exposure:** call `prctl(PR_SET_DUMPABLE, 0)` at start so other uid 1000 apps cannot read
  your memory. The client verifies the socket peer is root before sending credentials. For other
  languages, verify the peer uid with `SO_PEERCRED` before sending anything.

For firmware scrobbling, 1.9.6 keeps Last.fm's `API_KEY` and `API_SECRET` in `.scrobble.ini` for
linking and signed API calls. Its session key (or password) and the ListenBrainz token go into Vault.
After a successful manual upload saves and verifies the credentials, the firmware can offer to remove
the plain account credentials from the card; it keeps the API pair, settings and `SECRETS=1` markers.
That firmware flow is separate from your app's own migration and Sign Out handling.

The released dependency and provider behavior is defined in Q2 Pod 1.9.6's
[card-app launcher](https://github.com/DiamondBond/q2-pod/blob/1.9.6/patch/addon.c),
[secrets client](https://github.com/DiamondBond/q2-pod/blob/1.9.6/patch/secrets.c), and
[scrobbler](https://github.com/DiamondBond/q2-pod/blob/1.9.6/patch/scrobble.c).

### The protocol: Q2VAULT/1

For apps not written in Go. Connect to `/tmp/q2-vault.sock` and verify the connected peer is root
with `SO_PEERCRED` before sending a request. One request per connection: write the request, shut down your write side, read the answer until it closes.
Lines end in `\n`; a body follows the second line as raw bytes.

```
request:  Q2VAULT/1\n<op>\n[body]
answer:   Q2VAULT/1\n<status>\n[body]
```

| Op | Body | Answer |
|---|---|---|
| `get` | none | `ok` + the secret, or `none` when nothing is saved |
| `put` | the secret, 1 byte to 16 KB | `ok` once sealed and written; `too-large` over 16 KB |
| `delete` | none | `ok`, whether or not one existed |

| Status | Meaning |
|---|---|
| `ok` | done |
| `none` | the app has no saved login |
| `refused` | the caller isn't a card app the Vault can identify |
| `too-large` | over 16 KB |
| `card-away` | the card isn't mounted; the app keeps what it has and asks later |
| `bad-request` | anything malformed |

A connection closed with no answer is a temporary failure: try again later. A connection idle for 5 s is
closed.

## Install

Unzip the [latest release](https://github.com/js-surya/q2-vault/releases/latest)'s
`q2-vault-vX.Y-SHA.zip` at the root of the card (it makes the `.vault` folder), or install it from
**System settings → App Store** once it's listed there. Its row is in **Library → Apps**.

Tested on a Shanling Q2 with Q2 Pod 1.9.3 (Vault started with Wi-Fi) and a 1.9.4 dev build with
`needs=` (started before each app that needs it, closed itself when unused).

## Design

[docs/design.md](docs/design.md): the file format, the keys, the protocol, how the caller is identified,
and the reasons for each choice.

## Build

Needs Go (the version in `go.mod`) and python3:

```sh
sh contrib/shanlingq2/build.sh       # target/shanlingq2/.vault and the release zip
go test ./...
```

The binary is static Go for 32-bit little-endian MIPS (soft float). Put only what `build.sh` produces on
the Q2.

## Credits

- [q2-subsonic](https://github.com/andsuor/q2-subsonic) by andsuor (MIT) and
  [q2-tailscale](https://github.com/js-surya/q2-tailscale) (MIT): the launcher, build and packaging
  scripts and Q2SPOT/1 framing.
- [Q2 Pod](https://github.com/DiamondBond/q2-pod), the firmware this app runs on, by
  [DiamondBond](https://github.com/DiamondBond) and the Q2 Pod community.
- [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) (BSD-3-Clause) for XChaCha20-Poly1305 and
  BLAKE2b.

## License

MIT. See `LICENSE`.
