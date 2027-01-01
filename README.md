# WardenBerry

An unofficial client for Bitwarden® vaults on the BlackBerry Passport and other BlackBerry 10 phones. A native Cascades app.

WardenBerry is not made, endorsed or supported by Bitwarden, Inc. Bitwarden is a trademark or registered trademark of Bitwarden, Inc. in the United States and/or other countries.

Status: **0.6.0 alpha**

<p>
  <img src="docs/screenshots/wardenberry-1-list.png" width="360" alt="Vault list with search and filters, names covered">
  <img src="docs/screenshots/wardenberry-2-other.png" width="360" alt="Other items, names covered">
</p>

- Sign in to bitwarden.com, bitwarden.eu or your own server (`https://` with a valid certificate). Two-step login with an authenticator app or an e-mail code, and the code for new devices.
- Search by name, user name, web address or folder; filter favorites and logins.
- Open an item to see its fields. Tap a line to copy it; the clipboard is cleared again after a minute. Passwords stay hidden until you press *Show*.
- One-time codes (TOTP) for logins that have a key saved.
- Logins, cards, identities, notes and SSH keys, including the ones an organization shares with you.
- Add logins and notes, and edit existing ones: name, user name, password (with a generator), first web address, one-time code key, notes and favorite. Saving needs a connection.
- **From the browser:** on a sign-in page, choose *Share > WardenBerry*. After you unlock, the list shows the logins of that site.
- **Keys:** S search, T top, B bottom, C new login, R sync, L lock; E edits the open item.
- Works offline: the last download opens with your master password, or with a PIN if you set one in Settings.

**What it can change.** Only logins and notes, one at a time, when you press *Save*. The app has no code to delete anything.

- What you did not touch goes back to the server exactly as it came, still encrypted: custom fields, passkeys, further web addresses, folder, organization.
- A replaced password moves to the item's password history (the last five), as in Bitwarden's own apps.
- If the item was changed on another device since the last sync, the save is refused instead of overwriting it.
- Cards, identities and SSH keys can only be viewed, and so can items that an organization lets you see but not change.

Not supported: security keys, Duo, single sign-on, passkeys, attachments, Send, Steam codes, and accounts on Bitwarden's newer "V2" encryption (the server refuses the sign-in with a message). Items in a format the app does not know are counted under the search box, not silently dropped.

## Your data

- The master password is used on the phone only. The server gets a hash of it, as with every Bitwarden app. It is never saved or logged.
- The downloaded vault stays encrypted the way the server sent it, and the whole file is encrypted once more (AES-256-GCM) with a key made from your account key. The session token is stored the same way. Your e-mail address, the server name and your (encrypted) account key are readable in the app's folder by someone with root.
- While unlocked, the account key and the list are in memory. The app locks itself 5 minutes after you minimise it (adjustable), and whenever you close it.
- The optional PIN (6 characters or more) keeps a second copy of the account key on the phone, encrypted with the PIN. After 5 wrong tries the app deletes that copy and asks for the master password. This limit does not stop someone who copies the files off the phone and guesses there, so a short PIN is weaker than a good master password.
- The log contains no passwords, keys, item names or addresses.
- The strength of all this is the strength of your master password: someone who copies the files off the phone can try to guess it.

The app identifies itself to the server as a command-line client called "WardenBerry (BlackBerry 10)"; that is what you will see in your list of devices.

Requires a rooted phone with developer mode to install the unsigned `.bar` (see the other Berry apps for how).

## Build

CI builds the unsigned dev `.bar` with the community BB10 toolchain (`.github/workflows/ci.yml`, artifact `wardenberry-dev-bar`).

Host tests: `bash tests/run.sh`. They check the key derivation (PBKDF2 and Argon2id) against test vectors from Bitwarden's open-source SDK, and the decryption against a made-up vault encrypted with Node.js.

## Licence

MIT. Uses [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) (Apache-2.0) and the [Argon2 reference code](https://github.com/P-H-C/phc-winner-argon2) (CC0 / Apache-2.0). Contains no Bitwarden source code.

Support: [ko-fi.com/akosjuhaszme](https://ko-fi.com/akosjuhaszme)

## Feedback

Swipe down from the top > *About* > *Bug report / feedback* is a short form that opens the phone's mail composer with your text and the app and phone version filled in. The app's log goes in only if you tick it, with names and links hidden, and nothing is sent until you press Send. You can also use the [form on GitHub](https://github.com/akosjuhaszme/wardenberry/issues/new/choose).
