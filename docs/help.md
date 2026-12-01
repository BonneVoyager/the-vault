# Vault Help

Vault keeps your passwords in one encrypted file on this Mac. Nothing leaves the file unless you put the file in a synced folder yourself.

## Unlocking

Type your master password and press Return. If Touch ID is turned on in Settings ▸ Security, Vault asks for your fingerprint first; the password always works too. After a few minutes without activity Vault locks itself (Settings ▸ General ▸ Auto-lock).

## Items

Press ⌘N for a new item and pick a template. ⌘E edits the selected item, ⌘S saves, Esc cancels. Drag the handle on the left of a field to reorder fields while editing. Deleted items stay in Recently Deleted for 30 days.

## Copying secrets

⌘C on a selected row copies the username, ⌘⇧C the password, ⌘⇧T the current one-time code. The clipboard is cleared after the time set in Settings ▸ General. Hold ⌥ to reveal the masked values in the detail view while the key is down (the TOTP secret stays hidden).

## Sync between Macs

Put the vault package in a folder that iCloud Drive, Dropbox or any other service syncs, then open the same package on the other Mac. Vault merges changes from both sides; when two Macs change the same field, the later change wins and the older password is kept in that field's history. Backups are kept on each Mac, not in the synced package (Settings ▸ Sync & Backup): with automatic backups on, a copy of the vault is taken after changes, at most once an hour, and "Back up now" takes one at any time; each Mac lists only its own. They are in `~/Library/Application Support/dev.vault.app/backups`, so they do not move to another Mac with the vault; everything from the last day is kept, then one copy a day for 30 days, one a week for 12 weeks and one a month for 3 years. "Keep daily backups for" scales all of that from 15 to 120 days.

## Changing the password or the vault key

Settings ▸ Security ▸ Change… sets a new master password. Older copies of the vault (backups, a cloud service's history) still open with the old one. If the old password may be known to someone, tick "Also replace the vault key": Vault then re-encrypts every item and attachment under a new key in one step. Do this when your other Macs have synced and are locked, keep Vault open until it finishes, and expect to enable Touch ID again afterwards. Every attachment must be on this Mac first; Vault tells you which items hold ones that are not.

## Menu bar padlock

With "Show Vault in Dock" turned off, Vault lives in the menu bar instead. Click the padlock to open the window; right-click it to hide the window, lock, unlock or quit. With "Launch at login" on, Vault starts there silently.

## Keyboard shortcuts

| Action | Keys |
|---|---|
| Search | ⌘F |
| New item | ⌘N |
| Edit / Save / Cancel | ⌘E / ⌘S / Esc |
| Copy username / password / one-time code | ⌘C / ⌘⇧C / ⌘⇧T |
| Reveal password | ⌘⇧R |
| Open URL | ⌘⇧O |
| Favorite | ⌘D |
| Delete item | ⌘⌫ |
| Generator | ⌘G |
| Lock | ⌘L |
| Settings | ⌘, |
| Toggle sidebar | ⌃⌘S |
| Sidebar row | ⌘1 … ⌘9 |
| Close window | ⌘W |

## If something goes wrong

Settings ▸ Security ▸ "Copy diagnostics" puts a short technical summary on the clipboard with no secrets in it. If a strip says the vault file is older than the version last seen on this Mac, something put an older copy in its place: "Show backups" lists copies you can restore, and "Keep this version" accepts the file as it is. If a strip or the open screen offers "Repair", an entry inside the vault package is damaged; Repair moves it aside without deleting anything. Backups can be opened and restored from Settings ▸ Sync & Backup. Restoring replaces this Mac's copy only: if another Mac changed or deleted an item after the backup was taken, that newer change wins again when the two sync.
