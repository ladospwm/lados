# Entry templates — design proposal

Status: **Phases 0-2 implemented** (stable custom-field keys and kinds, merge by
key; built-in catalogue, picker and dynamic editor; user-defined templates kept in
the vault). Scope: let a `Entry` be more than a login,
using a data-driven template catalog plus user-defined templates. Everything stays
inside the encrypted vault; the server never learns the shape of an entry.

## Why

Today `EntryContent` is a login: `title, username, password, url, notes,
expiration_date, icon, custom_fields`. Users also store things that are not
website logins: database credentials, server/SSH logins, Wi-Fi passwords, API
keys, software licences, bank cards, identities, recovery codes. They can shove
them into a login or into free-form custom fields, but there is no structure, no
labels, no per-field secrecy, and the editor does not help.

Storing extra text costs nothing: the vault is encrypted as a whole, so a
template is just structure — labels and field kinds — not more cryptography.

## Goals

- A curated catalog of common, non-password secrets.
- Users can create and keep their own templates.
- Templates are **data**, never a Rust struct per template.
- No behaviour change for plain logins.

## Non-goals (v1)

- TOTP / one-time codes (decided out of scope).
- Attachments: SSH keys, certificates, files (second phase).
- Auto-filling anything other than `username` / `password` / `url`.
- Auto-updating existing entries when a template changes.

## Data model

### `EntryContent`

Add:

```rust
pub template: String,      // template id, e.g. "login"; default "login"
pub schema_version: u16,   // default 1
```

Plus a forward-compatibility bucket so an older app never drops fields written by
a newer one:

```rust
#[serde(flatten)]
pub extra: BTreeMap<String, Value>, // unknown fields, preserved on save
```

`EntryContent` derives `Zeroize`; a manual implementation must also wipe `extra`
(it can contain future secrets), or store it as a string map and zeroize the
values. This is the one non-trivial Rust detail.

### `CustomField`

Today: `{ name, value, protected }`. Extend to:

```rust
pub struct CustomField {
    pub key: String,        // stable id, never changes when the label is renamed
    pub name: String,       // editable label shown in the UI
    pub value: String,
    pub protected: bool,    // masked + reveal/copy, like a password
    pub kind: FieldKind,    // how to render/validate (default Text)
    pub generate: bool,     // the password generator may fill it (default false)
}

pub enum FieldKind { Text, Multiline, Url, Email, Number, Date, Ip, Port }
```

- `Vec<CustomField>` order **is** the display order.
- `protected` stays the single source of truth for secrecy; `kind` is only
  formatting/validation. A secret private key is `Multiline + protected`.
- `key` is the merge/search identity. Renaming `name` must never change it.

### Template catalog

```rust
pub struct TemplateDefinition {
    pub id: String,          // "database", "wifi", user-<uuid>
    pub name: String,
    pub category: String,
    pub icon: Option<Icon>,
    pub fields: Vec<FieldSpec>,
}

pub struct FieldSpec {
    pub key: String,
    pub label: String,
    pub kind: FieldKind,
    pub protected: bool,
    pub generate: bool,
    pub required: bool,      // UI hint only; never blocks saving a partial entry
    pub placeholder: Option<String>,
}
```

- **Built-in** templates: bundled as JSON in the app (offline-first). Non-secret,
  no server needed. Optional future: refresh from the website, but not required.
- **User** templates: stored in the vault (`Vault.templates`, `#[zeroize(skip)]`,
  encrypted with everything else) so they sync and are backed up. Merge by `id`,
  newest `modified_at` wins.

## Behaviour

- **Create**: "New item" opens a template picker (grid + search). `Cmd/Ctrl+N`
  keeps the fast path straight to **Login**.
- **Preset semantics**: choosing a template prefills the editor's field list.
  The entry stores its own `custom_fields` snapshot plus the `template` id (for
  icon/label/filter). Editing the template later does **not** rewrite entries.
- **Edit**: add / remove / reorder fields; rename labels (key stays); toggle
  protected; pick kind; generate a value into any `generate` secret field.
- **Save as template**: capture the current entry's fields into a user template.
- **Change template marker** on an existing entry: optional, cosmetic; it never
  deletes fields.

## Merge & sync

- `custom_fields` must merge **by `key`**, three-way from the last shared version
  (same approach as the other content fields), instead of picking one whole list.
  This is what lets two devices edit different fields without losing one side.
- Templates: merge by `id`, newest wins. Deleting a template wins too (tombstone
  or timestamp rule — decide during implementation).
- Forward compatibility: `extra` preserves anything this build does not model.

## Security

- **Autofill** uses only `username`, `password`, `url`. Template fields are
  copy/reveal only and are never injected into a page. This is a hard boundary,
  not a UI setting.
- Secrets (`protected`) are zeroized on drop; extend that to the new fields and to
  `extra`.
- The catalog is non-secret data. User templates live encrypted in the vault.
  Nothing about the entry shape is ever sent to the server.

## Search

`search_entries` should also match `custom_fields` values and names (local only).
Templates add no new search surface beyond what custom fields already are.

## Import / export

- KeePass `.kdbx`: custom strings ↔ `custom_fields` (already). `key` = slug(name).
- CSV: extra columns ↔ `custom_fields` (already).
- Templates themselves are not exported in v1; entries carry their fields, so
  data is not lost when moving between vaults.

## Migration

1. Existing entries: `template = "login"`, `schema_version = 1`.
2. Existing `custom_fields`: `key = slug(name)`, `kind = Text`, `generate = false`,
   de-duplicate repeated keys (`pin`, `pin-2`, …).
3. `Vault.templates`: empty by default (`#[serde(default)]`).

## Compatibility with older versions

An older build opening a newer vault must **not** lose the new fields on save.
That is why `extra` (unknown-field preservation) ships **before** templates, and
why `schema_version` exists. Sync between an old and a new build is only safe once
`extra` is in the released build.

Note after Phase 0: the new custom-field metadata is safe without `extra` because
`key` is recomputed from the label when missing, so an older build editing the
entry still yields the same keys on the next load.

Note after Phase 1: without `extra`, an older build that edits a templated entry
drops `template` (it reverts to `login`) and the `kind`/`generate` hints (they
revert to text/false). The field **values are never lost**. To forbid that
outright instead, bump the vault schema version so older builds refuse to open a
newer vault; that trades a short update prompt for strict protection.

## Built-in catalog (v1, no TOTP)

| Template | Fields (`*` = protected) |
| --- | --- |
| Login | title, username, password\*, url, notes |
| Secure note | title, notes (multiline) |
| Database | host, port, database, username, password\*, connection string\* (multiline) |
| Server / SSH | host, port, username, password\*, private key\* (multiline) |
| SSH key | comment, key type, public key (multiline), private key\* (multiline), passphrase\* |
| API key / token | service, environment, key\* (multiline), expires |
| OAuth client | provider, client ID, client secret\* (multiline), authorization URL, token URL, scopes, redirect URI |
| TLS certificate | subject, issuer, serial, valid from, valid until, certificate (PEM), private key\* (PEM), passphrase\* |
| SMTP / mail server | host, port, username, password\*, security, from address |
| Wi-Fi | SSID, password\*, security type |
| Router / device | host, admin user, password\* |
| Software licence | product, licence key\* (multiline), seats, purchased, expires |
| Bank card | cardholder, number\*, expiry month/year, CVV\*, PIN\* |
| Bank account | holder, IBAN, BIC/SWIFT, bank |
| Identity | full name, date of birth, ID/passport\*, address (multiline) |
| Email account | address, password\*, recovery |
| Recovery codes | service, codes\* (multiline) |

## Phases

- **Phase 0 — foundation (done).** `key` on custom fields plus `kind`/`generate`,
  idempotent migration on load, merge by `key`, editor round-trip. The
  unknown-field `extra` bucket was deferred: keys are derived deterministically
  from the label, so an older build that drops them recomputes the same ones.
- **Phase 1 — templates (done).** `template` + `schema_version`, built-in
  catalogue, picker, hidden canonical fields per template, dynamic editor with
  field kinds, generator on `generate` fields.
- **Phase 2 — user templates (done).** `Vault.templates` (kept in the vault, so
  they sync), "Save as template" from the editor, delete from the picker, merge by
  id with a deletion tombstone.
- **Phase 3 — later.** Attachments (SSH keys, certificates), per-field history,
  optional catalog refresh from the website.

## Open questions

- Labels in English for now (product language); localisation later?
- Deleting a user template: what happens to entries that reference it? (Keep the
  entry's own fields; just fall back to a generic icon/label.)
- Do we want a "required fields" prompt on save, or purely visual? (Proposal:
  visual only.)