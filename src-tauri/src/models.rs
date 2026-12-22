use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{Error, Result};

/// Entry-level schema version. Only bumped when an entry needs a migration that
/// cannot be derived from the data itself.
pub const ENTRY_SCHEMA_VERSION: u16 = 1;

/// The template id plain logins use; also the fallback for entries saved before
/// templates existed.
pub const DEFAULT_TEMPLATE: &str = "login";

/// Folds text to a forgiving form for search: decomposed, lower case, and without combining marks.
/// So `é` matches whether it is stored precomposed or as `e` + accent, and a plain `e` matches both.
/// Entries imported from macOS — which stores names decomposed — used to be unfindable by an
/// accented query (the red-team report, M11).
fn fold(text: &str) -> String {
    text.nfd()
        .filter(|character| !unicode_normalization::char::is_combining_mark(*character))
        .collect::<String>()
        .to_lowercase()
}

/// Version of the vault's internal structure, so future releases can migrate old files.
pub const SCHEMA_VERSION: u8 = 1;

/// How many previous versions of each entry are kept.
pub const MAX_HISTORY: usize = 10;

/// Icon shown next to an entry or a folder.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "camelCase")]
pub enum Icon {
    /// One of the icons bundled with the interface, referenced by name.
    Builtin(String),
    /// An image stored inside the vault, so it travels with the file.
    Custom(Uuid),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct CustomIcon {
    #[zeroize(skip)]
    pub id: Uuid,
    pub name: String,
    pub mime: String,
    /// Image bytes encoded as base64.
    pub data: String,
}

/// How a custom field is rendered and validated. Secrecy is still `protected`;
/// this only describes the value's shape.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FieldKind {
    #[default]
    Text,
    Multiline,
    Url,
    Email,
    Number,
    Date,
    Ip,
    Port,
}

/// Extra information attached to an entry, such as a PIN or a security answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase", default)]
pub struct CustomField {
    /// Stable identity, independent of the editable label. Filled on load for
    /// fields saved before keys existed (see `field_key`). Merge and search use it.
    pub key: String,
    pub name: String,
    pub value: String,
    /// Protected fields are masked in the interface, like passwords.
    pub protected: bool,
    /// How the value is shown and validated. Not secret, so not zeroized.
    #[zeroize(skip)]
    pub kind: FieldKind,
    /// The password generator may fill this field.
    pub generate: bool,
}

/// A stable, readable key derived from a label. Only used when a field has no key
/// yet (old entries, importers); a user's existing key is never rewritten when the
/// label changes.
pub fn field_key(label: &str) -> String {
    let mut key = String::new();
    let mut gap = true;
    for ch in label.chars() {
        if ch.is_alphanumeric() {
            key.extend(ch.to_lowercase());
            gap = false;
        } else if !gap {
            key.push('-');
            gap = true;
        }
    }
    let key = key.trim_matches('-');
    if key.is_empty() { "field".to_string() } else { key.to_string() }
}

impl CustomField {
    /// A field with a key derived from its label. Importers and tests use this.
    pub fn named(name: impl Into<String>, value: impl Into<String>, protected: bool) -> Self {
        let name = name.into();
        Self {
            key: field_key(&name),
            name,
            value: value.into(),
            protected,
            kind: FieldKind::Text,
            generate: false,
        }
    }

    /// Sets a key if there is none, and keeps keys unique within an entry.
    fn ensure_key(&mut self, seen: &mut Vec<String>) {
        let base = if self.key.trim().is_empty() {
            field_key(&self.name)
        } else {
            self.key.trim().to_string()
        };
        let mut key = base.clone();
        let mut suffix = 2;
        while seen.iter().any(|existing| existing == &key) {
            key = format!("{base}-{suffix}");
            suffix += 1;
        }
        seen.push(key.clone());
        self.key = key;
    }
}

/// One field a template contributes, as a definition (not a value).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldSpec {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub kind: FieldKind,
    #[serde(default)]
    pub protected: bool,
    #[serde(default)]
    pub generate: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub placeholder: Option<String>,
}

/// A preset entry shape. `canonical` lists which of the standard fields
/// (`title`, `username`, `password`, `url`, `notes`) the editor shows; everything
/// else travels in `fields`. Built-in templates are loaded from `templates.json`;
/// user templates live in the vault (see `UserTemplate`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateDefinition {
    pub id: String,
    pub name: String,
    pub category: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default = "default_canonical")]
    pub canonical: Vec<String>,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    /// `true` for the templates bundled with the app, `false` for the user's own.
    #[serde(default = "default_true")]
    pub builtin: bool,
}

fn default_true() -> bool {
    true
}

fn default_canonical() -> Vec<String> {
    ["title", "username", "password", "url", "notes"]
        .iter()
        .map(|name| name.to_string())
        .collect()
}

/// A template the user created: the definition plus the metadata merge needs.
/// Kept in the vault, so it is encrypted, synced and backed up with everything else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserTemplate {
    pub id: Uuid,
    pub modified_at: DateTime<Utc>,
    pub definition: TemplateDefinition,
}

impl UserTemplate {
    /// Wraps a definition under an id, keeping `definition.id` in sync (it is a
    /// string so the interface treats built-in and user templates the same).
    pub fn create(mut definition: TemplateDefinition) -> Result<Self> {
        definition.name = clean_name(&definition.name, "template")?;
        definition.category = {
            let trimmed = definition.category.trim();
            if trimmed.is_empty() { "Mine".to_string() } else { trimmed.to_string() }
        };
        let id = Uuid::new_v4();
        definition.id = id.to_string();
        definition.builtin = false;
        Ok(Self { id, modified_at: Utc::now(), definition })
    }

    /// Applies an edited definition, keeping the id and bumping the timestamp.
    pub fn update(&mut self, mut definition: TemplateDefinition) -> Result<()> {
        definition.name = clean_name(&definition.name, "template")?;
        definition.id = self.id.to_string();
        self.modified_at = timestamp_after(self.modified_at);
        self.definition = definition;
        Ok(())
    }
}

/// Everything the user can edit on an entry. Previous versions are kept in its history.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase", default)]
pub struct EntryContent {
    pub title: String,
    pub username: String,
    pub password: String,
    /// Primary website / app URL (shown first in the editor).
    pub url: Option<String>,
    /// Extra URLs that also match this login (autofill, Find for URL). Empty on older vaults.
    #[serde(default)]
    pub additional_urls: Vec<String>,
    pub notes: Option<String>,
    #[zeroize(skip)]
    pub expiration_date: Option<NaiveDate>,
    #[zeroize(skip)]
    pub icon: Option<Icon>,
    /// Which template the entry was created from. `"login"` for plain logins and for
    /// every entry saved before templates existed.
    pub template: String,
    /// Entry-level schema version for future migrations. `0` on entries saved before
    /// this field existed; filled on load.
    pub schema_version: u16,
    pub custom_fields: Vec<CustomField>,
}

/// A previous version of an entry's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRevision {
    #[zeroize(skip)]
    pub modified_at: DateTime<Utc>,
    pub content: EntryContent,
}

/// A saved account: the content plus the metadata needed to merge vaults safely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    #[zeroize(skip)]
    pub id: Uuid,
    /// `None` means the entry is not inside any folder.
    #[zeroize(skip)]
    pub folder_id: Option<Uuid>,
    pub content: EntryContent,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
    /// Last time the content changed.
    #[zeroize(skip)]
    pub modified_at: DateTime<Utc>,
    /// Last time the entry moved to another folder. Tracked apart from the content so
    /// that moving an entry in one copy and editing it in another can both survive a merge.
    #[zeroize(skip)]
    pub location_changed_at: DateTime<Utc>,
    /// Previous contents, newest first.
    pub history: Vec<EntryRevision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct Folder {
    #[zeroize(skip)]
    pub id: Uuid,
    /// `None` means it is a top-level folder.
    #[zeroize(skip)]
    pub parent_id: Option<Uuid>,
    pub name: String,
    #[zeroize(skip)]
    pub icon: Option<Icon>,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
    #[zeroize(skip)]
    pub modified_at: DateTime<Utc>,
    #[zeroize(skip)]
    pub location_changed_at: DateTime<Utc>,
}

/// Remembers that an entry or folder was deleted, so a merge does not bring it back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedObject {
    pub id: Uuid,
    pub deleted_at: DateTime<Utc>,
}

/// What a delete removed, so the user can put it back (the red-team report, M10).
///
/// A folder delete takes the whole subtree, so this holds every row that left the vault, not just
/// the folder the user pointed at.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deleted {
    pub entries: Vec<Entry>,
    pub folders: Vec<Folder>,
}

/// The whole database. This is exactly what gets encrypted into the `.lados` file.
///
/// Folders and entries are stored in flat lists that reference their parent by id:
/// moving, searching and merging become simple lookups instead of tree walks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct Vault {
    pub version: u8,
    #[zeroize(skip)]
    pub id: Uuid,
    pub name: String,
    #[zeroize(skip)]
    pub name_changed_at: DateTime<Utc>,
    #[zeroize(skip)]
    pub created_at: DateTime<Utc>,
    pub folders: Vec<Folder>,
    pub entries: Vec<Entry>,
    pub custom_icons: Vec<CustomIcon>,
    /// User-created templates. Non-secret, so not zeroized; kept in the vault so
    /// they sync and are backed up.
    #[zeroize(skip)]
    #[serde(default)]
    pub templates: Vec<UserTemplate>,
    #[zeroize(skip)]
    pub deleted_objects: Vec<DeletedObject>,
}

impl Vault {
    /// Upgrades a decrypted vault in memory without changing its meaning: it gives
    /// custom fields saved before keys existed a stable key. Idempotent; the next
    /// save persists it. Nothing is deleted or reinterpreted.
    pub fn migrate(&mut self) {
        for entry in &mut self.entries {
            migrate_content(&mut entry.content);
            for revision in &mut entry.history {
                migrate_content(&mut revision.content);
            }
        }
    }
}

/// Fills fields added after this entry was saved, without touching its data.
fn migrate_content(content: &mut EntryContent) {
    content.ensure_custom_field_keys();
    if content.template.trim().is_empty() {
        content.template = DEFAULT_TEMPLATE.to_string();
    }
    if content.schema_version == 0 {
        content.schema_version = ENTRY_SCHEMA_VERSION;
    }
}

/// The current time, but never earlier than `previous`.
///
/// If the system clock goes backwards, a new change must still look newer than the last one,
/// otherwise a merge would discard it.
pub fn timestamp_after(previous: DateTime<Utc>) -> DateTime<Utc> {
    let now = Utc::now();
    if now > previous {
        now
    } else {
        previous + TimeDelta::microseconds(1)
    }
}

fn clean_name(name: &str, what: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::invalid(format!("The {what} name cannot be empty")));
    }
    Ok(name.to_string())
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

/// Recognizes the image formats accepted as custom icons by their first bytes.
/// SVG is deliberately not accepted: it can contain scripts.
pub fn image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() > 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(&[0, 0, 1, 0]) {
        Some("image/x-icon")
    } else {
        None
    }
}

/// The host name of a web address: `https://mail.example.com/inbox` gives `mail.example.com`.
pub fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Host used for autofill matching: lowercased, without a leading `www.`.
pub fn site_host(url: &str) -> Option<String> {
    host_of(url).map(|host| {
        host.strip_prefix("www.")
            .unwrap_or(host.as_str())
            .to_string()
    })
}

/// How well an entry URL matches a page URL (higher is better).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UrlMatchKind {
    /// Page host is a subdomain of the entry host (`mail.example.com` ← `example.com`).
    ParentHost = 1,
    /// Same site host after normalizing `www.`.
    ExactHost = 2,
}

/// `true` when `host` is a subdomain of `parent` (not equal).
fn host_is_under(host: &str, parent: &str) -> bool {
    host.len() > parent.len()
        && host.as_bytes().get(host.len() - parent.len() - 1) == Some(&b'.')
        && host.ends_with(parent)
}

/// Rank of `entry_url` against a page/address the user is visiting.
pub fn url_match_kind(page_url: &str, entry_url: &str) -> Option<UrlMatchKind> {
    let page = site_host(page_url)?;
    let entry = site_host(entry_url)?;
    if page == entry {
        Some(UrlMatchKind::ExactHost)
    } else if host_is_under(&page, &entry) {
        Some(UrlMatchKind::ParentHost)
    } else {
        None
    }
}

impl EntryContent {
    /// Trims what should never carry surrounding spaces and rejects incomplete data.
    /// The password is kept exactly as typed: spaces can be part of it.
    pub fn normalized(mut self) -> Result<Self> {
        self.title = self.title.trim().to_string();
        if self.title.is_empty() {
            return Err(Error::invalid("The title cannot be empty"));
        }
        self.username = self.username.trim().to_string();
        self.url = non_empty(self.url).map(|url| url.trim().to_string());
        self.additional_urls = self
            .additional_urls
            .into_iter()
            .map(|url| url.trim().to_string())
            .filter(|url| !url.is_empty())
            .collect();
        // Drop extras that duplicate the primary URL (case-insensitive).
        if let Some(primary) = self.url.as_deref() {
            let primary_l = primary.to_lowercase();
            self.additional_urls
                .retain(|url| url.to_lowercase() != primary_l);
        }
        self.notes = non_empty(self.notes);
        self.template = if self.template.trim().is_empty() {
            DEFAULT_TEMPLATE.to_string()
        } else {
            self.template.trim().to_string()
        };
        self.schema_version = ENTRY_SCHEMA_VERSION;

        let mut fields = Vec::with_capacity(self.custom_fields.len());
        let mut seen = Vec::new();
        for mut field in std::mem::take(&mut self.custom_fields) {
            field.name = field.name.trim().to_string();
            if field.name.is_empty() && field.value.is_empty() {
                continue;
            }
            if field.name.is_empty() {
                return Err(Error::invalid("Every custom field needs a name"));
            }
            // A saved field keeps its key; a new or edited one gets a stable key
            // derived from its name, made unique within the entry.
            field.ensure_key(&mut seen);
            fields.push(field);
        }
        self.custom_fields = fields;
        Ok(self)
    }

    /// Gives every field a stable key, keeping keys already set. Idempotent; runs
    /// after loading a vault saved before keys existed, so merge and search stay
    /// correct without touching any value.
    pub fn ensure_custom_field_keys(&mut self) {
        let mut seen = Vec::new();
        for field in &mut self.custom_fields {
            field.ensure_key(&mut seen);
        }
    }

    /// Imported entries may come without a title: the website or the username stand in for it.
    pub fn with_fallback_title(mut self) -> Self {
        if self.title.trim().is_empty() {
            let username = self.username.trim();
            self.title = self
                .url
                .as_deref()
                .and_then(host_of)
                .or_else(|| (!username.is_empty()).then(|| username.to_string()))
                .unwrap_or_else(|| "Untitled entry".to_string());
        }
        self
    }

    /// Primary URL plus additional URLs, for matching and search.
    pub fn all_urls(&self) -> impl Iterator<Item = &str> {
        self.url
            .as_deref()
            .into_iter()
            .chain(self.additional_urls.iter().map(String::as_str))
    }

    /// Text used by the search box. Protected values are never searchable.
    fn searchable_text(&self) -> String {
        let mut text = format!("{}\n{}\n", self.title, self.username);
        for value in self.all_urls() {
            text.push_str(value);
            text.push('\n');
        }
        if let Some(notes) = &self.notes {
            text.push_str(notes);
            text.push('\n');
        }
        for field in &self.custom_fields {
            text.push_str(&field.name);
            text.push('\n');
            if !field.protected {
                text.push_str(&field.value);
                text.push('\n');
            }
        }
        fold(&text)
    }
}
impl Entry {
    pub fn new(folder_id: Option<Uuid>, content: EntryContent) -> Self {
        let now = Utc::now();
        Entry {
            id: Uuid::new_v4(),
            folder_id,
            content,
            created_at: now,
            modified_at: now,
            location_changed_at: now,
            history: Vec::new(),
        }
    }

    pub fn last_change(&self) -> DateTime<Utc> {
        self.modified_at.max(self.location_changed_at)
    }
}

impl Folder {
    pub fn new(parent_id: Option<Uuid>, name: String, icon: Option<Icon>) -> Self {
        let now = Utc::now();
        Folder {
            id: Uuid::new_v4(),
            parent_id,
            name,
            icon,
            created_at: now,
            modified_at: now,
            location_changed_at: now,
        }
    }

    pub fn last_change(&self) -> DateTime<Utc> {
        self.modified_at.max(self.location_changed_at)
    }
}

impl Vault {
    pub fn new(name: &str) -> Result<Self> {
        let now = Utc::now();
        Ok(Vault {
            version: SCHEMA_VERSION,
            id: Uuid::new_v4(),
            name: clean_name(name, "vault")?,
            name_changed_at: now,
            created_at: now,
            folders: Vec::new(),
            entries: Vec::new(),
            custom_icons: Vec::new(),
            templates: Vec::new(),
            deleted_objects: Vec::new(),
        })
    }

    /// Adds a user template and returns its id.
    pub fn add_template(&mut self, definition: TemplateDefinition) -> Result<Uuid> {
        let template = UserTemplate::create(definition)?;
        let id = template.id;
        self.templates.push(template);
        self.templates.sort_by_key(|template| template.id);
        Ok(id)
    }

    /// Replaces a user template's definition, keeping its id.
    pub fn update_template(&mut self, id: Uuid, definition: TemplateDefinition) -> Result<()> {
        let template = self
            .templates
            .iter_mut()
            .find(|template| template.id == id)
            .ok_or(Error::NotFound("template"))?;
        template.update(definition)
    }

    /// Removes a user template and records a tombstone so a merge does not bring it back.
    pub fn delete_template(&mut self, id: Uuid) -> Result<()> {
        let before = self.templates.len();
        self.templates.retain(|template| template.id != id);
        if self.templates.len() == before {
            return Err(Error::NotFound("template"));
        }
        self.deleted_objects.push(DeletedObject { id, deleted_at: Utc::now() });
        Ok(())
    }

    pub fn rename(&mut self, name: &str) -> Result<()> {
        let name = clean_name(name, "vault")?;
        if name != self.name {
            self.name = name;
            self.name_changed_at = timestamp_after(self.name_changed_at);
        }
        Ok(())
    }

    // ----- Lookups -----

    pub fn entry(&self, id: Uuid) -> Result<&Entry> {
        self.entries.iter().find(|e| e.id == id).ok_or(Error::NotFound("entry"))
    }

    fn entry_mut(&mut self, id: Uuid) -> Result<&mut Entry> {
        self.entries.iter_mut().find(|e| e.id == id).ok_or(Error::NotFound("entry"))
    }

    pub fn folder(&self, id: Uuid) -> Result<&Folder> {
        self.folders.iter().find(|f| f.id == id).ok_or(Error::NotFound("folder"))
    }

    fn folder_mut(&mut self, id: Uuid) -> Result<&mut Folder> {
        self.folders.iter_mut().find(|f| f.id == id).ok_or(Error::NotFound("folder"))
    }

    fn ensure_folder_exists(&self, id: Option<Uuid>) -> Result<()> {
        match id {
            Some(id) => self.folder(id).map(|_| ()),
            None => Ok(()),
        }
    }

    /// The folder itself plus every folder nested inside it, at any depth.
    pub fn subtree(&self, id: Uuid) -> Vec<Uuid> {
        let mut result = vec![id];
        let mut index = 0;
        while index < result.len() {
            let current = result[index];
            result.extend(
                self.folders
                    .iter()
                    .filter(|f| f.parent_id == Some(current))
                    .map(|f| f.id),
            );
            index += 1;
        }
        result
    }

    /// Names from the top level down to the given folder, e.g. `["Work", "Servers"]`.
    pub fn folder_path(&self, id: Option<Uuid>) -> Vec<String> {
        let mut path = Vec::new();
        let mut current = id;
        // The guard protects against a corrupted file that contains a cycle.
        while let Some(folder) = current.and_then(|id| self.folder(id).ok()) {
            if path.len() > self.folders.len() {
                break;
            }
            path.push(folder.name.clone());
            current = folder.parent_id;
        }
        path.reverse();
        path
    }

    /// Returns the folder at `path` below `parent_id`, creating the missing levels.
    pub fn ensure_folder_path(&mut self, parent_id: Option<Uuid>, path: &[String]) -> Result<Option<Uuid>> {
        let mut current = parent_id;
        for name in path {
            current = Some(self.find_or_add_folder(current, name, None)?);
        }
        Ok(current)
    }

    /// Returns the folder called `name` (ignoring case) inside `parent_id`, creating it if needed.
    pub fn find_or_add_folder(&mut self, parent_id: Option<Uuid>, name: &str, icon: Option<Icon>) -> Result<Uuid> {
        let wanted = clean_name(name, "folder")?.to_lowercase();
        let existing = self
            .folders
            .iter()
            .find(|f| f.parent_id == parent_id && f.name.to_lowercase() == wanted);
        match existing {
            Some(folder) => Ok(folder.id),
            None => self.add_folder(parent_id, name, icon),
        }
    }

    // ----- Folders -----

    pub fn add_folder(&mut self, parent_id: Option<Uuid>, name: &str, icon: Option<Icon>) -> Result<Uuid> {
        self.ensure_folder_exists(parent_id)?;
        let folder = Folder::new(parent_id, clean_name(name, "folder")?, icon);
        let id = folder.id;
        self.folders.push(folder);
        Ok(id)
    }

    pub fn update_folder(&mut self, id: Uuid, name: &str, icon: Option<Icon>) -> Result<()> {
        let name = clean_name(name, "folder")?;
        let folder = self.folder_mut(id)?;
        if folder.name != name || folder.icon != icon {
            folder.name = name;
            folder.icon = icon;
            folder.modified_at = timestamp_after(folder.modified_at);
        }
        Ok(())
    }

    pub fn move_folder(&mut self, id: Uuid, parent_id: Option<Uuid>) -> Result<()> {
        self.ensure_folder_exists(parent_id)?;
        if let Some(parent) = parent_id
            && self.subtree(id).contains(&parent)
        {
            return Err(Error::invalid("A folder cannot be moved inside itself"));
        }
        let folder = self.folder_mut(id)?;
        if folder.parent_id != parent_id {
            folder.parent_id = parent_id;
            folder.location_changed_at = timestamp_after(folder.location_changed_at);
        }
        Ok(())
    }

    /// Deletes the folder, its subfolders and every entry inside them.
    pub fn delete_folder(&mut self, id: Uuid) -> Result<Deleted> {
        self.folder(id)?;
        let doomed = self.subtree(id);

        let mut deleted = Deleted::default();
        self.entries.retain(|entry| {
            let inside = entry.folder_id.is_some_and(|f| doomed.contains(&f));
            if inside {
                deleted.entries.push(entry.clone());
            }
            !inside
        });
        self.folders.retain(|folder| {
            let inside = doomed.contains(&folder.id);
            if inside {
                deleted.folders.push(folder.clone());
            }
            !inside
        });
        for entry in &deleted.entries {
            self.record_deletion(entry.id, entry.last_change());
        }
        for folder in &deleted.folders {
            self.record_deletion(folder.id, folder.last_change());
        }
        Ok(deleted)
    }

    // ----- Entries -----

    pub fn add_entry(&mut self, folder_id: Option<Uuid>, content: EntryContent) -> Result<Uuid> {
        self.ensure_folder_exists(folder_id)?;
        let entry = Entry::new(folder_id, content.normalized()?);
        let id = entry.id;
        self.entries.push(entry);
        Ok(id)
    }

    /// Adds an entry brought from another program, keeping its dates and previous versions.
    pub fn add_imported_entry(
        &mut self,
        folder_id: Option<Uuid>,
        content: EntryContent,
        created_at: DateTime<Utc>,
        modified_at: DateTime<Utc>,
        mut history: Vec<EntryRevision>,
    ) -> Result<Uuid> {
        self.ensure_folder_exists(folder_id)?;
        let mut entry = Entry::new(folder_id, content.normalized()?);
        entry.created_at = created_at.min(modified_at);
        entry.modified_at = modified_at;
        history.retain(|revision| revision.modified_at <= modified_at && revision.content != entry.content);
        history.sort_by_key(|revision| std::cmp::Reverse(revision.modified_at));
        history.truncate(MAX_HISTORY);
        entry.history = history;
        let id = entry.id;
        self.entries.push(entry);
        Ok(id)
    }

    /// Replaces the content of an entry, keeping the previous version in its history.
    /// Returns `false` when nothing changed.
    pub fn update_entry(&mut self, id: Uuid, content: EntryContent) -> Result<bool> {
        let content = content.normalized()?;
        let entry = self.entry_mut(id)?;
        if entry.content == content {
            return Ok(false);
        }
        let previous = EntryRevision {
            modified_at: entry.modified_at,
            content: std::mem::replace(&mut entry.content, content),
        };
        entry.history.insert(0, previous);
        entry.history.truncate(MAX_HISTORY);
        entry.modified_at = timestamp_after(entry.modified_at);
        Ok(true)
    }

    pub fn move_entry(&mut self, id: Uuid, folder_id: Option<Uuid>) -> Result<()> {
        self.ensure_folder_exists(folder_id)?;
        let entry = self.entry_mut(id)?;
        if entry.folder_id != folder_id {
            entry.folder_id = folder_id;
            entry.location_changed_at = timestamp_after(entry.location_changed_at);
        }
        Ok(())
    }

    pub fn delete_entry(&mut self, id: Uuid) -> Result<Deleted> {
        let index = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or(Error::NotFound("entry"))?;
        let entry = self.entries.remove(index);
        self.record_deletion(entry.id, entry.last_change());
        Ok(Deleted {
            entries: vec![entry],
            folders: Vec::new(),
        })
    }

    /// Puts back what a delete removed and clears its tombstones, so the rows are alive again.
    ///
    /// The timestamps are moved past the tombstone, so a copy that still carries the deletion loses
    /// against the restored rows on the next merge instead of deleting them a second time (M10).
    pub fn restore(&mut self, deleted: Deleted) {
        let restored_folders: Vec<Uuid> = deleted.folders.iter().map(|folder| folder.id).collect();
        for mut folder in deleted.folders {
            let id = folder.id;
            // A parent that is not coming back either would leave the folder dangling.
            if folder
                .parent_id
                .is_some_and(|parent| !restored_folders.contains(&parent) && self.folder(parent).is_err())
            {
                folder.parent_id = None;
            }
            folder.modified_at = timestamp_after(self.change_baseline(id, folder.last_change()));
            if !self.folders.iter().any(|existing| existing.id == id) {
                self.folders.push(folder);
            }
            self.forget_deletion(id);
        }
        for mut entry in deleted.entries {
            let id = entry.id;
            if entry
                .folder_id
                .is_some_and(|parent| !restored_folders.contains(&parent) && self.folder(parent).is_err())
            {
                entry.folder_id = None;
            }
            entry.modified_at = timestamp_after(self.change_baseline(id, entry.last_change()));
            if !self.entries.iter().any(|existing| existing.id == id) {
                self.entries.push(entry);
            }
            self.forget_deletion(id);
        }
    }

    pub fn duplicate_entry(&mut self, id: Uuid) -> Result<Uuid> {
        let source = self.entry(id)?;
        let mut content = source.content.clone();
        content.title = format!("{} (copy)", content.title);
        let copy = Entry::new(source.folder_id, content);
        let copy_id = copy.id;
        self.entries.push(copy);
        Ok(copy_id)
    }

    /// Brings back a previous version. The current one goes to the history, so it can be undone.
    pub fn restore_revision(&mut self, id: Uuid, index: usize) -> Result<()> {
        let content = self
            .entry(id)?
            .history
            .get(index)
            .map(|revision| revision.content.clone())
            .ok_or(Error::NotFound("version"))?;
        self.update_entry(id, content)?;
        Ok(())
    }

    /// Lets imports skip entries that are already in the vault, so importing twice is harmless.
    pub fn has_identical_entry(&self, folder_id: Option<Uuid>, content: &EntryContent) -> bool {
        self.entries
            .iter()
            .any(|e| e.folder_id == folder_id && e.content == *content)
    }

    /// Ids of the entries that contain every word of `query`, ignoring case.
    pub fn search(&self, query: &str) -> Vec<Uuid> {
        let terms: Vec<String> = query.split_whitespace().map(fold).collect();
        if terms.is_empty() {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter(|entry| {
                let text = entry.content.searchable_text();
                terms.iter().all(|term| text.contains(term))
            })
            .map(|entry| entry.id)
            .collect()
    }

    /// Entries whose URL matches `page_url`, best matches first (exact host, then parent host).
    /// Checks the primary URL and every additional URL; the best rank for that entry wins.
    pub fn entries_for_url(&self, page_url: &str) -> Vec<(Uuid, UrlMatchKind)> {
        let mut hits: Vec<(Uuid, UrlMatchKind)> = self
            .entries
            .iter()
            .filter_map(|entry| {
                let kind = entry
                    .content
                    .all_urls()
                    .filter_map(|url| url_match_kind(page_url, url))
                    .max()?;
                Some((entry.id, kind))
            })
            .collect();
        hits.sort_by(|a, b| {
            b.1.cmp(&a.1).then_with(|| {
                let title_a = self.entry(a.0).map(|e| e.content.title.as_str()).unwrap_or("");
                let title_b = self.entry(b.0).map(|e| e.content.title.as_str()).unwrap_or("");
                title_a.cmp(title_b)
            })
        });
        hits
    }

    // ----- Icons -----

    /// Stores an image inside the vault. Adding the same image twice reuses the first copy.
    pub fn add_custom_icon(&mut self, name: &str, mime: &str, data: String) -> Uuid {
        if let Some(existing) = self.custom_icons.iter().find(|icon| icon.data == data) {
            return existing.id;
        }
        let id = Uuid::new_v4();
        self.custom_icons.push(CustomIcon {
            id,
            name: name.to_string(),
            mime: mime.to_string(),
            data,
        });
        id
    }

    fn record_deletion(&mut self, id: Uuid, last_change: DateTime<Utc>) {
        let deleted_at = timestamp_after(last_change);
        match self.deleted_objects.iter_mut().find(|d| d.id == id) {
            Some(existing) => existing.deleted_at = existing.deleted_at.max(deleted_at),
            None => self.deleted_objects.push(DeletedObject { id, deleted_at }),
        }
    }

    /// Drops the tombstone for a row that has just been restored.
    fn forget_deletion(&mut self, id: Uuid) {
        self.deleted_objects.retain(|deleted| deleted.id != id);
    }

    /// The later of a row's own last change and the tombstone being cleared, so restoring it
    /// always lands strictly after the deletion.
    fn change_baseline(&self, id: Uuid, last_change: DateTime<Utc>) -> DateTime<Utc> {
        match self.deleted_objects.iter().find(|deleted| deleted.id == id) {
            Some(deleted) => last_change.max(deleted.deleted_at),
            None => last_change,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(title: &str) -> EntryContent {
        EntryContent {
            title: title.into(),
            username: "adria".into(),
            password: "secret".into(),
            ..Default::default()
        }
    }

    #[test]
    fn entries_are_validated_and_normalized() {
        let mut vault = Vault::new("Test").unwrap();
        assert!(vault.add_entry(None, content("   ")).is_err());

        let mut raw = content("  Mail  ");
        raw.url = Some("   ".into());
        raw.password = " spaced ".into();
        let id = vault.add_entry(None, raw).unwrap();
        let entry = vault.entry(id).unwrap();
        assert_eq!(entry.content.title, "Mail");
        assert_eq!(entry.content.url, None);
        assert_eq!(entry.content.password, " spaced ");
    }

    #[test]
    fn entries_default_to_the_login_template() {
        let mut vault = Vault::new("Test").unwrap();
        let id = vault.add_entry(None, content("Mail")).unwrap();
        let entry = vault.entry(id).unwrap();
        assert_eq!(entry.content.template, DEFAULT_TEMPLATE);
        assert_eq!(entry.content.schema_version, ENTRY_SCHEMA_VERSION);
    }

    #[test]
    fn user_templates_can_be_added_updated_and_deleted() {
        let mut vault = Vault::new("Test").unwrap();
        let definition = TemplateDefinition {
            id: String::new(),
            name: "DB".into(),
            category: "Mine".into(),
            icon: None,
            canonical: vec!["title".into(), "notes".into()],
            fields: vec![FieldSpec { key: "host".into(), label: "Host".into(), ..Default::default() }],
            builtin: false,
        };
        let id = vault.add_template(definition).unwrap();
        assert_eq!(vault.templates.len(), 1);
        // The string id the interface sees is the uuid.
        assert_eq!(vault.templates[0].definition.id, id.to_string());

        let mut edited = vault.templates[0].definition.clone();
        edited.name = "DB v2".into();
        vault.update_template(id, edited).unwrap();
        assert_eq!(vault.templates[0].definition.name, "DB v2");
        assert_eq!(vault.templates[0].id, id);

        vault.delete_template(id).unwrap();
        assert!(vault.templates.is_empty());
        // A tombstone lets a merge know it was deleted, not just missing.
        assert!(vault.deleted_objects.iter().any(|object| object.id == id));
    }

    #[test]
    fn custom_fields_get_stable_unique_keys_without_touching_values() {
        let mut content = content("Bank");
        content.custom_fields = vec![
            CustomField {
                key: String::new(),
                name: "PIN".into(),
                value: "4321".into(),
                protected: true,
                ..Default::default()
            },
            CustomField {
                key: String::new(),
                name: "PIN".into(),
                value: "9999".into(),
                protected: true,
                ..Default::default()
            },
        ];

        content.ensure_custom_field_keys();
        assert_eq!(content.custom_fields[0].key, "pin");
        assert_eq!(content.custom_fields[1].key, "pin-2");
        // Values are never touched, only the identity is added.
        assert_eq!(content.custom_fields[0].value, "4321");
        assert_eq!(content.custom_fields[1].value, "9999");

        // Renaming the label keeps the key, so merge and search stay put.
        content.custom_fields[0].name = "NIP".into();
        content.ensure_custom_field_keys();
        assert_eq!(content.custom_fields[0].key, "pin");
    }

    #[test]
    fn updates_keep_previous_versions() {
        let mut vault = Vault::new("Test").unwrap();
        let id = vault.add_entry(None, content("Mail")).unwrap();

        assert!(!vault.update_entry(id, content("Mail")).unwrap());
        assert!(vault.entry(id).unwrap().history.is_empty());

        for i in 0..MAX_HISTORY + 3 {
            let mut changed = content("Mail");
            changed.password = format!("password-{i}");
            assert!(vault.update_entry(id, changed).unwrap());
        }
        let entry = vault.entry(id).unwrap();
        assert_eq!(entry.history.len(), MAX_HISTORY);
        assert_eq!(entry.content.password, format!("password-{}", MAX_HISTORY + 2));
        assert_eq!(entry.history[0].content.password, format!("password-{}", MAX_HISTORY + 1));
        assert!(entry.modified_at > entry.history[0].modified_at);
    }

    #[test]
    fn restoring_a_revision_can_be_undone() {
        let mut vault = Vault::new("Test").unwrap();
        let id = vault.add_entry(None, content("Mail")).unwrap();
        let mut changed = content("Mail");
        changed.password = "new".into();
        vault.update_entry(id, changed).unwrap();

        vault.restore_revision(id, 0).unwrap();
        let entry = vault.entry(id).unwrap();
        assert_eq!(entry.content.password, "secret");
        assert_eq!(entry.history[0].content.password, "new");
    }

    #[test]
    fn folders_cannot_be_moved_inside_themselves() {
        let mut vault = Vault::new("Test").unwrap();
        let work = vault.add_folder(None, "Work", None).unwrap();
        let servers = vault.add_folder(Some(work), "Servers", None).unwrap();

        assert!(vault.move_folder(work, Some(servers)).is_err());
        assert!(vault.move_folder(work, Some(work)).is_err());
        vault.move_folder(servers, None).unwrap();
        assert_eq!(vault.folder(servers).unwrap().parent_id, None);
    }

    #[test]
    fn deleting_a_folder_removes_its_content_and_remembers_it() {
        let mut vault = Vault::new("Test").unwrap();
        let work = vault.add_folder(None, "Work", None).unwrap();
        let servers = vault.add_folder(Some(work), "Servers", None).unwrap();
        let personal = vault.add_folder(None, "Personal", None).unwrap();
        let inside = vault.add_entry(Some(servers), content("SSH")).unwrap();
        let outside = vault.add_entry(Some(personal), content("Bank")).unwrap();

        vault.delete_folder(work).unwrap();

        assert!(vault.entry(inside).is_err());
        assert!(vault.entry(outside).is_ok());
        assert!(vault.folder(servers).is_err());
        let deleted: Vec<Uuid> = vault.deleted_objects.iter().map(|d| d.id).collect();
        assert!(deleted.contains(&work) && deleted.contains(&servers) && deleted.contains(&inside));
    }

    #[test]
    fn a_deleted_folder_can_be_put_back_whole() {
        let mut vault = Vault::new("Test").unwrap();
        let work = vault.add_folder(None, "Work", None).unwrap();
        let servers = vault.add_folder(Some(work), "Servers", None).unwrap();
        let ssh = vault.add_entry(Some(servers), content("SSH")).unwrap();

        let removed = vault.delete_folder(work).unwrap();
        vault.restore(removed);

        assert_eq!(vault.folder(servers).unwrap().parent_id, Some(work));
        assert_eq!(vault.entry(ssh).unwrap().folder_id, Some(servers));
        // The tombstones are gone, so a merge will not delete the restored rows again.
        assert!(vault.deleted_objects.is_empty());
    }

    #[test]
    fn a_restored_entry_is_newer_than_its_own_deletion() {
        let mut vault = Vault::new("Test").unwrap();
        let id = vault.add_entry(None, content("Mail")).unwrap();

        let removed = vault.delete_entry(id).unwrap();
        let tombstone = vault.deleted_objects[0].deleted_at;
        vault.restore(removed);

        assert!(vault.deleted_objects.is_empty());
        // A copy taken while the entry was deleted still carries the tombstone; the restored entry
        // must beat it, otherwise a sync would silently remove it again.
        assert!(vault.entry(id).unwrap().last_change() > tombstone);
    }

    #[test]
    fn folder_paths_are_created_once_and_reused() {
        let mut vault = Vault::new("Test").unwrap();
        let path = vec!["Work".to_string(), "Servers".to_string()];
        let first = vault.ensure_folder_path(None, &path).unwrap();
        let second = vault
            .ensure_folder_path(None, &["work".to_string(), "Servers".to_string()])
            .unwrap();
        assert_eq!(first, second);
        assert_eq!(vault.folders.len(), 2);
        assert_eq!(vault.folder_path(first), path);
    }

    #[test]
    fn url_matching_prefers_exact_host_over_parent() {
        assert_eq!(
            url_match_kind("https://www.example.com/login", "https://example.com/"),
            Some(UrlMatchKind::ExactHost)
        );
        assert_eq!(
            url_match_kind("https://mail.example.com/inbox", "https://example.com"),
            Some(UrlMatchKind::ParentHost)
        );
        assert_eq!(
            url_match_kind("https://evil.com", "https://example.com"),
            None
        );
        assert_eq!(
            url_match_kind("https://notexample.com", "https://example.com"),
            None
        );
    }

    #[test]
    fn entries_for_url_ranks_exact_before_parent() {
        let mut vault = Vault::new("Test").unwrap();
        let mut parent = content("Parent");
        parent.url = Some("https://example.com".into());
        let parent_id = vault.add_entry(None, parent).unwrap();
        let mut exact = content("Exact");
        exact.url = Some("https://mail.example.com".into());
        let exact_id = vault.add_entry(None, exact).unwrap();
        vault
            .add_entry(None, {
                let mut other = content("Other");
                other.url = Some("https://other.test".into());
                other
            })
            .unwrap();

        let hits = vault.entries_for_url("https://mail.example.com/login");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0], (exact_id, UrlMatchKind::ExactHost));
        assert_eq!(hits[1], (parent_id, UrlMatchKind::ParentHost));
    }

    #[test]
    fn entries_for_url_matches_additional_urls() {
        let mut vault = Vault::new("Test").unwrap();
        let mut entry = content("App");
        entry.url = Some("https://app.example.com".into());
        entry.additional_urls = vec!["https://accounts.example.com".into()];
        let id = vault.add_entry(None, entry).unwrap();

        let hits = vault.entries_for_url("https://accounts.example.com/signin");
        assert_eq!(hits, vec![(id, UrlMatchKind::ExactHost)]);
    }

    #[test]
    fn search_matches_every_word_but_never_protected_values() {
        let mut vault = Vault::new("Test").unwrap();
        let mut bank = content("Bank");
        bank.notes = Some("Branch in Barcelona".into());
        bank.custom_fields = vec![CustomField::named("PIN", "4321", true)];
        let bank_id = vault.add_entry(None, bank).unwrap();
        vault.add_entry(None, content("Mail")).unwrap();

        assert_eq!(vault.search("bank barcelona"), vec![bank_id]);
        assert_eq!(vault.search("pin"), vec![bank_id]);
        assert!(vault.search("4321").is_empty());
        assert!(vault.search("secret").is_empty());
        assert_eq!(vault.search("ADRIA").len(), 2);
    }

    /// The search box folded accents and composition (M11): a query with a precomposed `é` must
    /// find a name stored decomposed (as macOS writes it), and a plain `e` must find it too.
    #[test]
    fn search_ignores_accents_and_composition() {
        let mut vault = Vault::new("Test").unwrap();
        let decomposed = "Cafe\u{301} Central";
        let id = vault.add_entry(None, content(decomposed)).unwrap();

        assert_eq!(vault.search("café"), vec![id], "precomposed query");
        assert_eq!(vault.search("cafe\u{301}"), vec![id], "decomposed query");
        assert_eq!(vault.search("cafe"), vec![id], "plain query");
        assert!(vault.search("cafeteria").is_empty());
    }

    #[test]
    fn identical_custom_icons_are_stored_once() {
        let mut vault = Vault::new("Test").unwrap();
        let first = vault.add_custom_icon("a.png", "image/png", "AAAA".into());
        let second = vault.add_custom_icon("b.png", "image/png", "AAAA".into());
        assert_eq!(first, second);
        assert_eq!(vault.custom_icons.len(), 1);
    }
}
