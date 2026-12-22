// Shapes exchanged with the Rust core. They mirror `views.rs`, `models.rs` and `settings.rs`.

export type Uuid = string;

/** Core session: prefer UI wording “No vault” / “Locked” / “Unlocked” (not “Closed”). */
export type SessionState = "closed" | "locked" | "unlocked";
export type Theme = "system" | "light" | "dark";
/** How the browser extension may be handed a password. */
export type AutofillReveal = "always" | "oncePerSite";
export type LockReason = "user" | "inactivity" | "tray";
export type FileKind = "vault" | "keyFile" | "csv" | "kdbx" | "image" | "recovery";

/**
 * The revision of the command surface this interface needs. Keep it in step with `API_REVISION`
 * in `src-tauri/src/commands/mod.rs`: when the running app process is older, the interface says so
 * plainly instead of failing with a puzzling error on the first call that needs something new.
 */
export const API_REVISION = 6;

/** Which browsers are installed on this machine (drives the extension install flow). */
export interface BrowserPresence {
  firefox: boolean;
  chrome: boolean;
  edge: boolean;
  opera: boolean;
}

export type ErrorKind =
  | "invalidCredentials"
  | "sessionExpired"
  | "notAVault"
  | "unsupportedVersion"
  | "corrupted"
  | "locked"
  | "noVaultSelected"
  | "notFound"
  | "invalid"
  | "import"
  | "export"
  | "io"
  | "serialization"
  | "crypto"
  | "system"
  | "unknown";

export interface GeneratorOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  spaces: boolean;
  excludeCharacters: string;
  beginWithLetter: boolean;
  noRepeating: boolean;
  requireEachType: boolean;
  minLowercase: number;
  minUppercase: number;
  minDigits: number;
  minSymbols: number;
}

export interface Preferences {
  theme: Theme;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  closeToTray: boolean;
  /** Folder new vaults are created in and downloads land in; null = the default. */
  vaultsFolder: string | null;
  /** Whether the browser extension must be confirmed here before a password is handed over. */
  autofillReveal: AutofillReveal;
  generator: GeneratorOptions;
}

/** A request from the browser extension to fill one login; the user approves it in the app. */
export interface AutofillRevealRequest {
  id: string;
  title: string;
  username: string;
  url: string | null;
}

export interface RecentVault {
  path: string;
  fileName: string;
  keyFile: string | null;
  exists: boolean;
  /** This vault is set up for cloud sync. */
  synced: boolean;
  /** Last successful sync, in Unix milliseconds. */
  lastSyncedAt: number | null;
}

export interface AppStatus {
  state: SessionState;
  vaultPath: string | null;
  vaultFileName: string | null;
  keyFile: string | null;
  preferences: Preferences;
  recentVaults: RecentVault[];
  appVersion: string;
  /** The revision of the command surface the running app process exposes. */
  apiRevision: number;
  /** When the running app was built, in Unix milliseconds (0 when unknown). */
  builtAt: number;
  /** Set only on non-release builds (for example "staging"); null on normal builds. */
  channel: string | null;
  /** The sync server this build signs in to; shown on a marked build. */
  syncServer: string | null;
  /** The operating system this build runs on: "windows" | "linux" | "macos". */
  os: string;
  /** Whether the open vault can also be opened with a recovery key. */
  hasRecoveryKey: boolean;
  /** Cloud sync state. */
  sync: SyncView;
}

/** Cloud sync state: whether the user is signed in and whether the open vault syncs. */
export interface SyncView {
  loggedIn: boolean;
  email: string | null;
  serverUrl: string | null;
  thisVaultSynced: boolean;
  /** Last successful sync of the open vault, in Unix milliseconds. */
  lastSyncedAt: number | null;
  /** When the account master password last changed, in Unix milliseconds. */
  passwordChangedAt: number | null;
  /** Entitlement: "comp" | "trialing" | "active" | "past_due" | "canceled" | "expired". */
  plan: string | null;
  /** End of the current paid or trial period, in Unix milliseconds. */
  planValidUntil: number | null;
  /** Cloud vaults known to this device, grouped by the vault's own identity. */
  cloud: CloudVaultView[];
  /** Vaults on this device that are not synced. */
  local: LocalVaultView[];
  /** A synced vault was recovered while signed out, so the account password no longer matches it. */
  pendingAccountPassword: boolean;
}

/** The outcome of a sync sign-in: 2FA is mandatory, so a password alone is not enough. */
export type SyncSignInStep = "signedIn" | "needsCode" | "needsSetup";
export interface SyncSignInResult {
  step: SyncSignInStep;
  /** Present for `needsCode` / `needsSetup`; sent back with the code. */
  ticket?: string;
}

/** The secret and the URI to render as a QR when setting up 2FA. */
export interface TotpEnrollment {
  secret: string;
  otpauthUri: string;
}

/** Enrolment finished: the new session plus the one-time backup codes to show. */
export interface TotpConfirmResult {
  status: AppStatus;
  backupCodes: string[];
}

/** A vault that has a cloud copy, with the local copies on this device. */
export interface CloudVaultView {
  name: string;
  /** The vault's own id (immutable): the true identity of the vault. */
  localVaultId: string;
  serverVaultId: string;
  lastSyncedAt: number | null;
  /** Local file paths of this vault on this device. */
  copies: string[];
  /** At least one local copy exists on disk. */
  present: boolean;
}

/** A vault on this device that is not synced. */
export interface LocalVaultView {
  path: string;
  fileName: string;
  keyFile: string | null;
}

/** A cloud vault as listed by the server (metadata only). */
export interface CloudVault {
  id: string;
  name: string;
  /** The encrypted label; absent on vaults uploaded by older versions. */
  nameCipher: string | null;
  vaultUuid: string | null;
  version: number;
  updatedAt: number;
}

/** What creating a recovery key covered (it now covers every vault the master password opens). */
export interface RecoveryKeyView {
  /** Where the file holding the code was written. */
  path: string;
  /** The vaults this one code opens, by file name. */
  vaults: string[];
  /** The sync account it belongs to, when there is one. */
  account: string | null;
  /** Synced vaults that do not use this master password, so the key does not cover them. */
  uncovered: string[];
  /** `.bak` copies kept beside the vaults, which open with a previous password (report H2). */
  backups: string[];
}

/** What using a recovery key restored. */
export interface RecoveryView {
  status: AppStatus;
  /** The vaults re-opened with the key, by file name. */
  restored: string[];
  /** The account credential now uses the new password, so syncing continues. */
  accountUpdated: boolean;
  /** Synced vaults the key did not cover: they still need the old password. */
  uncovered: string[];
  /** Anything else the user should be told. */
  notice: string | null;
}

/** The vaults a recovery key covers, by file name. */
export interface RecoveryTargetsView {
  vaults: string[];
}

/** The outcome of checking a recovery key file against every vault it can reach, changing nothing. */
export interface RecoveryCheckView {
  /** The vaults this key opens, by name. */
  opens: string[];
  /** The vaults that carry a different recovery key (an older file was used for them). */
  otherKey: string[];
  /** The vaults that have no recovery key at all. */
  noKey: string[];
  /** Every vault that was checked is opened by this key. */
  complete: boolean;
}

export type Icon = { kind: "builtin"; value: string } | { kind: "custom"; value: Uuid };

export interface FolderView {
  id: Uuid;
  parentId: Uuid | null;
  name: string;
  icon: Icon | null;
}

export interface EntrySummary {
  id: Uuid;
  folderId: Uuid | null;
  title: string;
  username: string;
  url: string | null;
  icon: Icon | null;
  /** `YYYY-MM-DD` */
  expirationDate: string | null;
  modifiedAt: string;
  hasPassword: boolean;
}

export type UrlMatchKind = "exactHost" | "parentHost";

/** Autofill candidate for a page URL (no secrets). */
export interface UrlMatchHit {
  entry: EntrySummary;
  matchKind: UrlMatchKind;
}

export interface CustomIconView {
  id: Uuid;
  mime: string;
  /** Base64 image bytes. */
  data: string;
}

export interface VaultView {
  name: string;
  path: string;
  fileName: string;
  folders: FolderView[];
  entries: EntrySummary[];
  customIcons: CustomIconView[];
}

export type FieldKind = "text" | "multiline" | "url" | "email" | "number" | "date" | "ip" | "port";

export interface CustomFieldView {
  key: string;
  name: string;
  /** `null` for protected fields until the user reveals them. */
  value: string | null;
  protected: boolean;
  kind: FieldKind;
  generate: boolean;
}

export interface EntryDetails {
  id: Uuid;
  folderId: Uuid | null;
  folderPath: string[];
  title: string;
  username: string;
  hasPassword: boolean;
  url: string | null;
  additionalUrls: string[];
  notes: string | null;
  expirationDate: string | null;
  icon: Icon | null;
  template: string;
  customFields: CustomFieldView[];
  createdAt: string;
  modifiedAt: string;
  historyCount: number;
}

export interface CustomField {
  key: string;
  name: string;
  value: string;
  protected: boolean;
  kind: FieldKind;
  generate: boolean;
}

export interface FieldSpec {
  key: string;
  label: string;
  kind: FieldKind;
  protected: boolean;
  generate: boolean;
  required: boolean;
  placeholder: string | null;
}

export interface TemplateDefinition {
  id: string;
  name: string;
  category: string;
  icon: string | null;
  /** Which standard fields the editor shows: title, username, password, url, notes. */
  canonical: string[];
  fields: FieldSpec[];
  /** `true` for the templates bundled with the app, `false` for the user's own. */
  builtin: boolean;
}

/** The editable content of an entry, secrets included. Only the entry editor holds one. */
export interface EntryContent {
  title: string;
  username: string;
  password: string;
  url: string | null;
  /** Extra websites that also match this login (autofill). */
  additionalUrls: string[];
  notes: string | null;
  expirationDate: string | null;
  icon: Icon | null;
  template: string;
  schemaVersion: number;
  customFields: CustomField[];
}

export interface RevisionSummary {
  index: number;
  modifiedAt: string;
  title: string;
  username: string;
  url: string | null;
  passwordDiffers: boolean;
}

export interface ImportSummary {
  folderName: string;
  entriesImported: number;
  foldersCreated: number;
  duplicatesSkipped: number;
  rowsSkipped: number;
  attachmentsSkipped: number;
}

export interface MergeReport {
  entriesAdded: number;
  entriesUpdated: number;
  entriesDeleted: number;
  conflictsResolved: number;
  duplicatesSkipped: number;
  foldersAdded: number;
  foldersUpdated: number;
  foldersDeleted: number;
  /** Folder renames resolved on two devices, as `"kept ← dropped"` (the red-team report, M4). */
  folderConflicts: string[];
}

/** What a delete removed, so the interface can word its message and offer an undo (M10). */
export interface DeleteOutcome {
  entries: number;
  folders: number;
}

export type EntryField =
  | { kind: "username" }
  | { kind: "password" }
  | { kind: "url" }
  | { kind: "notes" }
  | { kind: "custom"; index: number };
