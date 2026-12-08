// The only module that talks to the Rust core. Every other module goes through `backend`.

import { invoke } from "@tauri-apps/api/core";
import type {
  AppStatus,
  BrowserPresence,
  CloudVault,
  EntryContent,
  EntryDetails,
  EntryField,
  ErrorKind,
  FileKind,
  GeneratorOptions,
  Icon,
  ImportSummary,
  DeleteOutcome,
  MergeReport,
  Preferences,
  RecentVault,
  RecoveryCheckView,
  RecoveryKeyView,
  RecoveryTargetsView,
  RecoveryView,
  RevisionSummary,
  SyncView,
  SyncSignInResult,
  TemplateDefinition,
  TotpConfirmResult,
  TotpEnrollment,
  UrlMatchHit,
  Uuid,
  VaultView,
} from "../types";

export class BackendError extends Error {
  constructor(
    readonly kind: ErrorKind,
    message: string,
  ) {
    super(message);
    this.name = "BackendError";
  }
}

function toBackendError(error: unknown): BackendError {
  if (error && typeof error === "object" && "kind" in error && "message" in error) {
    const { kind, message } = error as { kind: ErrorKind; message: string };
    return new BackendError(kind, message);
  }
  return new BackendError("unknown", typeof error === "string" ? error : "Something went wrong");
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (error) {
    throw toBackendError(error);
  }
}

export function isCredentialError(error: unknown): boolean {
  return error instanceof BackendError && error.kind === "invalidCredentials";
}

export const backend = {
  // Application
  getStatus: () => call<AppStatus>("get_status"),
  detectedBrowsers: () => call<BrowserPresence>("detected_browsers"),
  updatePreferences: (preferences: Preferences) => call<AppStatus>("update_preferences", { preferences }),
  forgetRecentVault: (path: string) => call<AppStatus>("forget_recent_vault", { path }),
  removeListedVault: (path: string) => call<AppStatus>("remove_listed_vault", { path }),
  touch: () => call<void>("touch"),
  /** Writes the open vault again at its own path, recreating the file if it was removed (M8). */
  saveVaultAgain: () => call<void>("save_vault_again"),
  quit: () => call<void>("quit_app"),

  // Vault session
  selectVault: (path: string) => call<AppStatus>("select_vault", { path }),
  closeVault: () => call<AppStatus>("close_vault"),
  createVault: (path: string, name: string, password: string, keyFile: string | null) =>
    call<AppStatus>("create_vault", { path, name, password, keyFile }),
  unlockVault: (password: string, keyFile: string | null) => call<AppStatus>("unlock_vault", { password, keyFile }),
  lockVault: () => call<AppStatus>("lock_vault"),
  generateKeyFile: () => call<string | null>("generate_key_file"),
  changeMasterKey: (password: string, keyFile: string | null, currentPassword: string, currentKeyFile: string | null) =>
    call<AppStatus>("change_master_key", { password, keyFile, currentPassword, currentKeyFile }),
  /** Creates one recovery key covering every vault the master password opens; returns what it covered. */
  createRecoveryKey: (path: string, password: string, keyFile: string | null) =>
    call<RecoveryKeyView>("create_recovery_key", { path, password, keyFile }),
  /** Opens every vault a recovery key covers, then re-encrypts them under a new password. */
  recoverVault: (recoveryFile: string, newPassword: string, newKeyFile: string | null) =>
    call<RecoveryView>("recover_vault", { recoveryFile, newPassword, newKeyFile }),
  /** Checks a recovery key file against your vaults, without opening or changing anything. */
  checkRecoveryKey: (recoveryFile: string) => call<RecoveryCheckView>("check_recovery_key", { recoveryFile }),
  /** The vaults a new recovery key would cover, shown before anything is written. */
  recoveryKeyTargets: () => call<RecoveryTargetsView>("recovery_key_targets"),
  /** The vaults the chosen recovery key file can open on this device. */
  recoveryFileTargets: (recoveryFile: string) =>
    call<RecoveryTargetsView>("recovery_file_targets", { recoveryFile }),
  /** `.bak` copies kept beside your vaults; they open with a previous password (report H2). */
  existingBackups: () => call<string[]>("existing_backups"),
  /** Deletes one such copy, after the user was told what it is. */
  deleteVaultBackup: (path: string) => call<void>("delete_vault_backup", { path }),

  // Browser autofill bridge
  /** The pairing code the extension must be given. Pass `reset` to replace it. */
  autofillPairingToken: (reset = false) => call<string>("autofill_pairing_token", { reset }),
  /** Answers the reveal prompt the user was shown. */
  autofillAnswer: (id: string, allow: boolean) => call<void>("autofill_answer", { id, allow }),
  getVaultView: () => call<VaultView>("get_vault_view"),
  renameVault: (name: string) => call<void>("rename_vault", { name }),

  // File dialogs / vault location
  isMobileShell: () => call<boolean>("is_mobile_shell"),
  suggestedVaultPath: (name: string) => call<string>("suggested_vault_path", { name }),
  vaultsFolder: () => call<string>("vaults_folder"),
  listDeviceVaults: () => call<RecentVault[]>("list_device_vaults"),
  pickOpenPath: (kind: FileKind, title: string) => call<string | null>("pick_open_path", { kind, title }),
  pickSavePath: (kind: FileKind, title: string, suggestedName: string | null = null) =>
    call<string | null>("pick_save_path", { kind, title, suggestedName }),

  // Entries
  searchEntries: (query: string) => call<Uuid[]>("search_entries", { query }),
  findEntriesForUrl: (url: string) => call<UrlMatchHit[]>("find_entries_for_url", { url }),
  getAutofillPayload: () =>
    call<Array<{ id: Uuid; title: string; username: string; password: string; url: string | null }>>(
      "get_autofill_payload",
    ),
  getEntry: (id: Uuid) => call<EntryDetails>("get_entry", { id }),
  listTemplates: () => call<TemplateDefinition[]>("list_templates"),
  createTemplate: (definition: TemplateDefinition) => call<Uuid>("create_template", { definition }),
  updateTemplate: (id: Uuid, definition: TemplateDefinition) => call<void>("update_template", { id, definition }),
  deleteTemplate: (id: Uuid) => call<void>("delete_template", { id }),
  getEntryForEdit: (id: Uuid) => call<EntryContent>("get_entry_for_edit", { id }),
  createEntry: (folderId: Uuid | null, content: EntryContent) => call<Uuid>("create_entry", { folderId, content }),
  updateEntry: (id: Uuid, content: EntryContent) => call<void>("update_entry", { id, content }),
  duplicateEntry: (id: Uuid) => call<Uuid>("duplicate_entry", { id }),
  moveEntry: (id: Uuid, folderId: Uuid | null) => call<void>("move_entry", { id, folderId }),
  deleteEntry: (id: Uuid) => call<DeleteOutcome>("delete_entry", { id }),
  undoDelete: () => call<DeleteOutcome | null>("undo_delete"),
  revealField: (id: Uuid, field: EntryField) => call<string>("reveal_field", { id, field }),
  copyField: (id: Uuid, field: EntryField) => call<void>("copy_field", { id, field }),
  getEntryHistory: (id: Uuid) => call<RevisionSummary[]>("get_entry_history", { id }),
  restoreRevision: (id: Uuid, index: number) => call<void>("restore_revision", { id, index }),
  copyRevisionPassword: (id: Uuid, index: number) => call<void>("copy_revision_password", { id, index }),
  openEntryUrl: (id: Uuid) => call<void>("open_entry_url", { id }),
  openExternalUrl: (url: string) => call<void>("open_external_url", { url }),
  openInBrowser: (browser: "firefox" | "chrome" | "edge" | "opera", url: string) =>
    call<void>("open_in_browser", { browser, url }),
  getAutostart: () => call<boolean>("get_autostart"),
  setAutostart: (enabled: boolean) => call<void>("set_autostart", { enabled }),
  syncSignIn: (email: string, password: string, keyFile: string | null) =>
    call<SyncSignInResult>("sync_sign_in", { email, password, keyFile }),
  syncRegister: (email: string, password: string, keyFile: string | null) =>
    call<SyncSignInResult>("sync_register", { email, password, keyFile }),
  syncTotpEnroll: () => call<TotpEnrollment>("sync_totp_enroll"),
  syncTotpConfirm: (code: string) => call<TotpConfirmResult>("sync_totp_confirm", { code }),
  syncTotpVerify: (code: string) => call<AppStatus>("sync_totp_verify", { code }),
  syncTotpBackup: (code: string) => call<AppStatus>("sync_totp_backup", { code }),
  syncSignOut: () => call<AppStatus>("sync_sign_out"),
  syncSignOutEverywhere: () => call<AppStatus>("sync_sign_out_everywhere"),
  syncRefresh: () => call<AppStatus>("sync_refresh"),
  billingCheckout: () => call<string>("billing_checkout"),
  billingCancel: () => call<void>("billing_cancel"),
  billingResume: () => call<void>("billing_resume"),
  syncEnable: () => call<AppStatus>("sync_enable"),
  syncEnableFile: (path: string, password: string, keyFile: string | null) =>
    call<AppStatus>("sync_enable_file", { path, password, keyFile }),
  rekeyVaultFile: (path: string, password: string | null, keyFile: string | null, masterPassword: string, masterKeyFile: string | null) =>
    call<void>("rekey_vault_file", { path, password, keyFile, masterPassword, masterKeyFile }),
  changeMasterPassword: (
    currentPassword: string,
    currentKeyFile: string | null,
    newPassword: string,
    newKeyFile: string | null,
  ) => call<AppStatus>("change_master_password", { currentPassword, currentKeyFile, newPassword, newKeyFile }),
  resyncLabels: () => call<AppStatus>("resync_labels"),
  syncDisable: () => call<AppStatus>("sync_disable"),
  syncDisableFile: (path: string) => call<AppStatus>("sync_disable_file", { path }),
  syncDisableVault: (localVaultId: string) => call<AppStatus>("sync_disable_vault", { localVaultId }),
  syncCloudVaults: () => call<CloudVault[]>("sync_cloud_vaults"),
  syncDeleteVault: (serverVaultId: string) => call<AppStatus>("sync_delete_vault", { serverVaultId }),
  syncDownload: (serverVaultId: string, folder: string, password: string, keyFile: string | null) =>
    call<AppStatus>("sync_download", { serverVaultId, folder, password, keyFile }),
  pickFolder: (title: string) => call<string | null>("pick_folder", { title }),
  syncNow: () => call<MergeReport>("sync_now"),
  syncDeleteAccount: (password: string, keyFile: string | null, code: string) =>
    call<AppStatus>("sync_delete_account", { password, keyFile, code }),
  syncStatus: () => call<SyncView>("sync_status"),

  // Folders and icons
  createFolder: (parentId: Uuid | null, name: string, icon: Icon | null) =>
    call<Uuid>("create_folder", { parentId, name, icon }),
  updateFolder: (id: Uuid, name: string, icon: Icon | null) => call<void>("update_folder", { id, name, icon }),
  moveFolder: (id: Uuid, parentId: Uuid | null) => call<void>("move_folder", { id, parentId }),
  deleteFolder: (id: Uuid) => call<DeleteOutcome>("delete_folder", { id }),
  addCustomIcon: () => call<Uuid | null>("add_custom_icon"),

  // Generator and clipboard
  generatePassword: (options: GeneratorOptions) => call<string>("generate_password", { options }),
  copySecretText: (text: string) => call<void>("copy_secret_text", { text }),

  // Import, export and merge
  importCsv: (path: string, folderId: Uuid | null) => call<ImportSummary>("import_csv", { path, folderId }),
  importKdbx: (path: string, password: string, keyFile: string | null, folderId: Uuid | null) =>
    call<ImportSummary>("import_kdbx", { path, password, keyFile, folderId }),
  exportCsv: (path: string, password: string, keyFile: string | null) =>
    call<void>("export_csv", { path, password, keyFile }),
  exportKdbx: (path: string, password: string, keyFile: string | null) =>
    call<void>("export_kdbx", { path, password, keyFile }),
  mergeVaultFile: (path: string, password: string | null, keyFile: string | null) =>
    call<MergeReport>("merge_vault_file", { path, password, keyFile }),
};
