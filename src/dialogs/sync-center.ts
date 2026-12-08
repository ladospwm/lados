// The dedicated "Lados Sync" space: the account, the cloud vaults and the local vaults.
// It is deliberately separate from Settings, because it is not a preference.

import { listen } from "@tauri-apps/api/event";
import QRCode from "qrcode";
import { performSync } from "../app";
import { backend, isCredentialError } from "../services/backend";
import { store } from "../state/store";
import type { AppStatus, CloudVault, LocalVaultView } from "../types";
import { field, fileNameOf, keyFileField, passwordInput } from "../ui/controls";
import { h, mount, type Child } from "../ui/dom";
import { svgIcon } from "../ui/icons";
import { confirmDialog, openModal, showDialog } from "../ui/modal";
import { errorMessage, toast, toastError } from "../ui/toast";
import { formatDay, relativeTime } from "../utils/format";
import { estimateStrength } from "../utils/strength";
import { confirmCredentialsDialog } from "./credentials";
import { describeChanges, hasChanges } from "./reports";

/** A vault whose master password isn't the account's cannot be synced until it is re-keyed. */
function isDifferentMaster(error: unknown): boolean {
  return error instanceof Error && error.message.includes("different master password");
}

/** Asks for a vault's or the master credentials; returns them, or null if cancelled. */
/**
 * The one dialog that adds a local vault to sync. The old flow asked twice, in two near-identical
 * windows - first the vault's own password, then the account's - which is easy to get lost in. Here
 * both steps live in one dialog: the vault's password is checked in place, and only once it is
 * accepted is the account's password asked for. The backend calls are unchanged.
 */
function syncVaultDialog(path: string, open: boolean): Promise<void> {
  const file = fileNameOf(path);
  return new Promise((resolve) => {
    let settled = false;
    let modal: ReturnType<typeof openModal> | null = null;
    let vaultVerified = open;

    const finish = () => {
      if (settled) return;
      settled = true;
      modal?.close();
      resolve();
    };

    const vaultPassword = passwordInput({ autofocus: !open, placeholder: "Master password" });
    const vaultKeyFile = keyFileField({});
    const accountPassword = passwordInput({ autofocus: open, placeholder: "Lados Sync master password" });
    const accountKeyFile = keyFileField({});

    const setStatus = (element: HTMLElement, tone: "ok" | "error" | null, message = "") => {
      if (tone) element.dataset.tone = tone;
      else delete element.dataset.tone;
      element.textContent = message;
      element.hidden = !tone;
    };

    const withBusy = async (button: HTMLButtonElement, label: string, action: () => Promise<void>) => {
      const original = button.textContent ?? "";
      button.disabled = true;
      button.replaceChildren(h("span", { class: "spinner", "aria-hidden": "true" }), label);
      try {
        await action();
      } finally {
        if (!settled) {
          button.disabled = false;
          button.textContent = original;
        }
      }
    };

    // ----- step 1: this vault -----
    const vaultStatus = h("div", { class: "field-hint sync-step-status", hidden: true });
    const checkButton = h("button", { type: "button", class: "button" }, "Check password");
    const step1 = h(
      "section",
      { class: "sync-step" },
      h("h4", { text: "1 · This vault" }),
      open
        ? h("p", { class: "sync-step-status", "data-tone": "ok", text: `“${file}” is open in Lados, so it is already unlocked.` })
        : h(
            "div",
            { class: "stack" },
            h("p", { class: "muted", text: `Enter the master password of “${file}”.` }),
            field(`Master password of “${file}”`, vaultPassword.element, { target: vaultPassword.input }),
            field("Key file", vaultKeyFile.element, { hint: "Only if it was protected with one." }),
            checkButton,
            vaultStatus,
          ),
    );

    // ----- step 2: your Lados Sync account -----
    const accountStatus = h("div", { class: "field-hint sync-step-status", hidden: true });
    const syncButton = h("button", { type: "button", class: "button primary" }, "Sync this vault");
    const step2 = h(
      "section",
      { class: "sync-step", hidden: !open },
      h("h4", { text: "2 · Your Lados Sync account" }),
      h("p", {
        class: "muted",
        text: `Every synced vault uses your Lados Sync master password. Enter it to re-encrypt “${file}”.`,
      }),
      field("Lados Sync master password", accountPassword.element, { target: accountPassword.input }),
      field("Key file", accountKeyFile.element, { hint: "Only if your account uses one." }),
      syncButton,
      accountStatus,
    );

    checkButton.addEventListener("click", () => {
      void withBusy(checkButton, "Checking…", async () => {
        setStatus(vaultStatus, null);
        const password = vaultPassword.value();
        const keyFile = vaultKeyFile.value();
        if (!password && !keyFile) {
          setStatus(vaultStatus, "error", "Enter the master password, or choose the key file.");
          vaultPassword.input.focus();
          return;
        }
        try {
          store.status = await backend.syncEnableFile(path, password, keyFile);
          toast("This vault is now synced", "success");
          finish();
        } catch (error) {
          if (isDifferentMaster(error)) {
            vaultVerified = true;
            setStatus(vaultStatus, "ok", "Correct. Now enter your Lados Sync master password below.");
            step2.hidden = false;
            accountPassword.input.focus();
          } else {
            setStatus(vaultStatus, "error", errorMessage(error));
          }
        }
      });
    });

    syncButton.addEventListener("click", () => {
      void withBusy(syncButton, "Syncing…", async () => {
        setStatus(accountStatus, null);
        const password = accountPassword.value();
        const keyFile = accountKeyFile.value();
        if (!password && !keyFile) {
          setStatus(accountStatus, "error", "Enter your Lados Sync master password, or choose its key file.");
          accountPassword.input.focus();
          return;
        }
        if (!vaultVerified) return;
        try {
          if (open) {
            await backend.rekeyVaultFile(path, null, null, password, keyFile);
            store.status = await backend.syncEnable();
          } else {
            await backend.rekeyVaultFile(path, vaultPassword.value(), vaultKeyFile.value(), password, keyFile);
            store.status = await backend.syncEnableFile(path, password, keyFile);
          }
          toast("This vault was re-encrypted with your master password and is now synced", "success");
          finish();
        } catch (error) {
          setStatus(accountStatus, "error", errorMessage(error));
        }
      });
    });

    const content = h(
      "form",
      { class: "modal-form", onSubmit: (event: SubmitEvent) => event.preventDefault() },
      h(
        "div",
        { class: "modal-body stack" },
        h("p", {
          class: "muted",
          text: `“${file}” is a local vault. To sync it, Lados re-encrypts it with your Lados Sync master password, so every synced vault shares that one password.`,
        }),
        step1,
        step2,
      ),
      h("footer", { class: "modal-footer" }, h("button", { type: "button", class: "button", onClick: finish }, "Cancel")),
    );

    modal = openModal({
      title: `Sync “${file}”`,
      size: "medium",
      content,
      onDismiss: () => {
        finish();
        return true;
      },
    });
  });
}

/** Progress pushed while the master password is being changed across every synced vault. */
interface PasswordChangeProgress {
  step: "vaults" | "account" | "sessions" | "done";
  index: number;
  total: number;
  label: string;
}

/** The blocking, guided change of the one master password: the account and every synced vault.
 *  Exported so the vault menu can offer it too; the caller re-renders as it needs. */
export async function openChangeMasterPassword(): Promise<AppStatus | null> {
  const current = passwordInput({ autofocus: true, placeholder: "Current master password" });
  const currentKeyFile = keyFileField({});
  const next = passwordInput({ strength: true, placeholder: "Choose a strong password" });
  const confirmation = passwordInput({ placeholder: "Type it again" });
  const nextKeyFile = keyFileField({ allowCreate: true });
  const progress = h("div", { class: "stack", hidden: true }, h("p", { class: "muted", text: "" }));
  const progressText = progress.firstElementChild as HTMLParagraphElement;
  let unlisten: (() => void) | null = null;

  const result = await showDialog<AppStatus>({
    title: "Change master password",
    size: "medium",
    body: h(
      "div",
      { class: "stack" },
      h(
        "div",
        { class: "notice warning" },
        svgIcon("warning"),
        h("span", {
          text:
            "Every synced vault is encrypted again with the new password, and your account uses it too. " +
            "Your other devices must sign in with the new password afterwards. Do not close Lados while this runs.",
        }),
      ),
      field("Current master password", current.element, { target: current.input }),
      field("Current key file", currentKeyFile.element, { hint: "Only if you use one." }),
      field("New master password", next.element, { target: next.input }),
      field("Confirm the new password", confirmation.element, { target: confirmation.input }),
      field("New key file", nextKeyFile.element, {
        hint: "Optional. If you use one, the vaults need it together with the new password.",
      }),
      progress,
    ),
    submitLabel: "Change master password",
    busyLabel: "Changing…",
    onSubmit: async () => {
      if (!current.value()) {
        current.input.focus();
        throw new Error("Enter your current master password");
      }
      if (!next.value()) {
        next.input.focus();
        throw new Error("Enter the new master password");
      }
      if (next.value() !== confirmation.value()) {
        confirmation.input.focus();
        throw new Error("The new passwords do not match");
      }
      if (estimateStrength(next.value()).score < 4) {
        next.input.focus();
        throw new Error("Choose a very strong master password — it protects every synced vault.");
      }
      progress.hidden = false;
      progressText.textContent = "Starting…";
      unlisten = await listen<PasswordChangeProgress>("master-password-progress", (event) => {
        const { step, index, total, label } = event.payload;
        progressText.textContent =
          step === "vaults"
            ? `Re-encrypting ${label || "a vault"} (${index + 1}/${total})…`
            : step === "account"
              ? "Updating your account…"
              : step === "sessions"
                ? "Signing out your other devices…"
                : "Finishing…";
      });
      try {
        return await backend.changeMasterPassword(
          current.value(),
          currentKeyFile.value(),
          next.value(),
          nextKeyFile.value(),
        );
      } catch (error) {
        // Put the progress line away again: it used to stay on "Starting…" after a failure (L13).
        progress.hidden = true;
        progressText.textContent = "";
        throw error;
      } finally {
        unlisten?.();
        unlisten = null;
      }
    },
  });

  if (!result) return null;
  store.status = result;
  toast("Master password changed", "success");
  return result;
}

/** Opens the sync space: the sign-in form when signed out, the management view otherwise. */
export async function openSyncCenter(): Promise<void> {
  const container = h("div", { class: "stack sync-center" });

  const refresh = async () => {
    // Ask the server about the account first: this is where a session that ended on another
    // device (for example after a master-password change) shows up, so we can ask to sign in.
    if (store.status?.sync.loggedIn) {
      try {
        store.status = await backend.syncRefresh();
      } catch {
        // Offline: keep what we already know about the account.
      }
    }
    const sync = store.status?.sync;
    if (!sync?.loggedIn) {
      mount(container, signInSection(() => void refresh()));
      return;
    }
    const cloud = await backend.syncCloudVaults().catch(() => [] as CloudVault[]);
    mount(container, signedInSections(cloud, () => void refresh()));
  };

  await refresh();
  await showDialog<true>({
    title: "Lados Sync",
    size: "large",
    body: container,
    hideCancel: true,
    submitLabel: "Close",
    onSubmit: () => true,
  });
}

/** The form shown when no account is signed in on this device. Two-step verification is
 *  mandatory, so signing in is a short flow: password → code (or set-up for a new account). */
function signInSection(refresh: () => void): HTMLElement {
  const panel = h("div", { class: "stack" });
  const showForm = () => mount(panel, signInForm(showCode, showEnroll, refresh));
  const showCode = () => mount(panel, codeStep(refresh));
  const showEnroll = () => mount(panel, enrollStep(refresh));
  showForm();
  return panel;
}

/** Email + master password (and key file); starts the sign-in flow. */
function signInForm(
  onNeedsCode: () => void,
  onNeedsSetup: () => void,
  refresh: () => void,
): HTMLElement {
  let mode: "in" | "up" = "in";
  const email = h("input", {
    class: "input",
    type: "email",
    placeholder: "you@example.com",
    autocomplete: "off",
    spellcheck: false,
  });
  const password = passwordInput({ placeholder: "Master password", strength: true });
  const keyFile = keyFileField({});
  const error = h("p", { class: "form-error", hidden: true });

  const tabIn = h("button", { type: "button", class: "segmented__tab" }, "Sign in");
  const tabUp = h("button", { type: "button", class: "segmented__tab" }, "Create account");
  const primary = h("button", { type: "button", class: "button primary" }, "Sign in");
  const note = h("p", { class: "sync-step-note muted" });

  const setMode = (next: "in" | "up") => {
    mode = next;
    tabIn.classList.toggle("active", next === "in");
    tabUp.classList.toggle("active", next === "up");
    primary.textContent = next === "in" ? "Sign in" : "Create account";
    note.textContent =
      next === "in"
        ? "Sign in to sync your vaults across your devices, or to download them on this one. Your vault is encrypted here before it is uploaded; only your master password opens it."
        : "Create a Lados Sync account to keep the same vault on all your devices. You will set up two-step verification next.";
    error.hidden = true;
  };
  tabIn.addEventListener("click", () => setMode("in"));
  tabUp.addEventListener("click", () => setMode("up"));

  const showError = (message: string) => {
    error.textContent = message;
    error.hidden = false;
  };

  const submit = async () => {
    error.hidden = true;
    if (!email.value.trim()) {
      showError("Enter your email address.");
      email.focus();
      return;
    }
    if (!password.value()) {
      showError("Enter your master password.");
      password.input.focus();
      return;
    }
    if (mode === "up") {
      // The account password is the one protecting cloud vaults, so it is not allowed to be weak.
      const strength = estimateStrength(password.value());
      if (strength.score < 4) {
        showError(`The account password must be very strong (this one is “${strength.label}”). Add length and variety.`);
        password.input.focus();
        return;
      }
    }
    primary.disabled = true;
    const label = mode === "up" ? "Create account" : "Sign in";
    primary.textContent = mode === "up" ? "Creating…" : "Signing in…";
    try {
      const result =
        mode === "up"
          ? await backend.syncRegister(email.value.trim(), password.value(), keyFile.value())
          : await backend.syncSignIn(email.value.trim(), password.value(), keyFile.value());
      if (result.step === "needsSetup") {
        onNeedsSetup();
        return;
      }
      if (result.step === "needsCode") {
        onNeedsCode();
        return;
      }
      refresh();
    } catch (failure) {
      showError(syncSignInError(failure));
      primary.disabled = false;
      primary.textContent = label;
    }
  };
  primary.addEventListener("click", () => void submit());
  setMode("in");

  return h(
    "div",
    { class: "stack" },
    h("div", { class: "segmented" }, tabIn, tabUp),
    note,
    store.status?.sync.serverUrl
      ? h("p", { class: "muted", text: `Server: ${store.status.sync.serverUrl}` })
      : null,
    field("Email", email),
    field("Master password", password.element, { target: password.input }),
    h("p", {
      class: "field-hint",
      text: "This is your account password and the password of every vault you sync. It must be very strong.",
    }),
    field("Key file", keyFile.element, { hint: "Only if your account was created with one — leave it empty otherwise." }),
    error,
    h("div", { class: "sync-center-actions" }, primary),
  );
}

/** Turns internal failures — including a Rust panic — into a sentence a person can act on. */
function syncSignInError(failure: unknown): string {
  if (isCredentialError(failure)) {
    return "Wrong email or master password. If you created the account with a key file, add it below; if you changed the master password on another device, use the new one.";
  }
  return deviceErrorMessage(failure);
}

/** Any failure, with a Rust panic turned into something a person can act on. */
function deviceErrorMessage(failure: unknown): string {
  const text = errorMessage(failure);
  return /panic|event loop|task \d+/i.test(text)
    ? "Something went wrong on this device while talking to the server. Please try again in a moment."
    : text;
}

/** The code step: an authenticator code, or a one-time backup code. */
function codeStep(refresh: () => void): HTMLElement {
  const code = h("input", {
    class: "input mono",
    inputmode: "numeric",
    autocomplete: "one-time-code",
    placeholder: "123456",
    maxlength: "6",
    "data-autofocus": "",
  });
  const backup = h("input", {
    class: "input mono",
    placeholder: "abcde-12345",
    autocomplete: "off",
    hidden: true,
  });
  const useBackup = h("button", { type: "button", class: "link-button" }, "Use a backup code");
  const verify = h("button", { type: "button", class: "button primary" }, "Verify");
  const error = h("p", { class: "form-error", hidden: true });
  let usingBackup = false;
  useBackup.addEventListener("click", () => {
    usingBackup = !usingBackup;
    code.hidden = usingBackup;
    backup.hidden = !usingBackup;
    useBackup.textContent = usingBackup ? "Use the app instead" : "Use a backup code";
    (usingBackup ? backup : code).focus();
  });
  verify.addEventListener("click", async () => {
    error.hidden = true;
    const value = (usingBackup ? backup.value : code.value).trim();
    if (!value) {
      (usingBackup ? backup : code).focus();
      return;
    }
    verify.disabled = true;
    try {
      store.status = usingBackup ? await backend.syncTotpBackup(value) : await backend.syncTotpVerify(value);
      toast("Signed in to Lados Sync", "success");
      refresh();
    } catch (failure) {
      error.textContent = deviceErrorMessage(failure);
      error.hidden = false;
      verify.disabled = false;
    }
  });
  return h(
    "div",
    { class: "stack" },
    h("h3", { text: "Two-step verification" }),
    h("p", { class: "muted", text: "Enter the 6-digit code from your authenticator app." }),
    field("Code", code, { target: code }),
    field("Backup code", backup, { target: backup }),
    useBackup,
    error,
    h("div", { class: "sync-center-actions" }, verify),
  );
}

/** Enrolment: show a QR, confirm a code. Mandatory for new accounts. */
function enrollStep(refresh: () => void): HTMLElement {
  const panel = h("div", { class: "stack" });
  const secretBox = h("code", { class: "mono totp-secret" });
  const qr = h("img", { class: "totp-qr", alt: "Two-step verification QR code", width: 180, height: 180 });
  const code = h("input", {
    class: "input mono",
    inputmode: "numeric",
    autocomplete: "one-time-code",
    placeholder: "123456",
    maxlength: "6",
  });
  const confirm = h("button", { type: "button", class: "button primary" }, "Confirm and finish");
  const error = h("p", { class: "form-error", hidden: true });

  confirm.addEventListener("click", async () => {
    error.hidden = true;
    if (!code.value.trim()) {
      code.focus();
      return;
    }
    confirm.disabled = true;
    try {
      const result = await backend.syncTotpConfirm(code.value.trim());
      store.status = result.status;
      mount(panel, backupCodesStep(result.backupCodes, refresh));
    } catch (failure) {
      error.textContent = deviceErrorMessage(failure);
      error.hidden = false;
      confirm.disabled = false;
    }
  });

  void (async () => {
    try {
      const enrollment = await backend.syncTotpEnroll();
      secretBox.textContent = enrollment.secret;
      qr.src = await QRCode.toDataURL(enrollment.otpauthUri, { margin: 1, width: 360 });
    } catch (failure) {
      error.textContent = deviceErrorMessage(failure);
      error.hidden = false;
    }
  })();

  mount(
    panel,
    h("h3", { text: "Set up two-step verification" }),
    h("p", {
      class: "muted",
      text: "Two-step verification is required for Lados Sync. Scan this with your authenticator app (Google Authenticator, Aegis, 1Password…).",
    }),
    h(
      "div",
      { class: "totp-enroll" },
      qr,
      h(
        "div",
        { class: "stack" },
        h("p", { class: "muted", text: "Or enter this key by hand:" }),
        secretBox,
      ),
    ),
    field("Code", code, { target: code }),
    error,
    h("div", { class: "sync-center-actions" }, confirm),
  );
  return panel;
}

/** Shown once, right after enrolment: the one-time backup codes. */
function backupCodesStep(codes: string[], refresh: () => void): HTMLElement {
  const done = h("button", { type: "button", class: "button primary" }, "I have saved them");
  done.addEventListener("click", () => {
    toast("Two-step verification is on", "success");
    refresh();
  });
  return h(
    "div",
    { class: "stack" },
    h("h3", { text: "Save your backup codes" }),
    h("p", {
      class: "muted",
      text: "Keep these somewhere safe. Each one works once, and they are the only way in if you lose your phone.",
    }),
    h("ul", { class: "backup-codes" }, ...codes.map((value) => h("li", { class: "mono", text: value }))),
    h("div", { class: "sync-center-actions" }, done),
  );
}

/** The account, cloud-vault and local-vault sections shown to a signed-in user. */
function signedInSections(cloud: CloudVault[], refresh: () => void): Child[] {
  const sync = store.status?.sync;
  if (!sync?.loggedIn) return [];
  const openPath = store.status?.state === "unlocked" ? store.status.vaultPath : null;

  const run = async (action: () => Promise<void>) => {
    try {
      await action();
      refresh();
    } catch (error) {
      toastError(error);
    }
  };

  // Older versions uploaded labels in clear; offer to encrypt them without changing anything else.
  const needsNames = cloud.some((vault) => !vault.nameCipher && vault.name);

  /** Syncs a local copy: in place when it is the open vault, otherwise through the guided dialog.
   *  If the vault's master password isn't the account's, it is re-encrypted first. */
  const syncCopy = (path: string, title: string) =>
    run(async () => {
      const open = openPath !== null && path === openPath;
      if (open) {
        try {
          store.status = await backend.syncEnable();
          toast(title === "Sync now" ? "Synced" : "This vault is now synced", "success");
          return;
        } catch (error) {
          if (!isDifferentMaster(error)) throw error;
        }
      }
      await syncVaultDialog(path, open);
    });

  const stopSyncing = (localVaultId: string) =>
    run(async () => {
      store.status = await backend.syncDisableVault(localVaultId);
      toast("Stopped syncing this vault");
    });

  const deleteCloudVault = (vault: CloudVault) =>
    run(async () => {
      const confirmed = await confirmDialog({
        title: `Delete “${vault.name}” from the cloud?`,
        message:
          "This permanently deletes the cloud copy and the data stored on the server. The vault files on this computer are kept, and they stop syncing. This cannot be undone.",
        confirmLabel: "Delete from cloud",
        danger: true,
      });
      if (!confirmed) return;
      store.status = await backend.syncDeleteVault(vault.id);
      toast(`“${vault.name}” was deleted from the cloud`);
    });

  const signOutOtherDevices = () =>
    run(async () => {
      // Disruptive if pressed by accident: every other device has to sign in again (L13).
      const confirmed = await confirmDialog({
        title: "Sign out your other devices?",
        message: "Each of your other devices will need your master password again before it can sync. This device stays signed in.",
        confirmLabel: "Sign them out",
      });
      if (!confirmed) return;
      await backend.syncSignOutEverywhere();
      toast("Signed out on your other devices");
    });

  const syncNowOpen = () =>
    run(async () => {
      try {
        const report = await performSync();
        const summary = hasChanges(report) ? `Synced: ${describeChanges(report)}` : "Everything is up to date";
        toast(
          report.conflictsResolved > 0
            ? `${summary}. An entry changed on two devices, or was deleted on one and edited on the other. Nothing is lost — the earlier version is in the entry's history.`
            : summary,
          hasChanges(report) ? "success" : "info",
          report.conflictsResolved > 0 ? 12000 : 3500,
        );
      } catch (error) {
        // The vault was re-keyed on its own and no longer matches the account: offer to fix it.
        if (isDifferentMaster(error) && openPath) {
          await syncCopy(openPath, "Sync now");
          return;
        }
        throw error;
      }
    });

  // The sync map: one row per cloud vault, linking the cloud node to this device.
  const mapRows = cloud.map((vault) => {
    const device = sync.cloud.find((group) => group.localVaultId === vault.vaultUuid);
    const present = device?.present ?? false;
    const isOpen = !!openPath && (device?.copies.includes(openPath) ?? false);
    const when = device?.lastSyncedAt ? relativeTime(device.lastSyncedAt) : null;

    const cloudNode = h(
      "div",
      { class: "sync-node sync-node-cloud" },
      h("span", { class: ["sync-node-icon", present && "on"] }, svgIcon(present ? "cloudCheck" : "cloud")),
      h(
        "div",
        { class: "sync-node-text" },
        h("span", { class: "sync-node-name truncate", title: vault.name, text: vault.name }),
        h("span", {
          class: "sync-node-detail",
          text: present ? (when ? `Synced · ${when}` : "Synced") : "In the cloud only",
        }),
      ),
      h(
        "button",
        {
          type: "button",
          class: "icon-button small",
          title: `Delete “${vault.name}” from the cloud`,
          "aria-label": "Delete from the cloud",
          onClick: () => void deleteCloudVault(vault),
        },
        svgIcon("trash"),
      ),
    );

    const deviceActions: Child[] = [];
    if (present) {
      deviceActions.push(
        h(
          "button",
          {
            type: "button",
            class: "button small",
            onClick: () => void (isOpen ? syncNowOpen() : syncCopy(device!.copies[0], "Sync now")),
          },
          "Sync now",
        ),
        h("button", { type: "button", class: "button small", onClick: () => void stopSyncing(vault.vaultUuid ?? vault.id) }, "Stop syncing"),
      );
    } else {
      deviceActions.push(
        h(
          "button",
          {
            type: "button",
            class: "button small primary",
            onClick: () =>
              void run(async () => {
                const status = await downloadCloudVault(vault);
                if (status) {
                  store.status = status;
                  toast(`“${vault.name}” was saved on this computer`, "success");
                }
              }),
          },
          "Download",
        ),
      );
    }

    const deviceNode = h(
      "div",
      { class: ["sync-node", "sync-node-device", !present && "empty"] },
      present && device
        ? h(
            "div",
            { class: "sync-node-text" },
            ...device.copies.map((copy) =>
              h(
                "span",
                { class: "sync-device-copy", title: copy },
                svgIcon("monitor", "icon sync-device-copy-icon"),
                h("span", { class: "truncate", text: fileNameOf(copy) }),
              ),
            ),
          )
        : h("div", { class: "sync-node-text" }, h("span", { class: "sync-node-detail", text: "Not on this device" })),
      h("div", { class: "sync-node-actions" }, deviceActions),
    );

    const state = present ? (when ? "synced" : "pending") : "missing";
    const link = h(
      "div",
      { class: "sync-link", dataset: { state }, role: "presentation" },
      h("span", { class: "sync-link-track" }),
      h("span", { class: "sync-link-dot" }),
    );

    return h("div", { class: "sync-map-row" }, cloudNode, link, deviceNode);
  });

  // ----- Entitlement (the server is authoritative; this only renders it) -----
  const plan = sync.plan ?? "active";
  const planUntil = sync.planValidUntil;
  const stillPaid = planUntil != null && planUntil > Date.now();
  // A subscription scheduled to cancel keeps working until its date: offer to resume it.
  const scheduledCancel = plan === "canceled" && stillPaid;
  // A failed payment within its grace window is not something to buy your way out of.
  const paymentFailed = plan === "past_due" && stillPaid;
  // Only states with no live subscription may start a new one (the server enforces this too).
  const canSubscribe =
    plan === "trialing" || plan === "expired" || ((plan === "canceled" || plan === "past_due") && !stillPaid);

  // Paddle's webhook flips the plan within seconds of paying. Poll briefly so the badge and the
  // buttons update on their own, instead of waiting for a manual refresh.
  const watchForPayment = () => {
    const before = plan;
    void (async () => {
      for (let attempt = 0; attempt < 20; attempt++) {
        await new Promise((resolve) => setTimeout(resolve, 3000));
        try {
          const next = (await backend.syncRefresh()).sync?.plan ?? before;
          if (next !== before) {
            await refresh();
            toast(next === "active" ? "Sync is active — you're all set." : `Plan updated: ${next}.`, "success");
            return;
          }
        } catch {
          // Offline or transient: keep waiting.
        }
      }
    })();
  };

  const subscribe = () =>
    run(async () => {
      const url = await backend.billingCheckout();
      await backend.openExternalUrl(url);
      toast("Finish in your browser — syncing turns on as soon as the payment goes through.", "info", 8000);
      watchForPayment();
    });

  const cancelSubscription = () =>
    run(async () => {
      const confirmed = await confirmDialog({
        title: "Cancel your subscription?",
        message: "You keep syncing until the end of the period you have already paid for, and your vaults stay on the server.",
        confirmLabel: "Cancel subscription",
        danger: true,
      });
      if (!confirmed) return;
      await backend.billingCancel();
      toast("Subscription canceled — syncing continues until the period ends.");
      refresh();
      setTimeout(refresh, 2500); // show the scheduled cancellation once the webhook lands
    });

  const resumeSubscription = () =>
    run(async () => {
      await backend.billingResume();
      toast("Subscription resumed — it will renew as usual.");
      refresh();
      setTimeout(refresh, 2500);
    });

  const notice = (() => {
    if (paymentFailed) {
      return "Your last payment didn't go through. Use the link Paddle emailed you to update your card — syncing keeps working until the period ends.";
    }
    if (plan === "trialing" && !stillPaid) {
      return "Your free trial has ended. Subscribe to keep syncing — you can still download your vaults from the cloud.";
    }
    if (plan === "expired" || (plan === "past_due" && !stillPaid)) {
      return "Syncing is paused. You can still download your vaults from the cloud — subscribe to resume uploads.";
    }
    return null;
  })();

  const planBadge = (() => {
    switch (plan) {
      case "comp":
        return { text: "Complimentary", tone: "success" };
      case "active":
        return { text: "Active", tone: "success" };
      case "trialing": {
        if (!stillPaid) return { text: "Trial ended", tone: "warning" };
        const days = planUntil ? Math.max(0, Math.ceil((planUntil - Date.now()) / 86_400_000)) : null;
        return { text: days != null ? `Trial · ${days} day${days === 1 ? "" : "s"} left` : "Trial", tone: "neutral" };
      }
      case "past_due":
        return { text: "Payment failed", tone: "warning" };
      case "canceled":
        return { text: planUntil ? `Ends ${formatDay(planUntil)}` : "Cancels soon", tone: "warning" };
      case "expired":
        return { text: "Expired", tone: "warning" };
      default:
        return { text: plan, tone: "neutral" };
    }
  })();

  const accountCard = h(
    "section",
    { class: "sync-card sync-account" },
    h(
      "div",
      { class: "sync-account-head" },
      h("span", { class: "sync-account-avatar" }, h("img", { class: "sync-account-logo", src: "/lados-sync-logo.png", alt: "" })),
      h(
        "div",
        { class: "sync-account-id" },
        h("span", { class: "sync-account-email truncate", title: sync.email ?? "", text: sync.email ?? "" }),
        h(
          "span",
          { class: "sync-account-meta" },
          h("span", { class: ["chip", `chip-${planBadge.tone}`] }, planBadge.text),
          plan === "active" && planUntil
            ? h("span", { class: "muted", text: `Renews ${formatDay(planUntil)}` })
            : null,
          sync.passwordChangedAt
            ? h("span", { class: "muted", text: `Master password changed ${relativeTime(sync.passwordChangedAt)}` })
            : null,
        ),
      ),
    ),
    h(
      "div",
      { class: "sync-actions" },
      canSubscribe
        ? h(
            "button",
            { type: "button", class: "button small primary", onClick: () => void subscribe() },
            plan === "trialing" ? "Subscribe" : "Renew",
          )
        : scheduledCancel
          ? h(
              "button",
              { type: "button", class: "button small primary", onClick: () => void resumeSubscription() },
              "Resume subscription",
            )
          : plan === "active"
            ? h("button", { type: "button", class: "button small", onClick: () => void cancelSubscription() }, "Cancel subscription")
            : null,
      h(
        "button",
        {
          type: "button",
          class: "button small",
          onClick: () => void openChangeMasterPassword().then((status) => { if (status) refresh(); }),
        },
        "Change master password",
      ),
      h("button", { type: "button", class: "button small", onClick: () => void signOutOtherDevices() }, "Sign out other devices"),
      h("button", { type: "button", class: "button small", onClick: () => void signOut(refresh) }, "Sign out"),
      h("button", { type: "button", class: "button small danger", onClick: () => void removeAccount(refresh) }, "Delete account"),
    ),
    notice
      ? h("div", { class: "notice warning" }, svgIcon("warning"), h("span", { text: notice }))
      : null,
  );

  const mapCard = h(
    "section",
    { class: "sync-card sync-map-card" },
    h("h3", { class: "sync-card-title" }, "Where your vaults are"),
    h(
      "div",
      { class: "sync-map-head" },
      h("span", { class: "sync-map-lane" }, svgIcon("cloud"), "Cloud"),
      h("span", { class: "sync-map-lane sync-map-lane-center" }),
      h("span", { class: "sync-map-lane" }, svgIcon("monitor"), "This device"),
    ),
    mapRows.length > 0
      ? h("div", { class: "sync-map-body" }, mapRows)
      : h("p", { class: "sync-empty", text: "No vaults are synced yet. Use “Sync this vault” below." }),
    needsNames
      ? h(
          "div",
          { class: "notice warning" },
          svgIcon("warning"),
          h("span", { text: "Some vault names are still stored without encryption." }),
          h(
            "button",
            {
              type: "button",
              class: "button small",
              onClick: () =>
                void run(async () => {
                  store.status = await backend.resyncLabels();
                  toast("Vault names are now encrypted", "success");
                }),
            },
            "Encrypt names",
          ),
        )
      : null,
    store.syncError
      ? h("div", { class: "notice warning" }, svgIcon("warning"), h("span", { text: store.syncError }))
      : null,
  );

  const deviceCard = h(
    "section",
    { class: "sync-card" },
    h("h3", { class: "sync-card-title" }, "On this device, not synced"),
    sync.local.length > 0
      ? h(
          "ul",
          { class: "sync-device-list" },
          sync.local.map((vault: LocalVaultView) =>
            h(
              "li",
              { class: "sync-device-row" },
              h("span", { class: "sync-node-icon" }, svgIcon("lock")),
              h(
                "div",
                { class: "sync-node-text" },
                h("span", { class: "sync-node-name truncate", title: vault.path, text: vault.fileName }),
                h("span", { class: "sync-node-detail", text: "Kept on this computer only" }),
              ),
              h(
                "button",
                { type: "button", class: "button small primary", onClick: () => void syncCopy(vault.path, "Sync this vault") },
                "Sync this vault",
              ),
            ),
          ),
        )
      : h("p", { class: "sync-empty", text: "Every vault on this device is synced." }),
    h("p", {
      class: "sync-note",
      text: "Syncing keeps the vault here and uploads an encrypted copy after every save; it is merged on your device, never on the server.",
    }),
  );

  // A vault that was recovered while signed out no longer matches the account password. Say so here,
  // with the next step, instead of letting it surface later as a bare "Sync failed" (M6).
  const pendingPassword = sync.pendingAccountPassword
    ? h(
        "section",
        { class: "sync-card" },
        h("h3", { class: "sync-card-title" }, "A recovered vault is out of step"),
        h("p", {
          class: "muted",
          text: "This vault was opened with a recovery key while you were signed out, so it uses a different password from your account. Use “Change master password” below to set the account — and every synced vault — to that password.",
        }),
      )
    : null;

  return [pendingPassword, accountCard, mapCard, deviceCard].filter((card): card is HTMLElement => card !== null);
}

/** Asks for the master password and a folder, then downloads the cloud vault into it. */
export async function downloadCloudVault(vault: CloudVault): Promise<AppStatus | null> {
  let folder = await backend.vaultsFolder().catch(() => "");
  const preview = h("code", { class: "muted", text: joinPath(folder, vault.name) });
  const password = passwordInput({ placeholder: "Master password" });
  const keyFile = keyFileField({});
  const change = h(
    "button",
    {
      type: "button",
      class: "button small",
      onClick: async () => {
        const picked = await backend.pickFolder(`Choose a folder for “${vault.name}”`);
        if (picked) {
          folder = picked;
          preview.textContent = joinPath(folder, vault.name);
        }
      },
    },
    "Change folder",
  );

  return showDialog<AppStatus>({
    title: `Download “${vault.name}”`,
    size: "medium",
    body: h(
      "div",
      { class: "stack" },
      h("p", { class: "muted", text: "The file keeps the vault's own name — you only choose where to store it." }),
      field("Save to", h("div", { class: "stack", style: "gap: 8px" }, preview, h("div", null, change))),
      field("Master password", password.element, { target: password.input }),
      field("Key file", keyFile.element, { hint: "Only if your account was created with one — leave it empty otherwise." }),
    ),
    submitLabel: "Download",
    busyLabel: "Downloading…",
    onSubmit: async () => {
      if (!password.value()) {
        password.input.focus();
        throw new Error("Enter the master password");
      }
      return backend.syncDownload(vault.id, folder, password.value(), keyFile.value());
    },
  });
}

/** The path shown in the download preview; the backend decides the final name. */
function joinPath(folder: string, name: string): string {
  const separator = folder.includes("\\") ? "\\" : "/";
  return `${folder.replace(/[\\/]$/, "")}${separator}${name}.lados`;
}

async function signOut(refresh: () => void): Promise<void> {
  try {
    store.status = await backend.syncSignOut();
    // A stale "Sync failed" chip has nothing left to describe.
    store.syncError = null;
    toast("Signed out");
    refresh();
  } catch (error) {
    toastError(error);
  }
}

async function removeAccount(refresh: () => void): Promise<void> {
  const confirmed = await confirmDialog({
    title: "Delete your Lados Sync account?",
    message:
      "This permanently deletes your account and the encrypted copies stored on the server, and cancels any subscription so you are no longer charged. The vaults on this device are kept. This cannot be undone.",
    confirmLabel: "Delete account",
    danger: true,
  });
  if (!confirmed) return;
  const current = await confirmCredentialsDialog(
    "Confirm it's you",
    "This deletes your account and every encrypted copy on the server, and cancels the subscription. Enter your sync master password. If you no longer know it: cancel the subscription in Paddle, or write to ladospwm@proton.me and we will remove the account.",
  );
  if (!current) return;
  const codeInput = h("input", {
    class: "input mono",
    inputmode: "numeric",
    autocomplete: "one-time-code",
    placeholder: "123456",
    maxlength: "6",
    "data-autofocus": "",
  });
  const code = await showDialog<string>({
    title: "Two-step verification",
    size: "small",
    body: field("Authenticator code", codeInput, { target: codeInput }),
    submitLabel: "Delete account",
    onSubmit: () => {
      const value = codeInput.value.trim();
      if (!value) throw new Error("Enter the code from your authenticator app");
      return value;
    },
  });
  if (!code) return;
  try {
    store.status = await backend.syncDeleteAccount(current.password, current.keyFile, code);
    // Nothing is synced any more, so the old failure note must not outlive the account.
    store.syncError = null;
    toast("Account deleted");
    refresh();
  } catch (error) {
    toastError(error);
  }
}
