import { backend } from "../services/backend";
import { flattenedFolders, store } from "../state/store";
import type { CustomField, EntryContent, Icon, TemplateDefinition, Uuid } from "../types";
import { field, iconButton, itemIcon, passwordInput } from "../ui/controls";
import { h } from "../ui/dom";
import { svgIcon } from "../ui/icons";
import { confirmDialog, showDialog } from "../ui/modal";
import { toast, toastError } from "../ui/toast";
import { openGenerator } from "./generator";
import { pickIcon } from "./icon-picker";

function emptyContent(): EntryContent {
  return {
    title: "",
    username: "",
    password: "",
    url: null,
    additionalUrls: [],
    notes: null,
    expirationDate: null,
    icon: null,
    template: "login",
    schemaVersion: 1,
    customFields: [],
  };
}

function hostOf(url: string): string {
  const withoutScheme = url.trim().replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  const host = withoutScheme.split(/[/?#]/)[0].split("@").pop()?.split(":")[0] ?? "";
  return host.replace(/^www\./i, "");
}

export function folderSelect(current: Uuid | null): HTMLSelectElement {
  return h(
    "select",
    { class: "input" },
    h("option", { value: "", selected: current === null, text: "No folder" }),
    flattenedFolders().map(({ folder, depth }) =>
      h("option", { value: folder.id, selected: folder.id === current, text: `${"\u2003".repeat(depth)}${folder.name}` }),
    ),
  );
}

/** Asks for a template name. Returns null when the user cancels. */
async function promptTemplateName(): Promise<string | null> {
  const input = h("input", {
    class: "input",
    value: "",
    placeholder: "Template name",
    spellcheck: false,
    autocomplete: "off",
    "data-autofocus": "",
  });
  const name = await showDialog<string>({
    title: "Save as template",
    size: "small",
    body: field("Name", input),
    submitLabel: "Save",
    onSubmit: () => {
      const value = input.value.trim();
      if (!value) throw new Error("The template needs a name");
      return value;
    },
  });
  return name ?? null;
}

interface CustomFieldRow {
  element: HTMLElement;
  value(): CustomField;
}

function customFieldRow(initial: CustomField, onRemove: (row: CustomFieldRow) => void): CustomFieldRow {
  let isProtected = initial.protected;
  let revealed = false;
  const multiline = initial.kind === "multiline";

  const name = h("input", { class: "input", value: initial.name, placeholder: "Name", spellcheck: false, autocomplete: "off" });

  const inputType = () => {
    if (isProtected && !revealed) return "password";
    switch (initial.kind) {
      case "url":
        return "url";
      case "email":
        return "email";
      case "number":
        return "number";
      case "date":
        return "date";
      default:
        return "text";
    }
  };

  const value: HTMLInputElement | HTMLTextAreaElement = multiline
    ? h("textarea", { class: "input mono", rows: 3, placeholder: "Value", spellcheck: false, autocomplete: "off" })
    : h("input", {
        class: "input mono",
        value: initial.value,
        placeholder: "Value",
        spellcheck: false,
        autocomplete: "off",
        type: inputType(),
      });
  value.value = initial.value;

  function applyMask() {
    const masked = isProtected && !revealed;
    if (value instanceof HTMLInputElement) {
      value.type = inputType();
    } else {
      value.style.setProperty("-webkit-text-security", masked ? "disc" : "none");
    }
    reveal.replaceChildren(svgIcon(masked ? "eye" : "eyeOff"));
  }

  const reveal = iconButton("eye", "Show value", () => {
    revealed = !revealed;
    applyMask();
  });

  const protect = iconButton("lock", "Protected values are masked and left out of search", () => {
    isProtected = !isProtected;
    revealed = false;
    update();
  });

  const generate = initial.generate
    ? iconButton("dice", "Generate a value", () => {
        void openGenerator({ pick: true }).then((generated) => {
          if (generated !== null) value.value = generated;
        });
      })
    : h("span", { class: "custom-field-spacer", "aria-hidden": "true" });

  function update() {
    protect.classList.toggle("active", isProtected);
    protect.setAttribute("aria-pressed", String(isProtected));
    reveal.hidden = !isProtected;
    applyMask();
  }

  const row: CustomFieldRow = {
    element: h(
      "div",
      { class: multiline ? "custom-field-row multiline" : "custom-field-row" },
      name,
      h("div", { class: "input-group" }, value, reveal),
      protect,
      generate,
      iconButton("trash", "Remove this field", () => onRemove(row)),
    ),
    value: () => ({
      key: initial.key,
      name: name.value,
      value: value.value,
      protected: isProtected,
      kind: initial.kind,
      generate: initial.generate,
    }),
  };
  update();
  return row;
}

/** An entry editor that was interrupted (the vault locked) and has not been saved. Kept in memory
 *  only: an auto-lock used to throw away whatever the user had typed.
 *
 *  A draft belongs to **one** vault. It used to be global, so a draft typed in one vault was offered
 *  in — and saved into — whatever vault was unlocked next, leaking secrets across vaults that can
 *  have different passwords (the red-team report, N2). */
export interface EditorDraft {
  entryId: Uuid | null;
  folderId: Uuid | null;
  content: EntryContent;
  /** The vault the draft belongs to (its path), so it is never offered in another. */
  vaultPath: string;
  /** When it was captured, so a draft does not live forever. */
  savedAt: number;
}

/** Drafts are dropped after this long, so a password does not linger for the whole session. */
const DRAFT_TTL_MS = 15 * 60 * 1000;

/** What an open editor can hand over (the vault binding is added by `captureUnsavedEditor`). */
type EditorSnapshot = Omit<EditorDraft, "vaultPath" | "savedAt">;

/** While an editor dialog is open, reads its current state (null when nothing was changed). */
let openEditor: (() => EditorSnapshot | null) | null = null;
let unsavedEditor: EditorDraft | null = null;

/** Remembers the open editor's unsaved work. Called just before the vault locks. */
export function captureUnsavedEditor(): void {
  const draft = openEditor?.() ?? null;
  openEditor = null;
  const vaultPath = store.status?.vaultPath ?? null;
  if (draft && vaultPath) unsavedEditor = { ...draft, vaultPath, savedAt: Date.now() };
}

/** Keeps the draft only while its own vault is the selected one; clears it otherwise. Called
 *  whenever the session changes, so opening another vault (or closing the vault) drops it. */
export function retainUnsavedEditorFor(vaultPath: string | null): void {
  if (!unsavedEditor) return;
  if (unsavedEditor.vaultPath !== vaultPath || Date.now() - unsavedEditor.savedAt > DRAFT_TTL_MS) {
    unsavedEditor = null;
  }
}

/** Offers to carry on with the entry that the lock interrupted. Returns the restored entry id. */
export async function maybeRestoreUnsavedEditor(): Promise<Uuid | null> {
  const draft = unsavedEditor;
  unsavedEditor = null;
  // Only for the vault it was written in, and only for a while (N2).
  if (!draft || draft.vaultPath !== (store.status?.vaultPath ?? null)) return null;
  if (Date.now() - draft.savedAt > DRAFT_TTL_MS) return null;
  const restore = await confirmDialog({
    title: "You had an unsaved entry",
    message: "The vault locked while you were editing, and the entry was not saved. Carry on where you left off?",
    confirmLabel: "Restore it",
  });
  if (!restore) return null;
  return openEntryEditor({ draft });
}

/** Creates an entry in `folderId`, or edits `entryId`. Resolves with the entry id. */
export async function openEntryEditor(options: {
  entryId?: Uuid;
  folderId?: Uuid | null;
  draft?: EditorDraft;
  /** A template to start a new entry from (ignored when editing). */
  template?: TemplateDefinition;
}): Promise<Uuid | null> {
  const draft = options.draft ?? null;
  const entryId = draft ? draft.entryId : (options.entryId ?? null);
  let initial = draft ? draft.content : entryId ? await backend.getEntryForEdit(entryId) : emptyContent();
  if (!entryId && !draft && options.template) {
    initial = {
      ...emptyContent(),
      template: options.template.id,
      icon: options.template.icon ? { kind: "builtin", value: options.template.icon } : null,
      customFields: options.template.fields.map((spec) => ({
        key: spec.key,
        name: spec.label,
        value: "",
        protected: spec.protected,
        kind: spec.kind,
        generate: spec.generate,
      })),
    };
  }
  const initialFolder = draft
    ? draft.folderId
    : entryId
      ? (store.vault?.entries.find((entry) => entry.id === entryId)?.folderId ?? null)
      : (options.folderId ?? null);

  // Hide the standard fields a template does not use (a card needs no username).
  const templates = await backend.listTemplates().catch(() => [] as TemplateDefinition[]);
  const definition =
    templates.find((template) => template.id === initial.template) ?? templates.find((template) => template.id === "login");
  const canonical = new Set(definition?.canonical ?? ["title", "username", "password", "url", "notes"]);
  let icon: Icon | null = initial.icon;

  const title = h("input", { class: "input", value: initial.title, spellcheck: false, autocomplete: "off", "data-autofocus": "" });
  const username = h("input", { class: "input", value: initial.username, spellcheck: false, autocomplete: "off" });
  const password = passwordInput({
    value: initial.password,
    strength: true,
    onGenerate: async () => {
      const generated = await openGenerator({ pick: true });
      if (generated !== null) password.setValue(generated);
    },
  });
  const url = h("input", { class: "input", value: initial.url ?? "", placeholder: "https://", spellcheck: false, autocomplete: "off" });
  url.addEventListener("change", () => {
    if (!title.value.trim() && url.value.trim()) title.value = hostOf(url.value);
  });

  const extraUrlInputs: HTMLInputElement[] = [];
  const extraUrlList = h("div", { class: "url-extra-list" });
  const removeExtraUrl = (input: HTMLInputElement) => {
    const index = extraUrlInputs.indexOf(input);
    if (index >= 0) extraUrlInputs.splice(index, 1);
    input.closest(".url-extra-row")?.remove();
  };
  const addExtraUrl = (value = "") => {
    const input = h("input", {
      class: "input",
      value,
      placeholder: "https://another.example",
      spellcheck: false,
      autocomplete: "off",
    }) as HTMLInputElement;
    const row = h(
      "div",
      { class: "url-extra-row" },
      input,
      iconButton("close", "Remove URL", () => removeExtraUrl(input)),
    );
    extraUrlInputs.push(input);
    extraUrlList.append(row);
    return input;
  };
  for (const extra of initial.additionalUrls ?? []) addExtraUrl(extra);
  const addUrlButton = h(
    "button",
    {
      type: "button",
      class: "button small",
      onClick: () => addExtraUrl().focus(),
    },
    svgIcon("plus"),
    "Add URL",
  );

  const folder = folderSelect(initialFolder);
  const expires = h("input", { class: "input", type: "date", value: initial.expirationDate ?? "" });
  const notes = h("textarea", { class: "input notes-input", rows: 4, value: initial.notes ?? "", spellcheck: false });

  const iconChoice = h(
    "button",
    {
      type: "button",
      class: "icon-picker-button",
      title: "Choose an icon",
      "aria-label": "Choose an icon",
      onClick: async () => {
        const chosen = await pickIcon(icon, "key");
        if (chosen === undefined) return;
        icon = chosen;
        iconChoice.replaceChildren(itemIcon(icon, "key"));
      },
    },
    itemIcon(icon, "key"),
  );

  const rows: CustomFieldRow[] = [];
  const fieldList = h("div", { class: "custom-field-list" });
  const removeRow = (row: CustomFieldRow) => {
    rows.splice(rows.indexOf(row), 1);
    row.element.remove();
  };
  const addRow = (fieldValue: CustomField) => {
    const row = customFieldRow(fieldValue, removeRow);
    rows.push(row);
    fieldList.append(row.element);
    return row;
  };
  initial.customFields.forEach(addRow);
  const addField = h(
    "button",
    {
      type: "button",
      class: "button small",
      onClick: () =>
        addRow({ key: "", name: "", value: "", protected: false, kind: "text", generate: false })
          .element.querySelector("input")
          ?.focus(),
    },
    svgIcon("plus"),
    "Add field",
  );

  // Capture the entry's shape as a reusable template kept in the vault.
  const saveAsTemplate = async () => {
    const name = await promptTemplateName();
    if (!name) return;
    const definition: TemplateDefinition = {
      id: "",
      name,
      category: "Mine",
      icon: null,
      canonical: Array.from(canonical),
      fields: rows.map((row) => {
        const value = row.value();
        return {
          key: value.key,
          label: value.name,
          kind: value.kind,
          protected: value.protected,
          generate: value.generate,
          required: false,
          placeholder: null,
        };
      }),
      builtin: false,
    };
    try {
      await backend.createTemplate(definition);
      toast("Template saved", "success");
    } catch (error) {
      toastError(error);
    }
  };
  const saveTemplateButton = h(
    "button",
    { type: "button", class: "button small", onClick: () => void saveAsTemplate() },
    svgIcon("book"),
    "Save as template",
  );

  const selectedFolder = () => folder.value || null;
  const collect = (): EntryContent => ({
    title: title.value,
    username: username.value,
    password: password.value(),
    url: url.value.trim() || null,
    additionalUrls: extraUrlInputs.map((input) => input.value.trim()).filter(Boolean),
    notes: notes.value.trim() ? notes.value : null,
    expirationDate: expires.value || null,
    icon,
    template: initial.template,
    schemaVersion: initial.schemaVersion,
    customFields: rows.map((row) => row.value()),
  });
  const snapshot = () => JSON.stringify([collect(), selectedFolder()]);
  const original = snapshot();

  const titleRow = h("div", { class: "title-row" }, iconChoice, field("Title", title));
  const usernameField = field("Username", username);
  const passwordField = field("Password", password.element, { target: password.input });
  const credentialsRow = h("div", { class: "grid-2" }, usernameField, passwordField);
  const websiteField = h(
    "div",
    { class: "website-fields" },
    field("Website", url),
    extraUrlList,
    h("div", { class: "website-fields__actions" }, addUrlButton),
    h("p", { class: "field-hint", text: "Add every site that should match this login (e.g. app and web)." }),
  );
  const notesField = field("Notes", notes);
  if (!canonical.has("title")) titleRow.hidden = true;
  if (!canonical.has("username")) usernameField.hidden = true;
  if (!canonical.has("password")) passwordField.hidden = true;
  if (!canonical.has("username") && !canonical.has("password")) credentialsRow.hidden = true;
  if (!canonical.has("url")) websiteField.hidden = true;
  if (!canonical.has("notes")) notesField.hidden = true;

  const body = h(
    "div",
    { class: "entry-editor" },
    titleRow,
    credentialsRow,
    websiteField,
    h(
      "div",
      { class: "grid-2" },
      field("Folder", folder),
      field("Expires", expires, { hint: "Leave it empty if it never expires." }),
    ),
    notesField,
    h(
      "section",
      { class: "custom-fields" },
      h("div", { class: "section-header" }, h("h3", { text: "Custom fields" }), h("div", { class: "section-actions" }, saveTemplateButton, addField)),
      fieldList,
      h("p", { class: "field-hint", text: "For PINs, security answers, recovery codes… Use the lock to mask a value." }),
    ),
  );
  // Ctrl+S saves, as in most editors.
  body.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "s") {
      event.preventDefault();
      body.closest("form")?.requestSubmit();
    }
  });

  openEditor = () => (snapshot() === original ? null : { entryId, folderId: selectedFolder(), content: collect() });

  const result = await showDialog<Uuid>({
    title: entryId ? "Edit entry" : "New entry",
    size: "large",
    body,
    submitLabel: entryId ? "Save" : "Create",
    busyLabel: "Saving…",
    onSubmit: async () => {
      const content = collect();
      if (!content.title.trim()) {
        title.focus();
        throw new Error("The entry needs a title");
      }
      if (content.customFields.some((custom) => !custom.name.trim() && custom.value)) {
        throw new Error("Every custom field needs a name");
      }
      if (!entryId) return backend.createEntry(selectedFolder(), content);
      await backend.updateEntry(entryId, content);
      if (selectedFolder() !== initialFolder) await backend.moveEntry(entryId, selectedFolder());
      return entryId;
    },
    confirmDismiss: async () =>
      snapshot() === original ||
      confirmDialog({
        title: "Discard changes?",
        message: "The changes made to this entry have not been saved.",
        confirmLabel: "Discard",
        danger: true,
      }),
  });
  openEditor = null;
  return result;
}
