// The main window of an unlocked vault: top bar, folders, entry list and details.

import * as actions from "../actions";
import { performSync } from "../app";
import { describeChanges, hasChanges } from "../dialogs/reports";
import { backend } from "../services/backend";
import { store, visibleEntries } from "../state/store";
import type { Uuid } from "../types";
import { iconButton } from "../ui/controls";
import { h, isTyping, mount } from "../ui/dom";
import { dragonMark, svgIcon, type IconName } from "../ui/icons";
import { openMenu, type MenuEntry } from "../ui/menu";
import { isModalOpen } from "../ui/modal";
import { toast, toastError } from "../ui/toast";
import { relativeTime } from "../utils/format";
import { renderEntryDetails } from "./entry-details";
import { focusEntryList, highlightSelection, renderEntryList } from "./entry-list";
import { renderSidebar } from "./sidebar";

interface VaultElements {
  screen: HTMLElement;
  name: HTMLElement;
  syncChip: HTMLElement;
  search: HTMLInputElement;
  sidebar: HTMLElement;
  list: HTMLElement;
  details: HTMLElement;
}

let elements: VaultElements | null = null;
let searchTimer = 0;
let searchGeneration = 0;

export function isVaultMounted(): boolean {
  return elements?.screen.isConnected ?? false;
}

function openMoreMenu(anchor: HTMLElement): void {
  // A sync user has one master password (their account's): offer the account-wide change
  // instead of re-keying this single vault, which would break the link to the account.
  const signedIn = store.status?.sync.loggedIn ?? false;
  openMenu(anchor, [
    { label: "Import from CSV…", icon: "import", onSelect: () => void actions.importCsv() },
    { label: "Import from KeePass…", icon: "import", onSelect: () => void actions.importKdbx() },
    { label: "Export to CSV…", icon: "export", onSelect: () => void actions.exportCsv() },
    { label: "Export to KeePass…", icon: "export", onSelect: () => void actions.exportKdbx() },
    "separator",
    { label: "Merge another vault…", icon: "merge", onSelect: () => void actions.mergeVault() },
    "separator",
    { label: "Rename vault…", icon: "edit", onSelect: () => void actions.renameVault() },
    signedIn
      ? { label: "Change master password…", icon: "key", onSelect: () => void actions.changeMasterPassword() }
      : { label: "Change master key…", icon: "key", onSelect: () => void actions.changeMasterKey() },
    {
      label: store.status?.hasRecoveryKey ? "Replace the recovery key…" : "Create a recovery key…",
      icon: "lock",
      onSelect: () => void actions.createRecoveryKey(),
    },
    { label: "Check a recovery key…", icon: "shield", onSelect: () => void actions.checkRecoveryKey() },
    { label: "Settings…", icon: "settings", onSelect: () => void actions.showSettings() },
    { label: "Sync settings…", icon: "cloud", onSelect: () => void actions.showSyncCenter() },
    { label: "Find for URL…", icon: "search", onSelect: () => void actions.showUrlMatchTester() },
    { label: "Keyboard shortcuts", icon: "info", onSelect: () => void actions.showShortcuts() },
    "separator",
    { label: "Close vault", icon: "signOut", onSelect: () => void actions.closeVault() },
    { label: "Quit Lados", icon: "power", onSelect: () => void actions.quit() },
  ]);
}

// ----- Cloud sync indicator (only shown to signed-in users) -----

interface SyncChipState {
  label: string;
  icon: IconName;
  tone: "busy" | "warn" | "ok" | "off";
  title: string;
}

function syncChipState(): SyncChipState | null {
  const sync = store.status?.sync;
  if (!sync?.loggedIn) return null;
  if (store.syncing) {
    return { label: "Syncing…", icon: "refresh", tone: "busy", title: "Syncing this vault…" };
  }
  if (store.syncError) {
    return { label: "Sync failed", icon: "warning", tone: "warn", title: `${store.syncError} Click to retry.` };
  }
  if (sync.thisVaultSynced) {
    const when = sync.lastSyncedAt ? `Last synced ${relativeTime(sync.lastSyncedAt)}.` : "Not synced yet.";
    return { label: "Synced", icon: "cloudCheck", tone: "ok", title: `${when} Click for sync options.` };
  }
  return { label: "Not synced", icon: "cloud", tone: "off", title: "This vault is not synced. Click for sync options." };
}

function renderSyncChip(slot: HTMLElement): void {
  const state = syncChipState();
  if (!state) {
    slot.replaceChildren();
    return;
  }
  slot.replaceChildren(
    h(
      "button",
      {
        type: "button",
        class: ["sync-chip", `sync-${state.tone}`],
        title: state.title,
        "aria-label": state.title,
        onClick: (event: MouseEvent) => openSyncMenu(event.currentTarget as HTMLElement),
      },
      svgIcon(state.icon, "icon sync-chip-icon"),
      h("span", { class: "sync-chip-label", text: state.label }),
    ),
  );
}

function openSyncMenu(anchor: HTMLElement): void {
  const sync = store.status?.sync;
  if (!sync?.loggedIn) return;
  const entries: MenuEntry[] = [];
  if (sync.thisVaultSynced) {
    entries.push({
      label: store.syncError ? "Retry sync" : "Sync now",
      icon: "refresh",
      onSelect: () => void syncNow(),
    });
  } else {
    entries.push({ label: "Sync this vault", icon: "cloudCheck", onSelect: () => void enableVaultSync() });
  }
  entries.push({ label: "Sync settings…", icon: "settings", onSelect: () => void actions.showSyncCenter() });
  entries.push("separator");
  entries.push({
    label: sync.thisVaultSynced
      ? sync.lastSyncedAt
        ? `Last synced · ${relativeTime(sync.lastSyncedAt)}`
        : "Last synced · never"
      : "Not synced yet",
    icon: "clock",
    onSelect: () => {
      if (sync.thisVaultSynced && sync.lastSyncedAt) {
        toast(`Last synced on ${new Date(sync.lastSyncedAt).toLocaleString()}`);
      } else {
        toast("This vault has not been synced yet");
      }
    },
  });
  openMenu(anchor, entries);
}

async function syncNow(): Promise<void> {
  try {
    const report = await performSync();
    toast(
      hasChanges(report) ? `Synced: ${describeChanges(report)}` : "Everything is up to date",
      hasChanges(report) ? "success" : "info",
    );
  } catch (error) {
    toastError(error);
  }
}

async function enableVaultSync(): Promise<void> {
  try {
    store.status = await backend.syncEnable();
    toast("This vault is now synced", "success");
    drawVault();
  } catch (error) {
    toastError(error);
  }
}

async function runSearch(): Promise<void> {
  const current = ++searchGeneration;
  const query = store.query.trim();
  let results: Set<Uuid> | null = null;
  if (query) {
    try {
      results = new Set(await backend.searchEntries(query));
    } catch (error) {
      toastError(error);
      return;
    }
  }
  if (current !== searchGeneration) return;
  store.searchResults = results;
  const entries = visibleEntries();
  if (!entries.some((entry) => entry.id === store.selectedEntryId)) {
    store.selectedEntryId = entries[0]?.id ?? null;
  }
  drawVault();
}

function setQuery(query: string, immediately = false): void {
  store.query = query;
  window.clearTimeout(searchTimer);
  if (immediately) {
    void runSearch();
  } else {
    searchTimer = window.setTimeout(() => void runSearch(), 150);
  }
}

export function renderVault(container: HTMLElement): void {
  const search = h("input", {
    class: "search-input",
    type: "search",
    placeholder: "Search",
    spellcheck: false,
    autocomplete: "off",
    "aria-label": "Search entries",
    value: store.query,
    onInput: () => setQuery(search.value),
    onKeyDown: (event: KeyboardEvent) => {
      if (event.key === "Escape" && search.value) {
        event.preventDefault();
        event.stopPropagation();
        search.value = "";
        setQuery("", true);
      } else if (event.key === "ArrowDown" || event.key === "Enter") {
        event.preventDefault();
        focusEntryList();
      }
    },
  });
  const name = h("span", { class: "vault-name truncate" });
  const syncChip = h("span", { class: "sync-chip-slot" });
  const sidebar = h("aside", { class: "sidebar", "aria-label": "Folders" });
  const list = h("section", { class: "entry-pane", "aria-label": "Entries" });
  const details = h("section", { class: "details-pane", "aria-label": "Entry details" });
  const closeFolders = () => screen.classList.remove("sidebar-open");
  const toggleFolders = () => screen.classList.toggle("sidebar-open");
  const foldersBackdrop = h("button", {
    type: "button",
    class: "sidebar-backdrop",
    "aria-label": "Close folders",
    onClick: closeFolders,
  });

  const screen = h(
    "div",
    { class: "vault-screen" },
    h(
      "header",
      { class: "topbar" },
      h(
        "button",
        {
          type: "button",
          class: "icon-button folders-toggle",
          title: "Folders",
          "aria-label": "Folders",
          onClick: toggleFolders,
        },
        svgIcon("folder"),
        h("span", { class: "folders-toggle-label", text: "Folders" }),
      ),
      h("div", { class: "topbar-brand" }, dragonMark("logo small"), name, syncChip),
      h("label", { class: "search-box" }, svgIcon("search"), search, h("kbd", { text: "Ctrl+F" })),
      h(
        "div",
        { class: "topbar-actions" },
        h(
          "button",
          {
            type: "button",
            class: "button primary topbar-new",
            title: "New entry (Ctrl+N)",
            onClick: () => void actions.newEntry(),
          },
          svgIcon("plus"),
          h("span", { class: "button-label", text: "New entry" }),
        ),
        h(
          "button",
          {
            type: "button",
            class: "button topbar-tool",
            title: "New entry from a template",
            "aria-label": "New entry from a template",
            onClick: () => void actions.newEntryFromTemplate(),
          },
          svgIcon("list"),
          h("span", { class: "button-label", text: "Template" }),
        ),
        h(
          "button",
          {
            type: "button",
            class: "button topbar-tool",
            title: "Password generator (Ctrl+G)",
            "aria-label": "Password generator",
            onClick: () => void actions.showGenerator(),
          },
          svgIcon("dice"),
          h("span", { class: "button-label", text: "Generate" }),
        ),
        h(
          "button",
          {
            type: "button",
            class: "button topbar-tool",
            title: "Lock (Ctrl+L)",
            "aria-label": "Lock vault",
            onClick: () => void actions.lockVault(),
          },
          svgIcon("lock"),
          h("span", { class: "button-label", text: "Lock" }),
        ),
        iconButton("more", "More actions", (event) => openMoreMenu(event.currentTarget as HTMLElement)),
      ),
    ),
    foldersBackdrop,
    h("div", { class: "panes" }, sidebar, list, details),
  );

  sidebar.addEventListener("click", (event) => {
    const target = event.target as HTMLElement | null;
    // Close the drawer after choosing a view/folder (ignore expand/collapse and row menus).
    if (target?.closest("button.nav-item, .tree-row") && !target.closest("button.tree-toggle, button.row-action")) {
      closeFolders();
    }
  });

  mount(container, screen);
  elements = { screen, name, syncChip, search, sidebar, list, details };
  drawVault();
}

function syncDetailsOpenState(): void {
  if (!elements) return;
  elements.screen.classList.toggle("details-open", store.selectedEntryId !== null);
}

/** Redraws every pane from the store. */
export function drawVault(): void {
  if (!elements || !isVaultMounted() || !store.vault) return;
  elements.name.textContent = store.vault.name;
  elements.name.title = store.vault.path;
  renderSyncChip(elements.syncChip);
  if (document.activeElement !== elements.search) elements.search.value = store.query;
  syncDetailsOpenState();
  renderSidebar(elements.sidebar);
  renderEntryList(elements.list);
  void renderEntryDetails(elements.details);
}

export function updateSelection(): void {
  if (!elements || !isVaultMounted()) return;
  syncDetailsOpenState();
  highlightSelection();
  void renderEntryDetails(elements.details);
}

function moveSelection(step: number | "first" | "last"): void {
  const entries = visibleEntries();
  if (entries.length === 0) return;
  const index = entries.findIndex((entry) => entry.id === store.selectedEntryId);
  let next: number;
  if (step === "first") next = 0;
  else if (step === "last") next = entries.length - 1;
  else next = index < 0 ? 0 : Math.min(entries.length - 1, Math.max(0, index + step));
  actions.selectEntry(entries[next].id);
}

function hasTextSelection(target: EventTarget | null): boolean {
  if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
    return target.selectionStart !== target.selectionEnd;
  }
  return (window.getSelection()?.toString() ?? "") !== "";
}

function onKeyDown(event: KeyboardEvent): void {
  if (!isVaultMounted() || isModalOpen() || event.defaultPrevented) return;
  const key = event.key.toLowerCase();
  const typing = isTyping(event.target);

  if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey) {
    const commands: Record<string, () => void> = {
      f: () => {
        elements?.search.focus();
        elements?.search.select();
      },
      n: () => void actions.newEntry(),
      l: () => void actions.lockVault(),
      g: () => void actions.showGenerator(),
      e: () => void actions.editEntry(),
      u: () => void actions.openUrl(),
      b: () => actions.copyUsername(),
      c: () => actions.copyPassword(),
      z: () => void actions.undoDelete(),
    };
    const command = commands[key];
    // Leave Ctrl+Z in a text field to the field's own undo; only act when focus is elsewhere.
    if (!command || (key === "c" && hasTextSelection(event.target)) || (key === "z" && typing)) return;
    event.preventDefault();
    command();
    return;
  }
  if (typing || event.altKey || event.ctrlKey || event.metaKey || event.target instanceof HTMLButtonElement) return;

  const inList = event.target instanceof Element && event.target.closest(".entry-pane") !== null;
  const onPage = event.target === document.body || inList;
  switch (event.key) {
    case "ArrowDown":
      if (!onPage) return;
      moveSelection(1);
      break;
    case "ArrowUp":
      if (!onPage) return;
      moveSelection(-1);
      break;
    case "Home":
      if (!inList) return;
      moveSelection("first");
      break;
    case "End":
      if (!inList) return;
      moveSelection("last");
      break;
    case "Enter":
      if (!inList) return;
      void actions.editEntry();
      break;
    case "Delete":
      if (!onPage) return;
      void actions.deleteEntry();
      break;
    case "Escape":
      if (!store.query) return;
      if (elements) elements.search.value = "";
      setQuery("", true);
      break;
    default:
      return;
  }
  event.preventDefault();
}

/** Keyboard shortcuts of the vault screen. Installed once at start-up. */
export function installShortcuts(): void {
  document.addEventListener("keydown", onKeyDown);
}
