// Guided install for the Lados browser extension (desktop only).
// Shown once after the vault is unlocked; also reachable from Settings.
import { backend } from "../services/backend";
import type { BrowserPresence } from "../types";
import { h, type Child } from "../ui/dom";
import { showDialog } from "../ui/modal";
import { toast } from "../ui/toast";

type BrowserId = "firefox" | "chrome" | "edge" | "opera";

const LABELS: Record<BrowserId, string> = {
  firefox: "Firefox",
  chrome: "Chrome",
  edge: "Edge",
  opera: "Opera",
};

/** Order shown in the dialog. */
const ORDER: BrowserId[] = ["firefox", "chrome", "edge", "opera"];

/**
 * The live store pages come from the website at runtime, so publishing a store
 * listing never needs an app release: update `stores.json` on the site and every
 * installed app picks it up on its next check. `FALLBACK_URLS` is only the
 * offline fallback for the stores we already know are live.
 */
const STORES_URL = "https://ladospwm.vercel.app/stores.json";
const CACHE_KEY = "lados-extension-stores";
const FALLBACK_URLS: Record<BrowserId, string | null> = {
  firefox: "https://addons.mozilla.org/en-US/firefox/addon/lados/",
  chrome: "https://chromewebstore.google.com/detail/lados/hkkejhohocfoikmlbkkbofheffkjnlld",
  edge: null,
  opera: null,
};

/** Where a browser is sent while its store listing is still in review; the page
 *  redirects to the store the moment the listing is live. */
const EXTENSION_PAGE = "https://ladospwm.vercel.app/extension";

/** Where to get the browser itself, for when it is not installed yet. */
const BROWSER_DOWNLOADS: Record<BrowserId, string> = {
  firefox: "https://www.mozilla.org/firefox/new/",
  chrome: "https://www.google.com/chrome/",
  edge: "https://www.microsoft.com/edge",
  opera: "https://www.opera.com/download",
};

type StoreUrls = Record<BrowserId, string | null>;

/** Keeps only the browsers we know, with a non-empty string or null for each. */
function coerce(payload: unknown): StoreUrls | null {
  if (!payload || typeof payload !== "object") return null;
  const source = payload as Record<string, unknown>;
  const urls = { ...FALLBACK_URLS };
  for (const id of ORDER) {
    const value = source[id];
    urls[id] = typeof value === "string" && value.trim().length > 0 ? value : null;
  }
  return urls;
}

function readCache(): StoreUrls | null {
  try {
    const raw = localStorage.getItem(CACHE_KEY);
    return raw ? coerce(JSON.parse(raw)) : null;
  } catch {
    return null;
  }
}

function writeCache(urls: StoreUrls): void {
  try {
    localStorage.setItem(CACHE_KEY, JSON.stringify(urls));
  } catch {
    // Ignore storage errors.
  }
}

/** The live store pages: the website's list, cached; the offline fallback last. */
async function loadStoreUrls(): Promise<StoreUrls> {
  const cached = readCache();
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 4000);
    const response = await fetch(STORES_URL, { signal: controller.signal, cache: "no-cache" });
    clearTimeout(timer);
    if (!response.ok) throw new Error(`stores ${response.status}`);
    const urls = coerce(await response.json());
    if (!urls) throw new Error("unexpected stores payload");
    writeCache(urls);
    return urls;
  } catch {
    return cached ?? FALLBACK_URLS;
  }
}

const DISMISSED_KEY = "lados-browser-extension-dismissed";

export function extensionAlreadyDismissed(): boolean {
  try {
    return localStorage.getItem(DISMISSED_KEY) === "1";
  } catch {
    return false;
  }
}

export function markExtensionDismissed(): void {
  try {
    localStorage.setItem(DISMISSED_KEY, "1");
  } catch {
    // Ignore storage errors.
  }
}

/** Opens an external page through the Rust opener (a webview cannot open URLs itself). */
async function openUrl(url: string, what: string): Promise<void> {
  try {
    await backend.openExternalUrl(url);
    toast(`Opening ${what} in your browser.`, "info");
  } catch {
    toast(`Could not open your browser. Visit ${url}`, "error");
  }
}

/** Opens a browser's published store page, or the Lados extension page that
 *  redirects there once it is published. The page opens in that browser itself
 *  (so Firefox's page does not land in Chrome, which would offer Firefox). */
export async function openExtensionStore(id: BrowserId = "firefox", url: string | null = null): Promise<void> {
  const target = url ?? `${EXTENSION_PAGE}#${id}`;
  try {
    await backend.openInBrowser(id, target);
    toast(
      url
        ? `Opening the ${LABELS[id]} add-on page in ${LABELS[id]}.`
        : `Opening the Lados extension page in ${LABELS[id]}.`,
      "info",
    );
  } catch {
    toast(`Could not open ${LABELS[id]}. Visit ${target}`, "error");
  }
}

/** Opens a browser's download page, for when it is not installed yet. */
export async function openBrowserDownload(id: BrowserId = "firefox"): Promise<void> {
  await openUrl(BROWSER_DOWNLOADS[id], `the ${LABELS[id]} download page`);
}

function actionButton(label: string, action: () => void, primary = false): HTMLElement {
  return h("button", { type: "button", class: ["button", primary ? "primary" : ""], onClick: action }, label);
}

/** One entry per installed browser: an "Add to <browser>" button when its store
 *  listing is live, or a "coming soon" note while it is still in review. */
function browserChoices(browsers: BrowserPresence, urls: StoreUrls): Child[] {
  const installed = ORDER.filter((id) => browsers[id]);
  if (installed.length === 0) {
    return [
      h("p", { class: "muted", text: "You need a browser first - they are free:" }),
      h(
        "div",
        { class: "browser-choices" },
        actionButton("Download Firefox", () => void openBrowserDownload("firefox"), true),
        actionButton("Download Chrome", () => void openBrowserDownload("chrome")),
      ),
    ];
  }

  const rows: Child[] = installed.map((id) => {
    const url = urls[id];
    // Only a browser whose store listing is live gets a button; anything else
    // would be a dead end. The list is refreshed from the website, so a new
    // listing appears without an app release.
    return url
      ? actionButton(`Add to ${LABELS[id]}`, () => void openExtensionStore(id, url), true)
      : h("span", { class: "muted", text: `${LABELS[id]}: coming soon` });
  });

  return [
    h("p", { class: "muted", text: "Add the extension in the browser you use:" }),
    h("div", { class: "browser-choices" }, ...rows),
  ];
}

/** The install dialog, shared by the first-run prompt and the Settings button. */
export async function extensionInstallDialog(): Promise<void> {
  const browsers: BrowserPresence = await backend
    .detectedBrowsers()
    .catch(() => ({ firefox: false, chrome: false, edge: false, opera: false }));
  const urls = await loadStoreUrls();

  await showDialog<"done">({
    title: "Autofill in your browser",
    size: "medium",
    body: h(
      "div",
      { class: "stack", style: "gap: 14px" },
      h("p", {}, "The Lados extension fills logins from your vault. It works offline, with no account."),
      ...browserChoices(browsers, urls),
      h(
        "p",
        { class: "muted" },
        "The same extension runs in Firefox, Chrome, Edge and Opera, and talks only to Lados on this computer.",
      ),
    ),
    submitLabel: "Close",
    hideCancel: true,
    onSubmit: () => "done",
  });
}

export async function maybeShowExtensionInstall(): Promise<void> {
  // The extension talks to the desktop app; there is nothing to install on mobile.
  if (await backend.isMobileShell().catch(() => false)) return;
  if (extensionAlreadyDismissed()) return;

  await extensionInstallDialog();
  // Shown once: from now on the Settings entry is the place to install it.
  markExtensionDismissed();
}
