type Provider = "qq" | "gmail" | "outlook" | "generic";
type Permissions = { organize?: boolean; send?: boolean };
type ServiceSettings = {
  events: boolean;
  metrics: boolean;
  polling: boolean;
  source: string;
  log_level: string;
  callback_cidrs: string;
  timeout_seconds: number;
  heartbeat_seconds: number;
  poll_seconds: number;
  connections: number;
  watchers: number;
  db_connections: number;
};
type SettingsRevision = { version: number; settings: ServiceSettings };
type ConsoleSettings = SettingsRevision & { token_configured: boolean };

type Mailbox = {
  id: string;
  display_name: string;
  notifications?: { enabled: boolean; folders: string[] };
  address: string;
  provider: Provider;
  user?: string;
  enabled: boolean;
  version: number;
  configured: boolean;
  linked: boolean;
  oauth_client_id?: string;
  imap?: string;
  smtp?: string;
  smtp_tls?: string;
  event_source?: string;
  drafts?: string;
  trash?: string;
  eas_url?: string;
  eas_user?: string;
  eas_version?: string;
  access: Record<string, Permissions>;
};

const labels: Record<Provider, string> = {
  qq: "QQ Mail",
  gmail: "Gmail",
  outlook: "Outlook.com",
  generic: "Custom IMAP",
};

const node = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
const app = node("app");
let accounts: Mailbox[] = [];
let selected: string | undefined;
let creating = false;

const escape = (value: string | undefined): string => (value ?? "").replace(/[&<>"']/g, (char) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[char] ?? char);

class RequestError extends Error {
  constructor(readonly status: number, message: string) { super(message); }
}

async function api<T>(path: string, method = "GET", data?: unknown): Promise<T> {
  const response = await fetch("/admin/api" + path, {
    method,
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: method === "GET" ? undefined : JSON.stringify(data ?? {}),
  });
  if (response.status === 204) return undefined as T;
  const payload = await response.json();
  if (!response.ok) throw new RequestError(response.status, payload.error ?? "The request failed.");
  return payload as T;
}

function notify(message: string, error = false) {
  const output = node("feedback");
  output.textContent = message;
  output.classList.toggle("error", error);
  output.hidden = false;
  node("announcement").textContent = message;
}

async function action(button: HTMLButtonElement, run: () => Promise<void>) {
  if (button.disabled) return;
  button.disabled = true;
  try {
    await run();
  } catch (error) {
    if (error instanceof RequestError && error.status === 401 && button.id !== "passkey") {
      await load();
      return;
    }
    notify(error instanceof Error ? error.message : "Try again.", true);
  } finally {
    button.disabled = false;
  }
}

async function passkey(register: boolean, token = "") {
  if (!globalThis.PublicKeyCredential) throw new Error("Open the admin page on HTTPS or localhost in a browser that supports Passkeys.");
  const path = "/passkeys/" + (register ? "register" : "login");
  const options = await api<{ publicKey: PublicKeyCredentialCreationOptionsJSON & PublicKeyCredentialRequestOptionsJSON }>(
    path + "/begin", "POST", { setup_token: token },
  );
  const credential = register
    ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey) })
    : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey) });
  if (!(credential instanceof PublicKeyCredential)) throw new Error("Passkey verification was cancelled.");
  await api(path + "/finish", "POST", credential.toJSON());
  await load();
}

function signIn(registered: boolean) {
  node("session-actions").hidden = true;
  app.innerHTML = `<section class="auth-sheet"><h1>${registered ? "Sign in" : "Set up Mail MCP"}</h1>
    <p>${registered ? "Use your Passkey to manage the connected mailboxes." : "Enter the one-time setup token from your server, then create an administrator Passkey."}</p>
    <form id="sign-in-form">${registered ? "" : field("Setup token", "setup", "", { type: "password", required: true })}
      <button id="passkey" class="primary">${registered ? "Sign in with Passkey" : "Create Passkey"}</button></form>
    <p id="feedback" class="feedback" role="status" hidden></p></section>`;
  node<HTMLFormElement>("sign-in-form").onsubmit = (event) => {
    event.preventDefault();
    const token = registered ? "" : node<HTMLInputElement>("setup").value.trim();
    void action(node<HTMLButtonElement>("passkey"), () => passkey(!registered, token));
  };
}

function field(label: string, id: string, value?: string, options: {
  type?: string; placeholder?: string; disabled?: boolean; required?: boolean; min?: number; max?: number;
} = {}) {
  return `<label class="field"><span>${escape(label)}</span><input id="${id}" name="${id}" type="${options.type ?? "text"}" value="${escape(value)}"
    placeholder="${escape(options.placeholder)}" min="${options.min ?? ""}" max="${options.max ?? ""}" ${options.disabled ? "disabled" : ""} ${options.required ? "required" : ""} autocomplete="off"></label>`;
}

function selectField(label: string, id: string, value: string | undefined, choices: Record<string, string>, disabled = false) {
  return `<label class="field"><span>${escape(label)}</span><select id="${id}" name="${id}" ${disabled ? "disabled" : ""}>${Object.entries(choices)
    .map(([key, title]) => `<option value="${escape(key)}" ${value === key ? "selected" : ""}>${escape(title)}</option>`).join("")}</select></label>`;
}

function state(a: Mailbox) {
  if (!a.enabled) return { title: "Disabled", tone: "offline" };
  if (a.oauth_client_id && !a.linked) return { title: "Needs authorization", tone: "pending" };
  return { title: a.linked ? "Authorized" : "Enabled", tone: "ready" };
}

function row(a: Mailbox) {
  const status = state(a);
  return `<li><button type="button" class="account-row" data-mailbox="${escape(a.id)}" aria-current="${selected === a.id && !creating}">
    <span class="provider-mark provider-${escape(a.provider)}" aria-hidden="true">${labels[a.provider].charAt(0)}</span>
    <span><strong>${escape(a.display_name)}</strong><small>${escape(a.display_name === a.address ? labels[a.provider] : a.address)}</small></span>
    <span class="status-light ${status.tone}" title="${status.title}" aria-label="${status.title}"></span>
  </button></li>`;
}

function editor(a?: Mailbox) {
  if (!a && !creating) return `<section class="sheet"><p class="notice">Add a mailbox to give your MCP clients access to it.</p></section>`;
  const status = a ? state(a) : undefined;
  return `<section class="sheet">
    <header class="sheet-header"><div><h2>${a ? escape(a.display_name) : "Add mailbox"}</h2><p>${a ? escape(a.address + " · " + a.id) : "Choose a provider and set its MCP permissions."}</p></div>
      ${status ? `<span class="state-tag ${status.tone}">${status.title}</span>` : ""}</header>
    <p id="feedback" class="feedback" role="status" hidden></p>
    <form id="mailbox-form" class="account-form">
      <section class="form-section"><h3>Account</h3><div class="field-grid">
        ${selectField("Provider", "provider", a?.provider ?? "qq", labels, !!a)}
        ${field("Display name", "display-name", a?.display_name, { placeholder: "Defaults to email address" })}
        ${field("Email address", "address", a?.address, { type: "email", required: true, disabled: !!a })}
        ${field("Login username", "username", a?.user, { placeholder: "Defaults to email address", disabled: !!a })}
        <label class="check field-full"><input id="enabled" type="checkbox" ${a?.enabled !== false ? "checked" : ""}> Enable mailbox</label>
      </div></section>
      <section class="form-section"><div class="credentials"><h3>Mail provider sign-in</h3>
        ${a?.oauth_client_id ? '<button type="button" class="inline-button" id="authorize">Authorize mailbox</button>' : ""}
      </div><div class="field-grid" id="credentials"></div></section>
      <section class="form-section"><h3>MCP access</h3>
        <div class="access-row">
          <label class="check"><input id="organize" type="checkbox" ${a?.access.direct?.organize ? "checked" : ""}> Organize</label>
          <label class="check"><input id="send" type="checkbox" ${a?.access.direct?.send ? "checked" : ""}> Send</label>
        </div>
      </section>
      <section class="form-section"><div class="credentials"><h3>New mail notifications</h3>
        ${a ? '<button class="inline-button" id="refresh-folders" type="button">Sync folders</button>' : ""}
      </div>
        <label class="check"><input id="notify-mailbox" type="checkbox" ${a?.notifications?.enabled !== false ? "checked" : ""}> Enable MCP notifications</label>
        <fieldset id="notification-folders"><legend>Notify from these folders</legend>
          <div id="folder-options">${folderOptions(a?.notifications?.folders ?? ["INBOX"], a?.notifications?.folders ?? ["INBOX"])}</div>
        </fieldset>
        <p class="folder-status" id="folder-status" role="status">${a ? "" : "Add this mailbox to sync its other folders."}</p>
      </section>
      <details class="form-section"><summary>Server and folder settings</summary>
        <div class="field-grid">
          ${field("IMAP address", "imap", a?.imap, { disabled: !!a })}${field("SMTP address", "smtp", a?.smtp)}
          ${selectField("SMTP security", "smtp-tls", a?.smtp_tls, { "": "Provider default", implicit: "Implicit TLS", starttls: "STARTTLS" })}
          ${selectField("Event source", "event-source", a?.event_source, { "": "Service default", auto: "Auto", "imap-idle": "IMAP IDLE", eas: "ActiveSync" })}
          ${field("Drafts folder", "drafts", a?.drafts)}${field("Trash folder", "trash", a?.trash)}
          ${field("ActiveSync endpoint", "eas-url", a?.eas_url, { type: "url" })}${field("ActiveSync user", "eas-user", a?.eas_user)}
          ${field("ActiveSync password", "eas-password", "", { type: "password" })}${field("ActiveSync version", "eas-version", a?.eas_version)}
        </div>
      </details>
      <footer class="sheet-footer">
        ${a ? '<button class="delete-link" id="delete-mailbox" type="button">Delete mailbox</button>' : "<span></span>"}
        <div class="button-row">
          ${a ? '<button class="secondary" id="check-mailbox" type="button">Test connection</button>' : '<button class="secondary" id="cancel-create" type="button">Cancel</button>'}
          <button class="primary" id="save-mailbox" type="submit">${a ? "Save changes" : "Add mailbox"}</button>
        </div>
      </footer>
    </form>
  </section>`;
}

function credentials(provider: Provider, a?: Mailbox, mode = a?.oauth_client_id || provider === "outlook" || (!a && provider === "gmail") ? "oauth" : "password") {
  const select = provider === "gmail" ? selectField("Sign-in method", "auth-mode", mode, { oauth: "Google OAuth", password: "Google app password" }) : "";
  node("credentials").innerHTML = select + (mode === "oauth"
    ? field("OAuth client ID", "oauth-client-id", a?.oauth_client_id, { required: true }) +
      field("OAuth client secret", "oauth-client-secret", "", { type: "password", placeholder: a?.configured ? "Leave blank to keep saved secret" : "If required by your app" })
    : field(provider === "qq" ? "Client authorization code" : "App password", "mail-password", "", { type: "password", required: !a?.configured, placeholder: a?.configured ? "Leave blank to keep saved credential" : "" }));
  const picker = document.querySelector<HTMLSelectElement>("#auth-mode");
  if (picker) picker.onchange = () => credentials(provider, a, picker.value);
}

function value(id: string) { return document.querySelector<HTMLInputElement>("#" + id)?.value.trim() ?? ""; }

function folderOptions(folders: string[], checked: string[], unavailable = false) {
  return [...new Set([...folders, ...checked])].map((folder) =>
    `<label class="check"><input type="checkbox" name="notification-folder" value="${escape(folder)}" ${checked.includes(folder) ? "checked" : ""}>
      <span>${escape(folder === "INBOX" ? "Inbox" : folder)}${unavailable && !folders.includes(folder) ? " (unavailable)" : ""}</span></label>`
  ).join("");
}

function selectedFolders(container: HTMLElement = node("folder-options")) {
  return [...container.querySelectorAll<HTMLInputElement>('input:checked')].map((input) => input.value);
}

async function syncFolders(path: string, button: HTMLButtonElement) {
  if (button.disabled) return;
  const list = node("folder-options");
  const status = node("folder-status");
  button.disabled = true;
  status.textContent = "Syncing folders…";
  try {
    const { folders } = await api<{ folders: string[] }>(path + "/folders");
    list.innerHTML = folderOptions(folders, selectedFolders(list), true);
    status.textContent = folders.length ? "" : "No selectable folders returned by IMAP.";
  } catch (error) {
    if (error instanceof RequestError && error.status === 401 && button.isConnected) {
      await load();
      return;
    }
    status.textContent = error instanceof Error ? error.message : "Could not sync folders.";
  } finally {
    button.disabled = false;
  }
}

function inputAccount(a?: Mailbox) {
  const access = { direct: {
    organize: node<HTMLInputElement>("organize").checked,
    send: node<HTMLInputElement>("send").checked,
  } };
  const oauth = value("oauth-client-id");
  const notifications = { enabled: node<HTMLInputElement>("notify-mailbox").checked, folders: selectedFolders() };
  if (notifications.enabled && !notifications.folders.length) throw new Error("Select a folder for notifications.");
  if (notifications.folders.length > 32) throw new Error("Select up to 32 folders for notifications.");
  return {
    enabled: node<HTMLInputElement>("enabled").checked,
    version: a?.version ?? 0,
    account: {
      id: a?.id, display_name: value("display-name"), notifications, provider: value("provider"), address: value("address"), user: value("username"),
      authorization_code: value("mail-password"),
      oauth: oauth ? { client_id: oauth, client_secret: value("oauth-client-secret") } : {},
      imap: value("imap"), smtp: value("smtp"), smtp_tls: value("smtp-tls"), event_source: value("event-source"),
      drafts: value("drafts"), trash: value("trash"), eas_url: value("eas-url"), eas_user: value("eas-user"),
      eas_password: value("eas-password"), eas_version: value("eas-version"), access,
    },
  };
}

function render() {
  const a = creating ? undefined : accounts.find((entry) => entry.id === selected);
  app.innerHTML = `<div class="page-heading"><h1>Mailboxes</h1><button class="primary" id="add-mailbox" type="button"><span class="add-icon" aria-hidden="true">+</span>Add mailbox</button></div>
    <div class="workspace"><aside class="mailbox-list" aria-label="Configured mailboxes">
      <div class="list-heading"><h2>Configured accounts</h2><span class="count">${accounts.length}</span></div>
      ${accounts.length ? `<ul class="account-rows">${accounts.map(row).join("")}</ul>` : '<p class="notice">No mailboxes yet.</p>'}
    </aside>${editor(a)}</div>`;
  node("add-mailbox").onclick = () => { creating = true; render(); node("display-name").focus(); };
  for (const item of document.querySelectorAll<HTMLButtonElement>("[data-mailbox]")) {
    item.onclick = () => { selected = item.dataset.mailbox; creating = false; render(); };
  }
  const form = document.querySelector<HTMLFormElement>("#mailbox-form");
  if (!form) return;
  const provider = node<HTMLSelectElement>("provider");
  credentials(provider.value as Provider, a);
  provider.onchange = () => credentials(provider.value as Provider);
  const notifications = node<HTMLInputElement>("notify-mailbox");
  const folders = node<HTMLFieldSetElement>("notification-folders");
  folders.disabled = !notifications.checked;
  notifications.onchange = () => { folders.disabled = !notifications.checked; };
  form.onsubmit = (event) => {
    event.preventDefault();
    void action(node<HTMLButtonElement>("save-mailbox"), async () => {
      const payload = inputAccount(a);
      const record = await api<Mailbox>(a ? "/mailboxes/" + encodeURIComponent(a.id) : "/mailboxes", a ? "PUT" : "POST", payload);
      selected = record.id; creating = false; await refresh();
      notify(a ? "Changes saved." : "Mailbox added.");
    });
  };
  if (!a) {
    node("cancel-create").onclick = () => { creating = false; render(); };
    return;
  }
  const path = "/mailboxes/" + encodeURIComponent(a.id);
  const refreshFolders = node<HTMLButtonElement>("refresh-folders");
  refreshFolders.onclick = () => void syncFolders(path, refreshFolders);
  void syncFolders(path, refreshFolders);
  node<HTMLButtonElement>("check-mailbox").onclick = (event) => void action(event.currentTarget as HTMLButtonElement, async () => {
    await api(path + "/check", "POST");
    notify("IMAP connected.");
  });
  const authorize = document.querySelector<HTMLButtonElement>("#authorize");
  if (authorize) authorize.onclick = () => void action(authorize, async () => {
    const response = await api<{ url: string }>(path + "/authorize", "POST");
    location.assign(response.url);
  });
  node("delete-mailbox").onclick = () => {
    const dialog = node<HTMLDialogElement>("confirmation");
    node("delete-description").textContent = "Remove " + a.address + " and its saved authorization from Mail MCP.";
    dialog.returnValue = "";
    dialog.showModal();
    dialog.onclose = () => {
      if (dialog.returnValue === "delete") void action(node<HTMLButtonElement>("delete-mailbox"), async () => {
        await api(path, "DELETE", { version: a.version });
        selected = undefined; await refresh();
        node("announcement").textContent = "Mailbox deleted.";
      });
    };
  };
}

async function showSettings() {
  const response = await api<ConsoleSettings>("/settings");
  const settings = response.settings;
  const number = (label: string, key: keyof ServiceSettings, min: number, max: number) =>
    field(label, key, String(settings[key]), { type: "number", required: true, min, max });
  app.innerHTML = `<div class="page-heading"><h1>Settings</h1>
    <button id="back-mailboxes" class="secondary" type="button">Mailboxes</button></div>
    <section class="sheet settings-sheet">
      <p id="feedback" class="feedback settings-feedback" role="status" hidden></p>
      <section class="form-section">
        <h2>MCP access token</h2>
        <p id="token-status" class="settings-note"></p>
        <div class="button-row">
          <button id="generate-token" class="primary" type="button"></button>
          <button id="revoke-token" class="secondary" type="button">Revoke token</button>
        </div>
        <div id="issued-token" class="field" hidden>
          <label for="token-value">New token</label>
          <input id="token-value" readonly autocomplete="off">
          <p class="settings-note">Copy this token now. It is shown only when generated.</p>
          <button id="copy-token" class="secondary" type="button">Copy token</button>
        </div>
      </section>
      <form id="settings-form" class="account-form">
        <section class="form-section">
          <h2>Incoming mail</h2>
          <label class="check"><input id="events" type="checkbox" ${settings.events ? "checked" : ""}> Enable email events</label>
        </section>
        <details class="form-section"><summary>Advanced settings</summary>
          <p class="settings-note">Restart Mail MCP after saving changes in this section.</p>
          <div class="field-grid">
            ${selectField("Event source", "source", settings.source, { auto: "Auto", "imap-idle": "IMAP IDLE", eas: "ActiveSync" })}
            ${selectField("Log level", "log_level", settings.log_level, { debug: "Debug", info: "Info", warn: "Warn", error: "Error" })}
            ${number("Push heartbeat (seconds)", "heartbeat_seconds", 10, 1200)}
            ${number("Poll interval (seconds)", "poll_seconds", 10, 3600)}
            ${number("Network timeout (seconds)", "timeout_seconds", 1, 120)}
            ${number("Mail connections", "connections", 1, 64)}
            ${number("Folder watchers", "watchers", 1, 64)}
            ${number("Database connections", "db_connections", 4, 100)}
            ${field("Trusted callback CIDRs", "callback_cidrs", settings.callback_cidrs, { placeholder: "Comma-separated CIDRs" })}
            <label class="check"><input id="polling" type="checkbox" ${settings.polling ? "checked" : ""}> Allow polling fallback</label>
            <label class="check"><input id="metrics" type="checkbox" ${settings.metrics ? "checked" : ""}> Enable Prometheus metrics</label>
          </div>
        </details>
        <footer class="sheet-footer"><span></span><button id="save-settings" class="primary">Save settings</button></footer>
      </form>
    </section>`;
  const tokenStatus = node("token-status");
  const generate = node<HTMLButtonElement>("generate-token");
  const revoke = node<HTMLButtonElement>("revoke-token");
  const issued = node("issued-token");
  const tokenValue = node<HTMLInputElement>("token-value");
  function showTokenStatus() {
    tokenStatus.textContent = response.token_configured ? "An access token is configured." : "Generate a token to enable HTTP MCP access.";
    generate.textContent = response.token_configured ? "Rotate token" : "Generate token";
    revoke.hidden = !response.token_configured;
  }
  showTokenStatus();
  node<HTMLButtonElement>("back-mailboxes").onclick = (event) =>
    void action(event.currentTarget as HTMLButtonElement, refresh);
  generate.onclick = () => {
    if (response.token_configured && !confirm("Rotate the MCP token? Clients with the current token will lose access.")) return;
    void action(generate, async () => {
      const { token } = await api<{ token: string }>("/settings/token", "POST");
      response.token_configured = true;
      if (!generate.isConnected) return;
      showTokenStatus();
      tokenValue.value = token;
      issued.hidden = false;
      tokenValue.select();
    });
  };
  revoke.onclick = () => {
    if (!confirm("Revoke the MCP token? Existing clients will lose HTTP access.")) return;
    void action(revoke, async () => {
      await api("/settings/token", "DELETE");
      response.token_configured = false;
      if (!revoke.isConnected) return;
      showTokenStatus();
      tokenValue.value = "";
      issued.hidden = true;
      notify("MCP token revoked.");
    });
  };
  node<HTMLButtonElement>("copy-token").onclick = (event) =>
    void action(event.currentTarget as HTMLButtonElement, async () => {
      await navigator.clipboard.writeText(tokenValue.value);
      notify("MCP token copied.");
    });
  node<HTMLFormElement>("settings-form").onsubmit = (event) => {
    event.preventDefault();
    const enabled = (id: string) => node<HTMLInputElement>(id).checked;
    const integer = (id: string) => node<HTMLInputElement>(id).valueAsNumber;
    const save = node<HTMLButtonElement>("save-settings");
    void action(save, async () => {
      const updated = await api<SettingsRevision>("/settings", "PUT", {
        version: response.version,
        settings: {
          events: enabled("events"), metrics: enabled("metrics"), polling: enabled("polling"),
          source: value("source"), log_level: value("log_level"), callback_cidrs: value("callback_cidrs"),
          timeout_seconds: integer("timeout_seconds"), heartbeat_seconds: integer("heartbeat_seconds"),
          poll_seconds: integer("poll_seconds"), connections: integer("connections"),
          watchers: integer("watchers"), db_connections: integer("db_connections"),
        },
      });
      response.version = updated.version;
      if (save.isConnected) {
        notify("Settings saved. The event switch is live. Restart to apply advanced settings.");
      }
    });
  };
}

async function refresh() {
  accounts = (await api<{ mailboxes: Mailbox[] }>("/mailboxes")).mailboxes;
  if (!accounts.some((a) => a.id === selected)) selected = accounts[0]?.id;
  render();
}

async function load() {
  const session = await api<{ registered: boolean; signed_in: boolean }>("/session");
  if (!session.signed_in) return signIn(session.registered);
  node("session-actions").hidden = false;
  await refresh();
  const query = new URLSearchParams(location.search);
  if (query.has("mailbox")) {
    const id = query.get("mailbox") ?? "";
    if (accounts.some((a) => a.id === id)) { selected = id; render(); }
    if (query.has("connected")) notify("Mailbox authorization saved.");
    else if (query.has("authorization_error")) notify("Mailbox authorization failed. Check the provider settings and try again.", true);
    history.replaceState({}, "", "/admin/");
  }
}

const serviceSettings = node<HTMLButtonElement>("service-settings");
serviceSettings.onclick = () => void action(serviceSettings, showSettings);
const addKey = node<HTMLButtonElement>("add-key");
addKey.onclick = () => void action(addKey, () => passkey(true));
const signOut = node<HTMLButtonElement>("sign-out");
signOut.onclick = () => void action(signOut, async () => {
  await api("/logout", "POST"); selected = undefined; creating = false; await load();
});
load().catch((error: unknown) => {
  app.textContent = error instanceof Error ? error.message : "Administration is unavailable.";
});

export {};
