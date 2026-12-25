/**
 * Clean dark-theme multi-user login overlay. Mounts when the server
 * bootstrap indicates authentication is required, or when the bridge
 * reports an authenticated request that was rejected (401).
 *
 * Credentials go only to POST /api/bridge/login over the shell session;
 * the session cookie is HttpOnly and never touches JavaScript state.
 */

export type BeanEnv = {
  authRequired?: boolean;
  authenticated?: boolean;
  username?: string;
  /** Explicit server hint; when undefined, browser WebAuthn support is used. */
  webauthnAvailable?: boolean;
  passkeyAvailable?: boolean;
  [key: string]: unknown;
};

declare global {
  interface Window {
    __BEAN_ENV__?: BeanEnv;
  }
}

const OVERLAY_ID = 'bean-daedalus-login-gate';
const BADGE_ID = 'bean-daedalus-user-badge';

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text?: string
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (text) {
    node.textContent = text;
  }
  return node;
}

function styleCard(card: HTMLDivElement): void {
  card.style.cssText =
    'background:#141720;border:1px solid #263049;border-radius:12px;' +
    'padding:32px;width:340px;max-width:90vw;color:#e8ecf3;' +
    'font-family:system-ui,-apple-system,"Segoe UI",sans-serif;' +
    'box-shadow:0 12px 40px rgba(0,0,0,.5);';
}

function styleInput(input: HTMLInputElement): void {
  input.style.cssText =
    'width:100%;box-sizing:border-box;padding:10px 12px;margin-bottom:12px;' +
    'background:#1d2230;border:1px solid #2c3550;border-radius:8px;' +
    'color:#e8ecf3;font-size:14px;';
}

function styleButton(button: HTMLButtonElement, primary: boolean): void {
  button.style.cssText =
    `width:100%;padding:10px 12px;border-radius:8px;border:1px solid ${primary ? '#3d6bff' : '#2c3550'};` +
    `background:${primary ? '#3d6bff' : 'transparent'};color:#fff;` +
    'font-size:14px;cursor:pointer;';
}

/** Encode bytes as unpadded base64url (WebAuthn wire format). */
export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  const base64 =
    typeof btoa === 'function'
      ? btoa(binary)
      : Buffer.from(bytes).toString('base64');
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Decode base64url (padding optional) into bytes. */
export function base64UrlDecode(input: string): Uint8Array {
  const base64 = input.replace(/-/g, '+').replace(/_/g, '/');
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
  if (typeof atob === 'function') {
    const binary = atob(padded);
    return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  }
  return Uint8Array.from(Buffer.from(padded, 'base64'));
}

export const base64urlEncode = base64UrlEncode;
export const base64urlDecode = base64UrlDecode;

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer as ArrayBuffer;
}

function decodeField(value: unknown): unknown {
  return typeof value === 'string' ? toArrayBuffer(base64UrlDecode(value)) : value;
}

function decodeCredentialList(value: unknown): unknown {
  if (!Array.isArray(value)) {
    return value;
  }
  return value.map((item) => {
    if (item && typeof item === 'object') {
      const cred = { ...(item as Record<string, unknown>) };
      if ('id' in cred) {
        cred.id = decodeField(cred.id);
      }
      return cred;
    }
    return item;
  });
}

/**
 * Convert a server-issued options object (base64url strings) into the
 * PublicKeyCredential*Options the browser APIs expect (ArrayBuffers).
 * Accepts either the options directly or a `{ publicKey: {...} }` wrapper.
 */
export function decodeWebAuthnOptions<T extends Record<string, unknown>>(
  raw: T
): T {
  const source = (
    raw && typeof raw === 'object' && 'publicKey' in raw
      ? (raw.publicKey as Record<string, unknown>)
      : raw
  ) as Record<string, unknown>;
  const decoded: Record<string, unknown> = { ...source };
  if ('challenge' in decoded) {
    decoded.challenge = decodeField(decoded.challenge);
  }
  if ('allowCredentials' in decoded) {
    decoded.allowCredentials = decodeCredentialList(decoded.allowCredentials);
  }
  if ('excludeCredentials' in decoded) {
    decoded.excludeCredentials = decodeCredentialList(
      decoded.excludeCredentials
    );
  }
  if (
    decoded.user &&
    typeof decoded.user === 'object' &&
    'id' in (decoded.user as Record<string, unknown>)
  ) {
    decoded.user = {
      ...(decoded.user as Record<string, unknown>),
      id: decodeField((decoded.user as Record<string, unknown>).id),
    };
  }
  return decoded as T;
}

type CredentialResponseLike = {
  clientDataJSON?: ArrayBuffer | Uint8Array;
  attestationObject?: ArrayBuffer | Uint8Array;
  authenticatorData?: ArrayBuffer | Uint8Array;
  signature?: ArrayBuffer | Uint8Array;
  userHandle?: ArrayBuffer | Uint8Array | null;
  transports?: string[];
  getPublicKeyAlgorithm?: () => number;
  toJSON?: () => Record<string, unknown>;
};

type CredentialLike = {
  id: string;
  rawId?: ArrayBuffer | Uint8Array;
  type: string;
  response?: CredentialResponseLike;
  getClientExtensionResults?: () => Record<string, unknown>;
  toJSON?: () => Record<string, unknown>;
};

function encodeField(value: unknown): unknown {
  if (value instanceof ArrayBuffer) {
    return base64UrlEncode(new Uint8Array(value));
  }
  if (ArrayBuffer.isView(value)) {
    return base64UrlEncode(
      new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
    );
  }
  return value === undefined ? undefined : value;
}

/** Serialize a credential (assertion or attestation) for the bridge API. */
export function serializeCredential(
  credential: CredentialLike
): Record<string, unknown> {
  if (typeof credential.toJSON === 'function') {
    return credential.toJSON();
  }
  const response: Record<string, unknown> = {};
  const raw = credential.response;
  if (raw) {
    if (typeof raw.toJSON === 'function') {
      Object.assign(response, raw.toJSON());
    } else {
      if (raw.clientDataJSON !== undefined) {
        response.clientDataJSON = encodeField(raw.clientDataJSON);
      }
      if (raw.attestationObject !== undefined) {
        response.attestationObject = encodeField(raw.attestationObject);
      }
      if (raw.authenticatorData !== undefined) {
        response.authenticatorData = encodeField(raw.authenticatorData);
      }
      if (raw.signature !== undefined) {
        response.signature = encodeField(raw.signature);
      }
      if (raw.userHandle !== undefined && raw.userHandle !== null) {
        response.userHandle = encodeField(raw.userHandle);
      }
      if (raw.transports !== undefined) {
        response.transports = raw.transports;
      }
      if (typeof raw.getPublicKeyAlgorithm === 'function') {
        response.publicKeyAlgorithm = raw.getPublicKeyAlgorithm();
      }
    }
  }
  const serialized: Record<string, unknown> = {
    id: credential.id,
    type: credential.type,
    response,
  };
  if (credential.rawId !== undefined) {
    serialized.rawId = encodeField(credential.rawId);
  }
  if (typeof credential.getClientExtensionResults === 'function') {
    serialized.clientExtensionResults = credential.getClientExtensionResults();
  }
  return serialized;
}

/**
 * True when this browser can do WebAuthn: an explicit server hint in
 * `__BEAN_ENV__` wins, otherwise `navigator.credentials` /
 * `window.PublicKeyCredential` presence decides.
 */
export function isPasskeyAvailable(): boolean {
  const env = window.__BEAN_ENV__;
  if (typeof env?.webauthnAvailable === 'boolean') {
    return env.webauthnAvailable;
  }
  if (typeof env?.passkeyAvailable === 'boolean') {
    return env.passkeyAvailable;
  }
  const nav = typeof navigator !== 'undefined' ? navigator : undefined;
  const hasCredentials = Boolean(
    nav?.credentials &&
      (typeof nav.credentials.get === 'function' ||
        typeof nav.credentials.create === 'function')
  );
  const hasPublicKeyCredential =
    typeof window !== 'undefined' && 'PublicKeyCredential' in window;
  return hasCredentials || hasPublicKeyCredential;
}

export const isWebAuthnAvailable = isPasskeyAvailable;
export const passkeyAvailable = isPasskeyAvailable;

const bridgeHeaders = {
  'Content-Type': 'application/json',
  'X-Daedalus-Request': '1',
} as const;

async function postJson<T = Record<string, unknown>>(
  url: string,
  body?: unknown
): Promise<T> {
  const response = await fetch(url, {
    method: 'POST',
    headers: { ...bridgeHeaders },
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = (await response.json().catch(() => ({}))) as Record<
    string,
    unknown
  >;
  if (!response.ok) {
    throw new Error((data.message as string) || 'Request failed');
  }
  return data as T;
}

/** Full Passkey sign-in round trip; resolves with the login response. */
export async function signInWithPasskey(): Promise<Record<string, unknown>> {
  const options = await postJson<Record<string, unknown>>(
    '/api/bridge/webauthn/login-options',
    {}
  );
  const publicKey = decodeWebAuthnOptions(options);
  const credential = (await navigator.credentials.get({
    publicKey: publicKey as never,
  })) as unknown as CredentialLike | null;
  if (!credential) {
    throw new Error('Passkey sign-in was cancelled');
  }
  return postJson('/api/bridge/webauthn/login', serializeCredential(credential));
}

export const loginWithPasskey = signInWithPasskey;

/** Full Passkey registration round trip for the signed-in user. */
export async function registerPasskey(): Promise<Record<string, unknown>> {
  const options = await postJson<Record<string, unknown>>(
    '/api/bridge/webauthn/register-options',
    {}
  );
  const publicKey = decodeWebAuthnOptions(options);
  const credential = (await navigator.credentials.create({
    publicKey: publicKey as never,
  })) as unknown as CredentialLike | null;
  if (!credential) {
    throw new Error('Passkey registration was cancelled');
  }
  return postJson(
    '/api/bridge/webauthn/register',
    serializeCredential(credential)
  );
}

export const addPasskey = registerPasskey;

export function mountLoginGate(): void {
  if (document.getElementById(OVERLAY_ID)) {
    return;
  }

  const overlay = el('div');
  overlay.id = OVERLAY_ID;
  overlay.style.cssText =
    'position:fixed;inset:0;z-index:9999;display:flex;align-items:center;' +
    'justify-content:center;background:rgba(8,10,16,.88);';

  const card = el('div');
  styleCard(card);

  const title = el('h1', 'Daedalus');
  title.style.cssText = 'font-size:20px;margin:0 0 6px;color:#fff;';
  const subtitle = el('p', 'Sign in to continue');
  subtitle.style.cssText = 'margin:0 0 20px;color:#94a3b8;font-size:13px;';

  const form = el('form');
  const username = el('input');
  username.type = 'text';
  username.placeholder = 'Username';
  username.autocomplete = 'username';
  username.required = true;
  styleInput(username);

  const password = el('input');
  password.type = 'password';
  password.placeholder = 'Password';
  password.autocomplete = 'current-password';
  password.required = true;
  styleInput(password);

  const error = el('p');
  error.style.cssText =
    'display:none;margin:0 0 12px;color:#f87171;font-size:13px;min-height:18px;';

  const submit = el('button', 'Sign in');
  submit.type = 'submit';
  styleButton(submit, true);

  form.appendChild(username);
  form.appendChild(password);
  form.appendChild(error);
  form.appendChild(submit);

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    error.style.display = 'none';
    submit.disabled = true;
    const label = submit.textContent;
    submit.textContent = 'Signing in…';

    fetch('/api/bridge/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Daedalus-Request': '1',
      },
      credentials: 'same-origin',
      body: JSON.stringify({
        username: username.value,
        password: password.value,
      }),
    })
      .then(async (response) => {
        if (!response.ok) {
          const body = (await response.json().catch(() => ({}))) as {
            message?: string;
          };
          throw new Error(body.message || 'Sign in failed');
        }
        return response.json().catch(() => ({}));
      })
      .then((data: Record<string, unknown>) => {
        if (window.__BEAN_ENV__) {
          window.__BEAN_ENV__.authenticated = true;
          window.__BEAN_ENV__.username =
            (data.username as string) || username.value;
        }
        overlay.remove();
        window.location.reload();
      })
      .catch((err: Error) => {
        error.textContent = err.message;
        error.style.display = 'block';
      })
      .finally(() => {
        submit.disabled = false;
        submit.textContent = label;
      });
  });

  card.appendChild(title);
  card.appendChild(subtitle);
  card.appendChild(form);

  if (isPasskeyAvailable()) {
    const passkeyButton = el('button', 'Sign in with Passkey');
    passkeyButton.type = 'button';
    passkeyButton.style.cssText =
      'width:100%;padding:10px 12px;margin-top:12px;border-radius:8px;' +
      'border:1px solid #2c3550;background:transparent;color:#e8ecf3;' +
      'font-size:14px;cursor:pointer;';
    passkeyButton.addEventListener('click', () => {
      error.style.display = 'none';
      passkeyButton.disabled = true;
      const label = passkeyButton.textContent;
      passkeyButton.textContent = 'Waiting for passkey…';
      signInWithPasskey()
        .then((data) => {
          if (window.__BEAN_ENV__) {
            window.__BEAN_ENV__.authenticated = true;
            if (typeof data.username === 'string') {
              window.__BEAN_ENV__.username = data.username;
            }
          }
          overlay.remove();
          window.location.reload();
        })
        .catch((err: Error) => {
          error.textContent = err.message;
          error.style.display = 'block';
        })
        .finally(() => {
          passkeyButton.disabled = false;
          passkeyButton.textContent = label;
        });
    });
    card.appendChild(passkeyButton);
  }
  overlay.appendChild(card);
  document.body.appendChild(overlay);
  username.focus();
}

export function showUserBadge(): void {
  if (document.getElementById(BADGE_ID)) {
    return;
  }
  const currentUsername = window.__BEAN_ENV__?.username || 'Signed in';
  const initial = currentUsername.trim().charAt(0).toUpperCase() || 'U';

  const badge = el('div');
  badge.id = BADGE_ID;
  badge.style.cssText =
    'position:fixed;bottom:14px;left:22px;z-index:8999;' +
    'font:13px system-ui,-apple-system,"Segoe UI",sans-serif;';

  const trigger = el('button', initial);
  trigger.type = 'button';
  trigger.title = `Account: ${currentUsername}`;
  trigger.setAttribute('aria-label', `Account menu (${currentUsername})`);
  trigger.setAttribute('aria-expanded', 'false');
  trigger.style.cssText =
    'width:38px;height:38px;border-radius:999px;border:1px solid #354266;' +
    'background:#1a2030;color:#e8ecf3;font-weight:600;font-size:14px;' +
    'cursor:pointer;display:flex;align-items:center;justify-content:center;' +
    'box-shadow:0 4px 14px rgba(0,0,0,.4);';

  const menu = el('div');
  menu.style.cssText =
    'display:none;position:absolute;bottom:48px;left:0;min-width:190px;' +
    'background:#141720;border:1px solid #263049;border-radius:10px;' +
    'padding:10px;color:#e8ecf3;box-shadow:0 10px 30px rgba(0,0,0,.55);' +
    'flex-direction:column;gap:8px;';

  const label = el('div', currentUsername);
  label.style.cssText =
    'font-size:12px;color:#94a3b8;padding:2px 4px 6px;' +
    'border-bottom:1px solid #263049;word-break:break-word;';
  menu.appendChild(label);

  const menuBtnStyle =
    'width:100%;text-align:left;border:1px solid #2c3550;background:#1d2230;' +
    'color:#e8ecf3;border-radius:6px;padding:6px 10px;cursor:pointer;font-size:12px;';

  if (isPasskeyAvailable()) {
    const feedback = el('div');
    feedback.style.cssText =
      'display:none;color:#4ade80;font-size:12px;padding:2px 4px;';
    const addPasskeyButton = el('button', 'Add Passkey');
    addPasskeyButton.type = 'button';
    addPasskeyButton.style.cssText = menuBtnStyle;
    addPasskeyButton.addEventListener('click', () => {
      feedback.style.display = 'none';
      addPasskeyButton.disabled = true;
      registerPasskey()
        .then(() => {
          feedback.textContent = 'Passkey added';
          feedback.style.color = '#4ade80';
          feedback.style.display = 'block';
        })
        .catch((err: Error) => {
          feedback.textContent = err.message;
          feedback.style.color = '#f87171';
          feedback.style.display = 'block';
        })
        .finally(() => {
          addPasskeyButton.disabled = false;
          window.setTimeout(() => {
            feedback.style.display = 'none';
          }, 3000);
        });
    });
    menu.appendChild(addPasskeyButton);
    menu.appendChild(feedback);
  }

  const logout = el('button', 'Log out');
  logout.type = 'button';
  logout.style.cssText = menuBtnStyle;
  logout.addEventListener('click', () => {
    fetch('/api/bridge/logout', {
      method: 'POST',
      headers: { 'X-Daedalus-Request': '1' },
      credentials: 'same-origin',
    }).finally(() => {
      window.location.reload();
    });
  });
  menu.appendChild(logout);

  let open = false;
  const setOpen = (next: boolean) => {
    open = next;
    menu.style.display = open ? 'flex' : 'none';
    trigger.setAttribute('aria-expanded', open ? 'true' : 'false');
  };
  trigger.addEventListener('click', (event) => {
    event.stopPropagation();
    setOpen(!open);
  });
  document.addEventListener('click', (event) => {
    if (open && !badge.contains(event.target as Node)) {
      setOpen(false);
    }
  });

  badge.appendChild(menu);
  badge.appendChild(trigger);
  document.body.appendChild(badge);
}

export function mountIfNeeded(): void {
  const env = window.__BEAN_ENV__;
  if (env?.authRequired && !env?.authenticated) {
    mountLoginGate();
  }
}

window.addEventListener('bean-daedalus-auth-required', mountLoginGate);
window.addEventListener('bean-daedalus-authenticated', showUserBadge);
