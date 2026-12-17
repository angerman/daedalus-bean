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
        showUserBadge();
        window.dispatchEvent(new CustomEvent('bean-daedalus-authenticated'));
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
  overlay.appendChild(card);
  document.body.appendChild(overlay);
  username.focus();
}

export function showUserBadge(): void {
  if (document.getElementById(BADGE_ID)) {
    return;
  }
  const currentUsername = window.__BEAN_ENV__?.username || 'Signed in';
  const badge = el('div');
  badge.id = BADGE_ID;
  badge.style.cssText =
    'position:fixed;top:12px;right:12px;z-index:8999;display:flex;' +
    'align-items:center;gap:10px;background:#141720;border:1px solid #263049;' +
    'border-radius:999px;padding:6px 8px 6px 14px;color:#e8ecf3;' +
    'font:13px system-ui,-apple-system,"Segoe UI",sans-serif;';
  const label = el('span', currentUsername);
  const logout = el('button', 'Log out');
  logout.style.cssText =
    'border:1px solid #2c3550;background:transparent;color:#e8ecf3;' +
    'border-radius:999px;padding:4px 10px;cursor:pointer;font-size:12px;';
  logout.addEventListener('click', () => {
    fetch('/api/bridge/logout', {
      method: 'POST',
      headers: { 'X-Daedalus-Request': '1' },
      credentials: 'same-origin',
    }).finally(() => {
      window.location.reload();
    });
  });
  badge.appendChild(label);
  badge.appendChild(logout);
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
