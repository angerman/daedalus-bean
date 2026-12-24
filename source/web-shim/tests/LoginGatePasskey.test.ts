import {
  base64UrlDecode,
  base64UrlEncode,
  isPasskeyAvailable,
} from '../auth/LoginGate';

type LoginGateModule = typeof import('../auth/LoginGate');

let gate: LoginGateModule;

/** Independent (test-side) base64url, not shared with the implementation. */
function b64url(bytes: number[]): string {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function buf(bytes: number[]): ArrayBuffer {
  return Uint8Array.from(bytes).buffer as ArrayBuffer;
}

async function flush(): Promise<void> {
  for (let i = 0; i < 10; i += 1) {
    // eslint-disable-next-line no-await-in-loop
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
}

function jsonResponse(body: object, ok = true): Promise<Response> {
  return Promise.resolve({
    ok,
    status: ok ? 200 : 401,
    json: () => Promise.resolve(body),
  } as Response);
}

function findButton(text: string): HTMLButtonElement | undefined {
  return Array.from(document.querySelectorAll('button')).find(
    (button) => button.textContent === text
  ) as HTMLButtonElement | undefined;
}

function setCredentials(value: unknown): void {
  Object.defineProperty(navigator, 'credentials', {
    value,
    configurable: true,
  });
}

function setEnv(env: Record<string, unknown>): void {
  (window as Window & { __BEAN_ENV__?: object }).__BEAN_ENV__ = env;
}

let reloadMock: jest.Mock;

beforeEach(async () => {
  document.body.innerHTML = '';
  reloadMock = jest.fn();
  const { reload: _ignored, ...locationRest } = window.location;
  Object.defineProperty(window, 'location', {
    value: { ...locationRest, reload: reloadMock, hash: '' },
    configurable: true,
    writable: true,
  });
  setEnv({ authRequired: true, authenticated: false, username: undefined });
  jest.resetModules();
  gate = await import('../auth/LoginGate');
});

afterEach(() => {
  jest.restoreAllMocks();
  setCredentials(undefined);
  delete (window as unknown as Record<string, unknown>).PublicKeyCredential;
});

describe('base64url helpers', () => {
  it('encodes without padding using the URL-safe alphabet', () => {
    expect(base64UrlEncode(Uint8Array.from([1, 2, 3]))).toBe('AQID');
    expect(base64UrlEncode(Uint8Array.from([0xfb, 0xff, 0xfe]))).toBe('-__-');
    expect(base64UrlEncode(new Uint8Array(0))).toBe('');
  });

  it('decodes padded and unpadded base64url', () => {
    expect(Array.from(base64UrlDecode('AQID'))).toEqual([1, 2, 3]);
    expect(Array.from(base64UrlDecode('-__-'))).toEqual([0xfb, 0xff, 0xfe]);
    expect(Array.from(base64UrlDecode(b64url([9, 9, 9, 9])))).toEqual([
      9, 9, 9, 9,
    ]);
  });

  it('round-trips arbitrary bytes', () => {
    const bytes = Uint8Array.from({ length: 64 }, (_, i) => (i * 37) & 0xff);
    expect(base64UrlDecode(base64UrlEncode(bytes))).toEqual(bytes);
  });
});

describe('passkey availability', () => {
  it('is false without credentials or PublicKeyCredential', () => {
    setCredentials(undefined);
    expect(isPasskeyAvailable()).toBe(false);
    gate.mountLoginGate();
    expect(findButton('Sign in with Passkey')).toBeUndefined();
  });

  it('honours an explicit server opt-out', () => {
    setEnv({ authRequired: true, authenticated: false, webauthnAvailable: false });
    setCredentials({ get: jest.fn(), create: jest.fn() });
    expect(isPasskeyAvailable()).toBe(false);
    gate.mountLoginGate();
    expect(findButton('Sign in with Passkey')).toBeUndefined();
  });
});

describe('passkey login flow', () => {
  const assertionCredential = {
    id: 'cred-1',
    rawId: buf([7]),
    type: 'public-key',
    response: {
      clientDataJSON: buf([1, 2]),
      authenticatorData: buf([3, 4]),
      signature: buf([5, 6, 7]),
      userHandle: null,
    },
    getClientExtensionResults: () => ({}),
  };

  it('runs login-options -> credentials.get -> login and reloads', async () => {
    const get = jest.fn(async () => assertionCredential);
    setCredentials({ get, create: jest.fn() });
    (window as unknown as Record<string, unknown>).PublicKeyCredential =
      class PublicKeyCredential {};

    global.fetch = jest
      .fn()
      .mockImplementation((url: string) =>
        url.endsWith('/webauthn/login-options')
          ? jsonResponse({
              challenge: b64url([9, 9]),
              rpId: 'bean.local',
              timeout: 60000,
              userVerification: 'preferred',
              allowCredentials: [{ id: b64url([7]), type: 'public-key' }],
            })
          : jsonResponse({ username: 'alice' })
      ) as unknown as typeof fetch;

    gate.mountLoginGate();
    const button = findButton('Sign in with Passkey');
    expect(button).toBeDefined();
    button?.click();
    await flush();

    expect(get).toHaveBeenCalledTimes(1);
    const getArg = get.mock.calls[0][0] as {
      publicKey: {
        challenge: ArrayBuffer;
        allowCredentials: Array<{ id: ArrayBuffer }>;
        rpId: string;
      };
    };
    expect(getArg.publicKey.challenge).toBeInstanceOf(ArrayBuffer);
    expect(Array.from(new Uint8Array(getArg.publicKey.challenge))).toEqual([
      9, 9,
    ]);
    expect(getArg.publicKey.allowCredentials[0].id).toBeInstanceOf(ArrayBuffer);
    expect(
      Array.from(new Uint8Array(getArg.publicKey.allowCredentials[0].id))
    ).toEqual([7]);
    expect(getArg.publicKey.rpId).toBe('bean.local');

    expect(global.fetch).toHaveBeenCalledWith(
      '/api/bridge/webauthn/login-options',
      expect.objectContaining({
        method: 'POST',
        credentials: 'same-origin',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
      })
    );

    const loginCall = (global.fetch as jest.Mock).mock.calls.find(
      (call) => call[0] === '/api/bridge/webauthn/login'
    );
    expect(loginCall).toBeDefined();
    expect(loginCall[1]).toEqual(
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
      })
    );
    const body = JSON.parse(loginCall[1].body) as {
      id: string;
      type: string;
      response: Record<string, string>;
    };
    expect(body.id).toBe('cred-1');
    expect(body.type).toBe('public-key');
    expect(body.response.signature).toBe(b64url([5, 6, 7]));
    expect(body.response.clientDataJSON).toBe(b64url([1, 2]));
    expect(body.response.authenticatorData).toBe(b64url([3, 4]));
    expect(body.response.userHandle).toBeUndefined();

    expect(reloadMock).toHaveBeenCalled();
    expect(
      (window as Window & { __BEAN_ENV__?: { authenticated?: boolean } })
        .__BEAN_ENV__?.authenticated
    ).toBe(true);
  });

  it('shows the server error and does not reload when login fails', async () => {
    setCredentials({
      get: jest.fn(async () => assertionCredential),
      create: jest.fn(),
    });
    global.fetch = jest
      .fn()
      .mockImplementation((url: string) =>
        url.endsWith('/webauthn/login-options')
          ? jsonResponse({ challenge: b64url([9]) })
          : jsonResponse({ message: 'Unknown passkey' }, false)
      ) as unknown as typeof fetch;

    gate.mountLoginGate();
    findButton('Sign in with Passkey')?.click();
    await flush();

    expect(reloadMock).not.toHaveBeenCalled();
    expect(document.body.textContent).toContain('Unknown passkey');
  });
});

describe('passkey registration flow', () => {
  const attestationCredential = {
    id: 'cred-2',
    rawId: buf([8]),
    type: 'public-key',
    response: {
      clientDataJSON: buf([1]),
      attestationObject: buf([2, 3]),
      transports: ['internal'],
    },
    getClientExtensionResults: () => ({}),
  };

  it('runs register-options -> credentials.create -> register with feedback', async () => {
    const create = jest.fn(async () => attestationCredential);
    setCredentials({ get: jest.fn(), create });
    setEnv({ authRequired: true, authenticated: true, username: 'alice' });

    global.fetch = jest
      .fn()
      .mockImplementation((url: string) =>
        url.endsWith('/webauthn/register-options')
          ? jsonResponse({
              challenge: b64url([4, 4]),
              rp: { id: 'bean.local', name: 'Daedalus' },
              user: {
                id: b64url([42]),
                name: 'alice',
                displayName: 'alice',
              },
              pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
              excludeCredentials: [{ id: b64url([8]), type: 'public-key' }],
            })
          : jsonResponse({ ok: true })
      ) as unknown as typeof fetch;

    gate.showUserBadge();
    const button = findButton('Add Passkey');
    expect(button).toBeDefined();
    button?.click();
    await flush();

    expect(create).toHaveBeenCalledTimes(1);
    const createArg = create.mock.calls[0][0] as {
      publicKey: {
        challenge: ArrayBuffer;
        user: { id: ArrayBuffer; name: string };
        excludeCredentials: Array<{ id: ArrayBuffer }>;
      };
    };
    expect(Array.from(new Uint8Array(createArg.publicKey.challenge))).toEqual([
      4, 4,
    ]);
    expect(Array.from(new Uint8Array(createArg.publicKey.user.id))).toEqual([
      42,
    ]);
    expect(createArg.publicKey.user.name).toBe('alice');
    expect(
      Array.from(new Uint8Array(createArg.publicKey.excludeCredentials[0].id))
    ).toEqual([8]);

    expect(global.fetch).toHaveBeenCalledWith(
      '/api/bridge/webauthn/register-options',
      expect.objectContaining({
        method: 'POST',
        headers: expect.objectContaining({ 'X-Daedalus-Request': '1' }),
      })
    );
    const registerCall = (global.fetch as jest.Mock).mock.calls.find(
      (call) => call[0] === '/api/bridge/webauthn/register'
    );
    expect(registerCall).toBeDefined();
    expect(registerCall[1].headers).toEqual(
      expect.objectContaining({ 'X-Daedalus-Request': '1' })
    );
    const body = JSON.parse(registerCall[1].body) as {
      id: string;
      response: Record<string, unknown>;
    };
    expect(body.id).toBe('cred-2');
    expect(body.response.attestationObject).toBe(b64url([2, 3]));
    expect(body.response.clientDataJSON).toBe(b64url([1]));

    expect(document.body.textContent).toContain('Passkey added');
    expect(reloadMock).not.toHaveBeenCalled();
  });

  it('shows inline feedback when registration fails', async () => {
    setCredentials({
      get: jest.fn(),
      create: jest.fn(async () => {
        throw new Error('Passkey cancelled');
      }),
    });
    setEnv({ authRequired: true, authenticated: true, username: 'alice' });
    global.fetch = jest.fn(async () =>
      jsonResponse({ challenge: b64url([1]) })
    ) as unknown as typeof fetch;

    gate.showUserBadge();
    findButton('Add Passkey')?.click();
    await flush();

    expect(document.body.textContent).toContain('Passkey cancelled');
  });

  it('omits the Add Passkey button when WebAuthn is unavailable', () => {
    setCredentials(undefined);
    setEnv({ authRequired: true, authenticated: true, username: 'alice' });
    gate.showUserBadge();
    expect(findButton('Add Passkey')).toBeUndefined();
    expect(findButton('Log out')).toBeDefined();
  });
});
