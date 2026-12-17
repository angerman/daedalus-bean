import type { StoreMessage } from '../../common/types/electron-store.types';

const NAMESPACE = 'daedalus.v11.';

/**
 * Browser-backed replacement for electron-store's main-process Store layer.
 * Only non-secret UI preferences are persisted; wallet passphrases and
 * mnemonics must never pass through here.
 */
const SENSITIVE_KEYS = ['passphrase', 'mnemonic'];

function namespaced(key: string): string {
  return `${NAMESPACE}${key}`;
}

function safeParse(raw: string | null): unknown {
  if (raw === null) {
    return undefined;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function safeStringify(value: unknown): string | null {
  try {
    return JSON.stringify(value);
  } catch {
    return null;
  }
}

export function handleStoreMessage(message: StoreMessage): unknown {
  const { type, key, data } = message;

  switch (type) {
    case 'get': {
      const raw = localStorage.getItem(namespaced(key));
      return safeParse(raw);
    }
    case 'set': {
      if (key.toLowerCase().includes(SENSITIVE_KEYS[0])) {
        return undefined;
      }
      const serialized = safeStringify(data);
      if (serialized !== null) {
        localStorage.setItem(namespaced(key), serialized);
      }
      return undefined;
    }
    case 'delete': {
      localStorage.removeItem(namespaced(key));
      return undefined;
    }
    case 'reset': {
      Object.keys(localStorage)
        .filter((storedKey) => storedKey.startsWith(NAMESPACE))
        .forEach((storedKey) => localStorage.removeItem(storedKey));
      return undefined;
    }
    default:
      return undefined;
  }
}

export const browserStorage = {
  handle: handleStoreMessage,
};
