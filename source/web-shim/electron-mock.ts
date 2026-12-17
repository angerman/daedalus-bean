/**
 * Minimal browser stub for residual `electron` imports left after the
 * NormalModuleReplacementPlugin interception. Nothing here may reach native
 * modules: every method is a benign browser-safe no-op.
 */

type IpcListener = (...args: Array<unknown>) => void;

const listeners = new Map<string, Set<IpcListener>>();

function addListener(channel: string, listener: IpcListener): void {
  const set = listeners.get(channel) || new Set();
  set.add(listener);
  listeners.set(channel, set);
}

function removeListener(channel: string, listener: IpcListener): void {
  listeners.get(channel)?.delete(listener);
}

export const ipcRenderer = {
  send(channel: string, ...args: Array<unknown>): void {
    const set = listeners.get(channel);
    if (!set) {
      return;
    }
    set.forEach((listener) => listener(...args));
  },

  on(channel: string, listener: IpcListener): void {
    addListener(channel, listener);
  },

  once(channel: string, listener: IpcListener): void {
    const wrapped = (...args: Array<unknown>): void => {
      removeListener(channel, wrapped);
      listener(...args);
    };
    addListener(channel, wrapped);
  },

  removeListener(channel: string, listener: IpcListener): void {
    removeListener(channel, listener);
  },

  removeAllListeners(channel?: string): void {
    if (channel) {
      listeners.delete(channel);
    } else {
      listeners.clear();
    }
  },

  async invoke(): Promise<never> {
    throw new Error('ipcRenderer.invoke is not supported in the browser');
  },
};

const ALLOWED_URL_PATTERN = /^https?:\/\//i;

export const shell = {
  async openExternal(url: string): Promise<void> {
    if (!ALLOWED_URL_PATTERN.test(url)) {
      return;
    }
    const opened = window.open(url, '_blank', 'noopener,noreferrer');
    if (!opened) {
      window.location.href = url;
    }
  },

  // Browser has no notion of revealing files in a desktop explorer.
  showItemInFolder(): void {},
};

export const clipboard = {
  async readText(): Promise<string> {
    if (navigator.clipboard?.readText) {
      return navigator.clipboard.readText();
    }
    return '';
  },

  async writeText(text: string): Promise<void> {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const textarea = document.createElement('textarea');
    textarea.value = text;
    document.body.appendChild(textarea);
    textarea.select();
    document.execCommand('copy');
    document.body.removeChild(textarea);
  },
};

export const webFrame = {
  setVisualRepresentationMode(): void {},
};

export const remote = {};

export default {
  ipcRenderer,
  shell,
  clipboard,
  webFrame,
  remote,
};
