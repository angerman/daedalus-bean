export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export type LogEntry = {
  level: LogLevel;
  message: string;
  meta?: unknown;
  timestamp: number;
};

const MAX_ENTRIES = 500;

const REDACTED_FIELDS = new Set([
  'passphrase',
  'old_passphrase',
  'new_passphrase',
  'mnemonic_sentence',
]);

const REDACTED = '[REDACTED]';

function redact(value: unknown): unknown {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redact(item));
  }
  const source = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  Object.keys(source).forEach((key) => {
    out[key] = REDACTED_FIELDS.has(key.toLowerCase())
      ? REDACTED
      : redact(source[key]);
  });
  return out;
}

const buffer: LogEntry[] = [];

function log(level: LogLevel, args: unknown[]): void {
  const message = args
    .map((arg) => (typeof arg === 'string' ? arg : JSON.stringify(arg)))
    .join(' ');
  const meta = args.find((arg) => typeof arg === 'object' && arg !== null);
  const entry: LogEntry = {
    level,
    message,
    meta: meta !== undefined ? redact(meta) : undefined,
    timestamp: Date.now(),
  };
  buffer.push(entry);
  if (buffer.length > MAX_ENTRIES) {
    buffer.splice(0, buffer.length - MAX_ENTRIES);
  }
  const consoleFn =
    level === 'error'
      ? console.error
      : level === 'warn'
      ? console.warn
      : console.log;
  consoleFn.call(console, `[daedalus:${level}]`, message, entry.meta ?? '');
}

export class BrowserLogger {
  debug(...args: unknown[]): void {
    log('debug', args);
  }

  info(...args: unknown[]): void {
    log('info', args);
  }

  warn(...args: unknown[]): void {
    log('warn', args);
  }

  error(...args: unknown[]): void {
    log('error', args);
  }

  getEntries(): LogEntry[] {
    return buffer.slice();
  }

  clear(): void {
    buffer.length = 0;
  }
}

const logger = new BrowserLogger();

export const getLogEntries = (): LogEntry[] => logger.getEntries();
export const clearLogEntries = (): void => logger.clear();

export default logger;
