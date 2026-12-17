import JSONBigInt from 'json-bigint';

export type RequestOptions = {
  hostname: string;
  method: string;
  path: string;
  port: number;
  ca: Uint8Array;
  cert: Uint8Array;
  key: Uint8Array;
  headers?: {
    'Content-Type': string;
    'Content-Length': number;
  };
};

type TypedRequestOptions = {
  returnMeta?: boolean;
  isOctetStreamRequest?: boolean;
  isOctetStreamResponse?: boolean;
};

const AUTH_REQUIRED_EVENT = 'bean-daedalus-auth-required';

function getContentLength(content: string): number {
  return new TextEncoder().encode(content).length;
}

function hexToBytes(hex: string): Uint8Array {
  const cleaned = String(hex).replace(/\s+/g, '');
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = parseInt(cleaned.substr(i * 2, 2), 16) || 0;
  }
  return bytes;
}

function buildUrl(path: string, queryParams?: Record<string, unknown>): string {
  let url = path;
  if (queryParams && Object.keys(queryParams).length > 0) {
    const qs = new URLSearchParams();
    Object.entries(queryParams).forEach(([key, value]) => {
      if (value !== undefined && value !== null) {
        qs.append(key, String(value));
      }
    });
    url += `?${qs.toString()}`;
  }
  return url;
}

function typedRequest<Response>(
  httpOptions: RequestOptions,
  queryParams?: Record<string, unknown>,
  rawBodyParams?: unknown,
  requestOptions?: TypedRequestOptions
): Promise<Response> {
  const beanEnv = (window as Window & {
    __BEAN_ENV__?: { authRequired?: boolean; authenticated?: boolean };
  }).__BEAN_ENV__;
  if (beanEnv?.authRequired && !beanEnv?.authenticated) {
    window.dispatchEvent(new CustomEvent(AUTH_REQUIRED_EVENT));
    return new Promise<Response>(() => {});
  }

  const { isOctetStreamRequest, isOctetStreamResponse } =
    requestOptions || {};

  let body: string | Uint8Array | undefined;
  const headers: Record<string, string> = {
    'X-Daedalus-Request': '1',
  };

  if (rawBodyParams !== undefined && rawBodyParams !== null) {
    if (isOctetStreamRequest) {
      body =
        typeof rawBodyParams === 'string'
          ? hexToBytes(rawBodyParams)
          : (rawBodyParams as Uint8Array);
      headers['Content-Type'] = 'application/octet-stream';
    } else {
      body = JSONBigInt.stringify(rawBodyParams);
      headers['Content-Type'] = 'application/json; charset=utf-8';
    }
  }
  headers.Accept = isOctetStreamResponse
    ? 'application/octet-stream'
    : 'application/json; charset=utf-8';

  const url = buildUrl(httpOptions.path, queryParams);

  return fetch(url, {
    method: httpOptions.method || 'GET',
    headers,
    body,
    credentials: 'same-origin',
  })
    .then(async (response) => {
      if (response.status === 401) {
        window.dispatchEvent(new CustomEvent(AUTH_REQUIRED_EVENT));
      }

      const isSuccess =
        response.status >= 200 && response.status <= 206;

      if (isSuccess) {
        if (isOctetStreamResponse) {
          const buffer = await response.arrayBuffer();
          return Buffer.from(new Uint8Array(buffer)) as unknown as Response;
        }
        const text = await response.text();
        if (!text) {
          return JSONBigInt.parse(
            `{"status": ${response.status}, "data": "statusCode: ${response.status} -- statusMessage: ${response.statusText}"}`
          );
        }
        return JSONBigInt.parse(text);
      }

      const errorText = await response.text();
      if (errorText) {
        let parsed: unknown;
        try {
          parsed = JSONBigInt.parse(errorText);
        } catch (parseError) {
          const err: Error & { statusCode?: number; parseError?: string } =
            new Error(
              `Failed to parse API response (${response.status}): ${String(
                (parseError as Error).message
              )} — raw body: ${errorText}`
            );
          err.statusCode = response.status;
          err.parseError = (parseError as Error).message;
          throw err;
        }
        const body = parsed as { code?: string; message?: string };
        if (body && body.code && body.message) {
          throw body;
        }
        const err: Error & {
          statusCode?: number;
          responseBody?: unknown;
        } = new Error(
          `Unknown API response (${response.status}): ${errorText}`
        );
        err.statusCode = response.status;
        err.responseBody = parsed;
        throw err;
      }

      const emptyErr: Error & { statusCode?: number } = new Error(
        `Unknown API response (${response.status}): empty body`
      );
      emptyErr.statusCode = response.status;
      throw emptyErr;
    });
}

export const request = typedRequest;
