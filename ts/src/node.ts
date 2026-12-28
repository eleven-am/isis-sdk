import type { IncomingMessage, ServerResponse } from 'node:http';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { Caller } from './caller.js';
import { admit } from './admission.js';
import type { Admitting, Authorize } from './admission.js';
import type { Gate } from './gate.js';
import { varyOnCredentials } from './http.js';
import type { Refusal, ResourceRequest } from './http.js';
import type { Requirement, Resource } from './resource.js';

export type NodeMiddleware = (
  request: IncomingMessage,
  response: ServerResponse,
  next: (failure?: unknown) => void,
) => void;

export type WebHandler = (request: Request) => Response | Promise<Response>;
export type NodeHandler = (request: IncomingMessage, response: ServerResponse) => void;

export interface NodeHandlerOptions {
  readonly origin?: string;
}

const callers = new WeakMap<IncomingMessage, Caller>();

export function callerOf(request: IncomingMessage): Caller | undefined {
  return callers.get(request);
}

export function gateMiddleware(gate: Gate): NodeMiddleware {
  return middleware(
    gate.admitting(resourceRequest, (request) => request.socket.remoteAddress),
    (request) => request,
  );
}

/**
 * `gateMiddleware` for a path where signing in is optional (see `Gate.verifyOptional`). An
 * anonymous request reaches `next` with no caller, so `callerOf` returns `undefined`. Every
 * response, refusals included, carries `Vary: Cookie, Authorization`, merged at `writeHead` with
 * any `Vary` the application sets.
 */
export function optionalGateMiddleware(gate: Gate): NodeMiddleware {
  const admit = middleware(
    gate.admittingOptional(resourceRequest, (request) => request.socket.remoteAddress),
    (request) => request,
  );
  return (request, response, next) => {
    varyOnWriteHead(response);
    admit(request, response, next);
  };
}

export function resourceMiddleware(
  resource: Resource,
  ...requirements: Requirement[]
): NodeMiddleware {
  return middleware(resource, resourceRequest, (caller, request) =>
    resource.authorize(caller, requirements, request),
  );
}

function resourceRequest(request: IncomingMessage): ResourceRequest {
  return { headers: request.headers, method: request.method ?? 'GET', url: request.url ?? '/' };
}

export function toNodeHandler(handler: WebHandler, options: NodeHandlerOptions = {}): NodeHandler {
  return (request, response) => {
    void serve(handler, options, request, response).catch((failure: unknown) => {
      response.destroy(failure instanceof Error ? failure : new Error(String(failure)));
    });
  };
}

function middleware<Source, Verified extends Caller | undefined>(
  subject: Admitting<Source, Verified>,
  sourceOf: (request: IncomingMessage) => Source,
  authorize?: Authorize<Source, Verified>,
): NodeMiddleware {
  return (request, response, next) => {
    void admitNode(subject, sourceOf(request), authorize, request, response).then(
      (admitted) => {
        if (admitted) {
          next();
        }
      },
      (failure: unknown) => {
        next(failure);
      },
    );
  };
}

async function admitNode<Source, Verified extends Caller | undefined>(
  subject: Admitting<Source, Verified>,
  source: Source,
  authorize: Authorize<Source, Verified> | undefined,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<boolean> {
  const admission = await admit(subject, source, authorize);
  if ('refusal' in admission) {
    writeRefusal(response, admission.refusal);
    return false;
  }
  if (admission.caller !== undefined) {
    callers.set(request, admission.caller);
  }
  return true;
}

/**
 * Makes the response list the credential headers in `Vary` when its header is written, whether the
 * application used `setHeader` or passed `Vary` to `writeHead`, and for a response it never wrote.
 * As in Node, a `Vary` passed to `writeHead` wins over the one from `setHeader`; the credential
 * names are merged into whichever wins.
 */
function varyOnWriteHead(response: ServerResponse): void {
  const writeHead = response.writeHead.bind(response) as unknown as (
    ...args: unknown[]
  ) => ServerResponse;
  response.writeHead = (status: number, ...rest: unknown[]) => {
    const { listed, kept } = takeVary(rest.at(-1));
    const winner = listed.length > 0 ? listed : [String(response.getHeader('vary') ?? '')];
    response.setHeader('vary', varyOnCredentials(winner));
    return writeHead(status, ...(kept === rest.at(-1) ? rest : [...rest.slice(0, -1), kept]));
  };
}

/**
 * The `Vary` lines of a `writeHead` headers argument (an object, a flat name, value array, or an
 * array of [name, value] pairs), and the rest of it. An undefined `Vary` value, and a flat array of
 * odd length, stay in the rest exactly as given, so Node rejects them as it would without the gate;
 * any other value, null included, is listed as its string form.
 */
function takeVary(headers: unknown): { listed: string[]; kept: unknown } {
  const listed: string[] = [];
  const isVary = (name: unknown) => String(name).toLowerCase() === 'vary';
  const isListable = (value: unknown): value is string | number | string[] | null =>
    value !== undefined;
  if (Array.isArray(headers)) {
    const pairs = namesAndValues(headers as unknown[]);
    if (pairs.length % 2 !== 0) {
      return { listed, kept: headers };
    }
    const kept: unknown[] = [];
    for (let at = 0; at < pairs.length; at += 2) {
      if (isVary(pairs[at]) && isListable(pairs[at + 1])) {
        listed.push(String(pairs[at + 1]));
      } else {
        kept.push(pairs[at], pairs[at + 1]);
      }
    }
    return { listed, kept };
  }
  if (typeof headers === 'object' && headers !== null) {
    const kept: Record<string, unknown> = {};
    for (const [name, value] of Object.entries(headers)) {
      if (isVary(name) && isListable(value)) {
        listed.push(String(value));
      } else {
        kept[name] = value;
      }
    }
    return { listed, kept };
  }
  return { listed, kept: headers };
}

/**
 * The flat name, value list of a `writeHead` array. Node accepts it flat or as `[name, value]`
 * pairs, but rejects pairs once the response has headers, which the gate always gives it, so
 * pairs are flattened.
 */
function namesAndValues(headers: unknown[]): unknown[] {
  return Array.isArray(headers[0])
    ? headers.flatMap((pair) => [(pair as unknown[])[0], (pair as unknown[])[1]])
    : headers;
}

function writeRefusal(response: ServerResponse, refusal: Refusal): void {
  response.writeHead(refusal.status, refusal.headers).end(refusal.body);
}

async function serve(
  handler: WebHandler,
  options: NodeHandlerOptions,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<void> {
  const result = await handler(webRequest(request, options));
  response.statusCode = result.status;
  for (const [name, value] of result.headers) {
    if (name !== 'set-cookie') {
      response.setHeader(name, value);
    }
  }
  const cookies = result.headers.getSetCookie();
  if (cookies.length > 0) {
    response.setHeader('set-cookie', cookies);
  }
  if (result.body === null || request.method === 'HEAD') {
    response.end();
    return;
  }
  await pipeline(Readable.fromWeb(result.body), response);
}

function webRequest(request: IncomingMessage, options: NodeHandlerOptions): Request {
  const method = request.method ?? 'GET';
  const init: RequestInit & { duplex?: 'half' } = { method, headers: webHeaders(request) };
  if (method !== 'GET' && method !== 'HEAD') {
    init.body = Readable.toWeb(request);
    init.duplex = 'half';
  }
  return new Request(new URL(request.url ?? '/', requestOrigin(request, options)), init);
}

function requestOrigin(request: IncomingMessage, options: NodeHandlerOptions): string {
  if (options.origin !== undefined) {
    return options.origin;
  }
  const scheme = 'encrypted' in request.socket && request.socket.encrypted ? 'https' : 'http';
  return `${scheme}://${request.headers.host ?? 'localhost'}`;
}

function webHeaders(request: IncomingMessage): Headers {
  const headers = new Headers();
  for (const [name, value] of Object.entries(request.headers)) {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item !== undefined) {
        headers.append(name, item);
      }
    }
  }
  return headers;
}
