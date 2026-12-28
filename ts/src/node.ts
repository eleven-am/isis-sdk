import type { IncomingMessage, ServerResponse } from 'node:http';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { Caller } from './caller.js';
import { admit } from './admission.js';
import type { Admitting, Authorize } from './admission.js';
import type { Gate } from './gate.js';
import { IsisError } from './errors.js';
import { VARY_ON_CREDENTIALS } from './http.js';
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
 * response carries `Vary: Cookie, Authorization`.
 */
export function optionalGateMiddleware(gate: Gate): NodeMiddleware {
  return (request, response, next) => {
    response.appendHeader('vary', VARY_ON_CREDENTIALS);
    gate.verifyOptional(resourceRequest(request), request.socket.remoteAddress).then(
      (caller) => {
        if (caller !== undefined) {
          callers.set(request, caller);
        }
        next();
      },
      (failure: unknown) => {
        if (failure instanceof IsisError) {
          writeRefusal(response, gate.refusal(failure));
          return;
        }
        next(failure);
      },
    );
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

function middleware<Source>(
  subject: Admitting<Source>,
  sourceOf: (request: IncomingMessage) => Source,
  authorize?: Authorize<Source>,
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

async function admitNode<Source>(
  subject: Admitting<Source>,
  source: Source,
  authorize: Authorize<Source> | undefined,
  request: IncomingMessage,
  response: ServerResponse,
): Promise<boolean> {
  const admission = await admit(subject, source, authorize);
  if ('refusal' in admission) {
    writeRefusal(response, admission.refusal);
    return false;
  }
  callers.set(request, admission.caller);
  return true;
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
