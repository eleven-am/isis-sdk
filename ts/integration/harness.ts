import { request as httpRequest, createServer } from 'node:http';
import type { IncomingHttpHeaders, Server } from 'node:http';
import { Readable } from 'node:stream';
import { inject } from 'vitest';
import { discover } from '@eleven-am/isis-sdk';
import type { Caller, FetchLike, Issuer } from '@eleven-am/isis-sdk';
import { toNodeHandler } from '@eleven-am/isis-sdk/node';
import { Browser } from './stack.js';
import type { World } from './world.js';

const FIXTURE_HOST_SUFFIX = '.sdk.test';
const OBSERVATION_TIMEOUT_MS = 5_000;

export interface Stack {
  readonly world: World;
  readonly itstack: string;
}

export function stackOf(): Stack {
  const world = inject('world');
  const itstack = inject('itstack');
  if (world === undefined || itstack === undefined) {
    throw new Error('the isis stack is not configured; see integration/README.md');
  }
  return { world, itstack };
}

export const stackAvailable = inject('world') !== undefined;

export function scope(world: World, name: string): string {
  const declared = world.scopes[name];
  if (declared === undefined) {
    throw new Error(`the seeded world declares no scope ${name}`);
  }
  return declared;
}

export function envoyFetch(world: World): FetchLike {
  const envoy = new URL(world.origins.envoy);
  return async (input, init) => {
    const target = new URL(input);
    if (!target.hostname.endsWith(FIXTURE_HOST_SUFFIX)) {
      return fetch(input, init);
    }
    const headers = Object.fromEntries(new Headers(init?.headers));
    const body =
      init?.body == null ? undefined : Buffer.from(await new Response(init.body).arrayBuffer());
    return new Promise<Response>((resolve, reject) => {
      const outgoing = httpRequest(
        {
          host: envoy.hostname,
          port: envoy.port,
          path: `${target.pathname}${target.search}`,
          method: init?.method ?? 'GET',
          headers: { ...headers, host: target.host },
        },
        (reply) => {
          const responseHeaders = new Headers();
          for (const [name, value] of Object.entries(reply.headers)) {
            for (const item of Array.isArray(value) ? value : [value]) {
              if (item !== undefined) {
                responseHeaders.append(name, item);
              }
            }
          }
          resolve(
            new Response(Readable.toWeb(reply) as ReadableStream<Uint8Array>, {
              status: reply.statusCode ?? 0,
              headers: responseHeaders,
            }),
          );
        },
      );
      outgoing.on('error', reject);
      init?.signal?.addEventListener('abort', () => {
        outgoing.destroy(new Error('aborted'));
      });
      outgoing.end(body);
    });
  };
}

export function issuerFor(world: World): Promise<Issuer> {
  return discover(world.origins.issuer, {
    fetch: envoyFetch(world),
    allowInsecureRequests: true,
    timeoutMs: 20_000,
  });
}

export async function openBrowser(stack: Stack): Promise<Browser> {
  return Browser.open(stack.itstack);
}

export interface Reply {
  readonly status: number;
  readonly headers: IncomingHttpHeaders;
  readonly body: string;
}

export async function expectStatus(reply: Reply | Response, want: number): Promise<void> {
  const received = reply instanceof Response;
  if (reply.status === want) {
    if (received) await reply.body?.cancel();
    return;
  }
  const body = received ? await reply.text() : reply.body;
  throw new Error(
    `status ${reply.status}, want ${want}, body ${JSON.stringify(body.slice(0, 4096))}`,
  );
}

export function send(url: string, headers: Record<string, string>): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const outgoing = httpRequest(url, { method: 'GET', headers }, (reply) => {
      const chunks: Buffer[] = [];
      reply.on('data', (chunk: Buffer) => chunks.push(chunk));
      reply.on('end', () => {
        resolve({
          status: reply.statusCode ?? 0,
          headers: reply.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    outgoing.on('error', reject);
    outgoing.end();
  });
}

export function sendThroughEnvoy(
  world: World,
  host: string,
  path: string,
  headers: Record<string, string> = {},
): Promise<Reply> {
  return send(`${world.origins.envoy}${path}`, { host, ...headers });
}

export interface Observed {
  readonly caller: Caller;
  readonly path: string;
}

export class Upstream {
  readonly #server: Server;
  readonly #observed: Observed[] = [];
  readonly #waiting: ((observed: Observed) => void)[] = [];

  private constructor(server: Server) {
    this.#server = server;
  }

  static async start(world: World, issuer: Issuer): Promise<Upstream> {
    const gates = new Map(
      [world.applications.plain.host, world.applications.vault.host].map((host) => [
        host,
        issuer.gate(`https://${host}`),
      ]),
    );
    const upstream = new Upstream(
      createServer((request, response) => {
        const handle = toNodeHandler(async (webRequest) => {
          const gate = gates.get(new URL(webRequest.url).host);
          if (gate === undefined) {
            return new Response('unknown host', { status: 421 });
          }
          return gate.protect((admitted, caller) => {
            upstream.#record({ caller, path: new URL(admitted.url).pathname });
            return new Response(null, { status: 200 });
          })(webRequest);
        });
        handle(request, response);
      }),
    );
    const [host, port] = world.origins.upstream_address.split(':') as [string, string];
    await listen(upstream.#server, Number(port), host);
    return upstream;
  }

  count(): number {
    return this.#observed.length;
  }

  next(): Promise<Observed> {
    const ready = this.#observed.shift();
    if (ready !== undefined) {
      return Promise.resolve(ready);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error('the upstream saw no request'));
      }, OBSERVATION_TIMEOUT_MS);
      this.#waiting.push((observed) => {
        clearTimeout(timer);
        resolve(observed);
      });
    });
  }

  close(): Promise<void> {
    return closeServer(this.#server);
  }

  #record(observed: Observed): void {
    const waiter = this.#waiting.shift();
    if (waiter === undefined) {
      this.#observed.push(observed);
    } else {
      waiter(observed);
    }
  }
}

export function listen(server: Server, port: number, host: string): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      server.off('error', reject);
      resolve();
    });
  });
}

export function closeServer(server: Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => {
      resolve();
    });
    server.closeAllConnections();
  });
}

export function callbackRequest(url: string, started: Headers): Request {
  const cookie = started
    .getSetCookie()
    .map((setCookie) => setCookie.split(';', 1)[0])
    .join('; ');
  return new Request(url, { headers: { cookie } });
}
