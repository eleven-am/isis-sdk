import { createServer } from 'node:http';
import type { RequestListener, Server } from 'node:http';
import type { AddressInfo } from 'node:net';

const servers: Server[] = [];

export async function listen(handler: RequestListener): Promise<string> {
  const server = createServer(handler);
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

export function redirectingTo(target: string): Promise<string> {
  return listen((request, response) => {
    response.writeHead(307, { location: `${target}${request.url ?? ''}` });
    response.end();
  });
}

export async function countingSink(): Promise<{ url: string; requests: () => number }> {
  let requests = 0;
  const url = await listen((_request, response) => {
    requests++;
    response.writeHead(200, { 'content-type': 'application/json' });
    response.end('{}');
  });
  return { url, requests: () => requests };
}

export async function closeServers(): Promise<void> {
  await Promise.all(
    servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))),
  );
}
