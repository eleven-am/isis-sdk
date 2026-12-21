import { createServer } from 'node:http';
import { discover } from '@eleven-am/isis-sdk';
import { callerOf, gateMiddleware } from '@eleven-am/isis-sdk/node';

const issuer = await discover(requiredEnv('ISIS_ISSUER'));
const admit = gateMiddleware(issuer.gate(requiredEnv('APP_PUBLIC_ORIGIN')));

createServer((request, response) => {
  admit(request, response, (failure) => {
    const caller = callerOf(request);
    if (failure !== undefined || caller === undefined) {
      response.writeHead(500).end();
      return;
    }
    response.end(`hello ${caller.subject} (${caller.kind})\n`);
  });
}).listen(8080);

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') {
    throw new Error(`${name} is required`);
  }
  return value;
}
