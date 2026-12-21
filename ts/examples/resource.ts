import { createServer } from 'node:http';
import { clientSecret, discover, requireScope } from '@eleven-am/isis-sdk';
import { callerOf, resourceMiddleware } from '@eleven-am/isis-sdk/node';

const issuer = await discover(requiredEnv('ISIS_ISSUER'));
const resource = issuer.resource({
  uri: requiredEnv('RESOURCE_URI'),
  introspection: {
    clientId: requiredEnv('INTROSPECTION_CLIENT_ID'),
    auth: clientSecret(requiredEnv('INTROSPECTION_CLIENT_SECRET')),
  },
});
const admit = resourceMiddleware(resource, requireScope('read'));

createServer((request, response) => {
  admit(request, response, (failure) => {
    const caller = callerOf(request);
    if (failure !== undefined || caller === undefined) {
      response.writeHead(500).end();
      return;
    }
    response.end(`things for ${caller.subject}\n`);
  });
}).listen(8080);

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') {
    throw new Error(`${name} is required`);
  }
  return value;
}
