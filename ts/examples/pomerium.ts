import { createServer } from 'node:http';
import { createIssuer, standardProfile } from '@eleven-am/isis-sdk';
import { callerOf, gateMiddleware } from '@eleven-am/isis-sdk/node';

const routeHost = requiredEnv('POMERIUM_ROUTE_HOST');
const profile = standardProfile({
  algorithms: ['ES256'],
  accessTokenTypes: ['JWT'],
  assertionType: 'JWT',
  assertionHeader: 'X-Pomerium-Jwt-Assertion',
});
const issuer = createIssuer(
  { issuer: routeHost, jwksUri: `https://${routeHost}/.well-known/pomerium/jwks.json` },
  { profile },
);
const admit = gateMiddleware(issuer.gate(routeHost));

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
