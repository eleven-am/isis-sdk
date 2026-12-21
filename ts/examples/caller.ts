import { clientSecret, discover } from '@eleven-am/isis-sdk';

const issuer = await discover(requiredEnv('ISIS_ISSUER'));
const service = issuer.service({
  clientId: requiredEnv('SERVICE_CLIENT_ID'),
  auth: clientSecret(requiredEnv('SERVICE_CLIENT_SECRET')),
});
const resourceUri = requiredEnv('RESOURCE_URI');

const reply = await service.fetch(resourceUri, 'read')(`${resourceUri}/things`);
console.log(`${reply.status} ${await reply.text()}`);

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === '') {
    throw new Error(`${name} is required`);
  }
  return value;
}
