import { IsisError } from './errors.js';

type Family = 4 | 6;

interface IpAddress {
  readonly family: Family;
  readonly value: bigint;
}

/** A network prefix such as `10.0.0.0/8` or `fd00::/8`. */
export interface IpPrefix {
  readonly family: Family;
  readonly network: bigint;
  readonly bits: number;
}

const WIDTH: Readonly<Record<Family, number>> = { 4: 32, 6: 128 };
const DECIMAL = /^(0|[1-9]\d{0,2})$/;
const IPV4_MAPPED_PREFIX = 0xffffn;

/** Parses CIDR notation; throws an `IsisError` for anything that is not a valid prefix. */
export function parsePrefix(text: string): IpPrefix {
  const slash = text.indexOf('/');
  const address = slash < 0 || text.includes('%') ? undefined : parseIp(text.slice(0, slash));
  const length = slash < 0 ? '' : text.slice(slash + 1);
  if (
    address === undefined ||
    isIPv4Mapped(address) ||
    !DECIMAL.test(length) ||
    Number(length) > WIDTH[address.family]
  ) {
    throw new IsisError(`isis: "${text}" is not a network prefix such as 10.0.0.0/8`);
  }
  const bits = Number(length);
  return { family: address.family, network: masked(address, bits), bits };
}

/**
 * Reports whether the peer address lies inside any prefix. The peer may carry a port
 * (`10.0.0.1:80`, `[fd00::1]:80`); an IPv4-mapped IPv6 address is read as its IPv4 form. An
 * unparseable peer is in no prefix.
 */
export function prefixesContain(prefixes: readonly IpPrefix[], peer: string): boolean {
  const address = parsePeer(peer);
  return (
    address !== undefined &&
    prefixes.some(
      (prefix) =>
        prefix.family === address.family && masked(address, prefix.bits) === prefix.network,
    )
  );
}

function masked(address: IpAddress, bits: number): bigint {
  const host = BigInt(WIDTH[address.family] - bits);
  return (address.value >> host) << host;
}

function parsePeer(peer: string): IpAddress | undefined {
  const address = parseIp(withoutPort(peer));
  if (address !== undefined && isIPv4Mapped(address)) {
    return { family: 4, value: address.value & 0xffffffffn };
  }
  return address;
}

function isIPv4Mapped(address: IpAddress): boolean {
  return address.family === 6 && address.value >> 32n === IPV4_MAPPED_PREFIX;
}

function withoutPort(peer: string): string {
  if (peer.startsWith('[')) {
    const end = peer.indexOf(']');
    return end < 0 || !/^:\d+$/.test(peer.slice(end + 1)) ? peer : peer.slice(1, end);
  }
  const colon = peer.indexOf(':');
  return colon >= 0 && colon === peer.lastIndexOf(':') ? peer.slice(0, colon) : peer;
}

function parseIp(text: string): IpAddress | undefined {
  const zone = text.indexOf('%');
  const bare = zone < 0 ? text : text.slice(0, zone);
  if (bare.includes(':')) {
    const value = parseIPv6(bare);
    return value === undefined ? undefined : { family: 6, value };
  }
  const value = parseIPv4(bare);
  return value === undefined ? undefined : { family: 4, value };
}

function parseIPv4(text: string): bigint | undefined {
  const octets = text.split('.');
  if (octets.length !== 4 || !octets.every((octet) => DECIMAL.test(octet) && Number(octet) < 256)) {
    return undefined;
  }
  return octets.reduce((value, octet) => (value << 8n) | BigInt(octet), 0n);
}

function parseIPv6(text: string): bigint | undefined {
  const halves = text.split('::');
  if (halves.length > 2) {
    return undefined;
  }
  const head = groupsOf(halves[0] ?? '', halves.length === 1);
  const tail = groupsOf(halves[1] ?? '', true);
  if (head === undefined || tail === undefined) {
    return undefined;
  }
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) {
    return undefined;
  }
  return [...head, ...Array<bigint>(halves.length === 1 ? 0 : missing).fill(0n), ...tail].reduce(
    (value, group) => (value << 16n) | group,
    0n,
  );
}

function groupsOf(text: string, mayEndInIPv4: boolean): bigint[] | undefined {
  if (text === '') {
    return [];
  }
  const parts = text.split(':');
  const last = parts[parts.length - 1] ?? '';
  if (last.includes('.') && !mayEndInIPv4) {
    return undefined;
  }
  const groups: bigint[] = [];
  for (const part of last.includes('.') ? parts.slice(0, -1) : parts) {
    if (!/^[0-9a-f]{1,4}$/i.test(part)) {
      return undefined;
    }
    groups.push(BigInt(`0x${part}`));
  }
  if (last.includes('.')) {
    const embedded = parseIPv4(last);
    if (embedded === undefined) {
      return undefined;
    }
    groups.push(embedded >> 16n, embedded & 0xffffn);
  }
  return groups;
}
