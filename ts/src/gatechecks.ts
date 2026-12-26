import type { Caller } from './caller.js';
import { assertOrigin, canonicalOrigin } from './address.js';
import { CrossOriginError, IsisError, UntrustedSourceError } from './errors.js';
import { readHeader } from './http.js';
import type { HeaderSource } from './http.js';
import { parsePrefix, prefixesContain } from './netprefix.js';
import type { IpPrefix } from './netprefix.js';

/** Optional checks a gate applies on top of verifying the assertion. */
export interface GateOptions {
  /**
   * Fixed path removed by a proxy or router, such as /apps/books. Omit the trailing slash.
   * The incoming path / maps to the prefix itself. Relative paths and dot segments
   * visible to the verifier fail with `wrong_htu`. Standard profiles ignore the prefix.
   */
  readonly publicPathPrefix?: string;
  /**
   * Network prefixes (CIDR, for example `10.0.0.0/8`) the request's peer address must lie in.
   * Any other peer, or a missing peer, fails with `UntrustedSourceError`. The peer is passed to
   * `Gate.verify`, `Gate.protect` or `gateMiddleware`. Behind a load balancer the peer is the
   * balancer, so list it as well as the gate. An empty list, an invalid prefix or an IPv4-mapped IPv6
   * prefix is a configuration error: list IPv4 prefixes as IPv4. A peer that is IPv4-mapped or
   * carries an IPv6 zone is compared without the mapping or zone.
   */
  readonly trustedProxies?: readonly string[];
  /**
   * Origins a session caller's `Origin` header may carry, compared after `canonicalOrigin`. Each
   * must be an absolute http(s) origin without path, query or fragment (one trailing slash is
   * allowed), or `null`; anything else is a configuration error. A
   * session caller whose `Origin` header is present and not listed (including `null`) fails with
   * `CrossOriginError`. Callers using a bearer token or a key are not checked. An empty list is
   * a configuration error.
   */
  readonly sessionOrigins?: readonly string[];
}

function publicPathPrefix(prefix: string | undefined): string {
  if (prefix === undefined) return '';
  const valid =
    prefix.startsWith('/') &&
    prefix
      .slice(1)
      .split('/')
      .every(
        (segment) => segment !== '.' && segment !== '..' && /^[A-Za-z0-9._~-]+$/.test(segment),
      );
  if (!valid) throw new IsisError('isis: invalid public path prefix');
  return prefix;
}

/** The gate checks a `GateOptions` turns on. */
export class GateChecks {
  readonly publicPathPrefix: string;
  readonly #proxies: readonly IpPrefix[] | undefined;
  readonly #origins: readonly string[] | undefined;

  constructor(options: GateOptions = {}) {
    this.publicPathPrefix = publicPathPrefix(options.publicPathPrefix);
    this.#proxies = nonEmpty('trustedProxies', options.trustedProxies)?.map(parsePrefix);
    const origins = nonEmpty('sessionOrigins', options.sessionOrigins);
    origins?.forEach(assertOrigin);
    this.#origins = origins?.map(canonicalOrigin);
  }

  /** Throws `UntrustedSourceError` unless the peer is inside a trusted prefix. */
  checkPeer(peer: string | undefined): void {
    if (
      this.#proxies !== undefined &&
      (peer === undefined || !prefixesContain(this.#proxies, peer))
    ) {
      throw new UntrustedSourceError();
    }
  }

  /** Throws `CrossOriginError` for a session caller whose `Origin` header is not allowed. */
  checkOrigin(source: HeaderSource, caller: Caller): void {
    const origin = readHeader(source, 'origin');
    if (
      this.#origins !== undefined &&
      caller.credential === 'session' &&
      origin !== undefined &&
      origin !== '' &&
      !this.#origins.includes(canonicalOrigin(origin))
    ) {
      throw new CrossOriginError();
    }
  }
}

function nonEmpty(
  name: string,
  list: readonly string[] | undefined,
): readonly string[] | undefined {
  if (list !== undefined && list.length === 0) {
    throw new IsisError(`isis: ${name} needs at least one entry`);
  }
  return list;
}
