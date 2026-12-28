import type { Caller } from './caller.js';
import { IsisError } from './errors.js';
import { refusalResponse } from './http.js';
import type { Refusal } from './http.js';

/**
 * What admits a request: verifies it into `Verified` (a caller, or one that may be absent) or
 * refuses it.
 */
export interface Admitting<Source, Verified = Caller> {
  verify(source: Source): Promise<Verified>;
  refusal(failure: unknown, source: Source): Refusal;
}

/** Serves a request that was admitted, with the caller it was admitted as. */
export type CallerHandler = (request: Request, caller: Caller) => Response | Promise<Response>;

/**
 * Decides whether a verified caller may proceed: returns a `Refusal` to turn the request away, or
 * `undefined` to let it through. It runs only after `verify` succeeded and must not throw for a
 * refusal.
 */
export type Authorize<Source, Verified = Caller> = (
  caller: Verified,
  source: Source,
) => Refusal | undefined;

/** The outcome of `admit`: the verified caller to proceed with, or the refusal to answer with. */
export type Admission<Verified = Caller> =
  { readonly caller: Verified } | { readonly refusal: Refusal };

/**
 * Verifies `source` with `subject` and then `authorize`. An `IsisError` from verification becomes
 * the subject's refusal; any other error propagates. Returns the caller or the refusal, never both.
 */
export async function admit<Source, Verified = Caller>(
  subject: Admitting<Source, Verified>,
  source: Source,
  authorize?: Authorize<Source, Verified>,
): Promise<Admission<Verified>> {
  let caller: Verified;
  try {
    caller = await subject.verify(source);
  } catch (failure) {
    if (failure instanceof IsisError) {
      return { refusal: subject.refusal(failure, source) };
    }
    throw failure;
  }
  const refusal = authorize?.(caller, source);
  return refusal === undefined ? { caller } : { refusal };
}

/**
 * Wraps `handler` so it runs only for a request `admit` lets through, with the verified caller; a
 * refused request is answered with its refusal response and never reaches `handler`.
 */
export function protectRequests<Verified = Caller>(
  subject: Admitting<Request, Verified>,
  handler: (request: Request, caller: Verified) => Response | Promise<Response>,
  authorize?: Authorize<Request, Verified>,
): (request: Request) => Promise<Response> {
  return async (request) => {
    const admission = await admit(subject, request, authorize);
    if ('refusal' in admission) {
      return refusalResponse(admission.refusal);
    }
    return handler(request, admission.caller);
  };
}
