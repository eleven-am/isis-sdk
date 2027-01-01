import type { Caller, Claims } from './caller.js';

interface GateConfirmation {
  readonly issuer: string;
  readonly clientId?: string;
  readonly appId?: string;
  readonly target?: string;
  readonly at?: number;
}

const contexts = new WeakMap<Caller, GateConfirmation>();

/** Attach confirmation metadata to a caller from the verified Isis gate path only. */
export function withGateConfirmation(caller: Caller, claims: Claims): Caller {
  const {
    iss,
    htu,
    confirmation_kind: kind,
    confirmation_app_id: appId,
    passkey_confirmed_at: seconds,
  } = claims;
  if (caller.kind !== 'user' || typeof iss !== 'string') return caller;
  const context =
    kind === 'assistant' && caller.credential === 'oauth' && caller.clientId
      ? { issuer: iss, clientId: caller.clientId }
      : kind === 'session' &&
          caller.credential === 'session' &&
          typeof appId === 'string' &&
          appId &&
          typeof htu === 'string'
        ? { issuer: iss, appId, target: htu }
        : undefined;
  if (context === undefined) return caller;
  const at =
    typeof seconds === 'number' &&
    Number.isSafeInteger(seconds) &&
    seconds > 0 &&
    seconds <= 253402300799
      ? seconds * 1000
      : undefined;
  const verified = at === undefined ? caller : { ...caller, passkeyConfirmedAt: new Date(at) };
  contexts.set(verified, { ...context, at });
  return verified;
}

/** Whether a verified gate confirmation is younger than the duration in milliseconds at now. */
export function confirmedWithin(caller: Caller, durationMs: number, now: Date): boolean {
  const at = contexts.get(caller)?.at;
  if (at === undefined || !Number.isFinite(durationMs) || durationMs <= 0) return false;
  const age = now.getTime() - at;
  return age >= -60_000 && age < durationMs;
}

function form(fields: Record<string, string>): string {
  return new URLSearchParams(fields).toString().replaceAll('%7E', '~').replaceAll('*', '%2A');
}

/** The Isis confirmation page. Assistant callers ignore returnTo. Isis validates browser returns. */
export function confirmURL(caller: Caller, returnTo?: string): string | undefined {
  const context = contexts.get(caller);
  if (context === undefined) return undefined;
  if (context.clientId !== undefined) {
    return (
      context.issuer +
      '/confirm?' +
      form({ return: '/?' + form({ confirm_for_assistant: context.clientId }) })
    );
  }
  const target = context.target === undefined ? null : URL.parse(context.target);
  if (
    target === null ||
    target.username !== '' ||
    target.password !== '' ||
    context.appId === undefined
  )
    return undefined;
  const back =
    returnTo?.startsWith('/') && !returnTo.startsWith('//')
      ? target.origin + returnTo
      : returnTo || target.origin + '/';
  const local = '/?' + form({ confirm_for_app: context.appId, return: back });
  return context.issuer + '/confirm?' + form({ passkey: 'true', return: local });
}
