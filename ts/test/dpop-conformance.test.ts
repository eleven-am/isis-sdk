import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import { DPoPVerifier } from '../src/dpop.js';
import { DPoPProofError } from '../src/index.js';
import { clockedReplayStore, ReplayCache } from '../src/replay.js';
import { decodeVectors } from './vectors.js';

interface ProofVector {
  readonly name: string;
  readonly proof: string;
  readonly verify: {
    readonly method: string;
    readonly url: string;
    readonly access_token: string;
    readonly jkt: string;
    readonly at: string;
  };
  readonly presentations: number;
  readonly failure: string;
}

const PROOF_VECTORS = join(import.meta.dirname, '..', '..', 'spec', 'dpop', 'v1', 'proofs.json');

describe('DPoP proof vectors', () => {
  for (const entry of decodeVectors<ProofVector>(readFileSync(PROOF_VECTORS, 'utf8'))) {
    test(entry.name, async () => {
      const now = () => new Date(entry.verify.at);
      const verifier = new DPoPVerifier(now, clockedReplayStore(new ReplayCache(), now));
      const present = () =>
        verifier.verify({
          proof: entry.proof,
          method: entry.verify.method,
          url: entry.verify.url,
          accessToken: entry.verify.access_token,
          thumbprint: entry.verify.jkt,
        });
      for (let index = 1; index < entry.presentations; index++) {
        await present();
      }
      if (entry.failure === '') {
        await expect(present()).resolves.toBeUndefined();
      } else {
        const failure = await present().then(
          () => undefined,
          (error: unknown) => error,
        );
        expect(failure).toBeInstanceOf(DPoPProofError);
        expect((failure as DPoPProofError).proofReason).toBe(entry.failure);
      }
    });
  }
});
