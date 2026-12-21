import { execFile } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import type { World } from './world.js';

const run = promisify(execFile);

const GO_MODULE_DIR = path.resolve(import.meta.dirname, '../../go');
const ITSTACK_PACKAGE = './integration/cmd/itstack';

export function stackConfigured(): boolean {
  return (process.env.ISIS_SDK_IT_ISSUER ?? '') !== '';
}

export async function buildItstack(): Promise<string> {
  const directory = await mkdtemp(path.join(tmpdir(), 'isis-sdk-itstack-'));
  const binary = path.join(directory, 'itstack');
  try {
    await run('go', ['build', '-tags', 'integration', '-o', binary, ITSTACK_PACKAGE], {
      cwd: GO_MODULE_DIR,
    });
  } catch (failure) {
    await rm(directory, { recursive: true, force: true });
    throw failure;
  }
  return binary;
}

export async function removeItstack(binary: string): Promise<void> {
  await rm(path.dirname(binary), { recursive: true, force: true });
}

export async function seedWorld(binary: string): Promise<World> {
  const { stdout } = await run(binary, ['seed'], { maxBuffer: 1 << 20 });
  return JSON.parse(stdout) as World;
}

export class Browser {
  readonly #binary: string;
  readonly #directory: string;
  readonly #jar: string;

  private constructor(binary: string, directory: string) {
    this.#binary = binary;
    this.#directory = directory;
    this.#jar = path.join(directory, 'jar.json');
  }

  static async open(binary: string): Promise<Browser> {
    return new Browser(binary, await mkdtemp(path.join(tmpdir(), 'isis-sdk-jar-')));
  }

  async browse(url: string, stopAt: string): Promise<string> {
    const { stdout } = await run(this.#binary, [
      'browse',
      url,
      '--stop-at',
      stopAt,
      '--jar',
      this.#jar,
    ]);
    return stdout.trim();
  }

  async signedIn(): Promise<boolean> {
    const { stdout } = await run(this.#binary, ['signed-in', '--jar', this.#jar]);
    return stdout.trim() === 'true';
  }

  async close(): Promise<void> {
    await rm(this.#directory, { recursive: true, force: true });
  }
}
