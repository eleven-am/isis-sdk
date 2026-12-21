import type { TestProject } from 'vitest/node';
import { buildItstack, removeItstack, seedWorld, stackConfigured } from './stack.js';
import type { World } from './world.js';

declare module 'vitest' {
  export interface ProvidedContext {
    world: World | undefined;
    itstack: string | undefined;
  }
}

export default async function setup(project: TestProject): Promise<() => Promise<void>> {
  if (!stackConfigured()) {
    project.provide('world', undefined);
    project.provide('itstack', undefined);
    return () => Promise.resolve();
  }
  const binary = await buildItstack();
  try {
    project.provide('world', await seedWorld(binary));
  } catch (failure) {
    await removeItstack(binary);
    throw failure;
  }
  project.provide('itstack', binary);
  return () => removeItstack(binary);
}
