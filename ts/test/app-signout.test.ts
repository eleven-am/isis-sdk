import { describe, expect, test } from 'vitest';
import { newAppWorld } from './appworld.js';

describe('app', () => {
  test('sign-out URL carries hint and redirect', async () => {
    const { app } = await newAppWorld();
    const target = new URL(app.signOutUrl('id-token', 'https://app.example.com/bye', 'xyz'));
    expect(target.pathname).toBe('/oauth2/logout');
    expect(Object.fromEntries(target.searchParams)).toEqual({
      client_id: 'web',
      id_token_hint: 'id-token',
      post_logout_redirect_uri: 'https://app.example.com/bye',
      state: 'xyz',
    });
  });
});
