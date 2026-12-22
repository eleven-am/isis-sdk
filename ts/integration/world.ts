export const ADMIN_EMAIL = 'admin@sdk.test';

export interface Origins {
  readonly issuer: string;
  readonly envoy: string;
  readonly web_redirect: string;
  readonly web_back_channel: string;
  readonly web_post_logout: string;
  readonly upstream_address: string;
  readonly apps_address: string;
}

export interface HostedApplication {
  readonly id: string;
  readonly host: string;
}

export interface Resource {
  readonly id: string;
  readonly uri: string;
  readonly client_id: string;
  readonly client_secret: string;
  readonly scopes: readonly string[];
}

export interface World {
  readonly run: string;
  readonly scopes: Readonly<Record<string, string>>;
  readonly origins: Origins;
  readonly admin: { readonly id: string; readonly email: string; readonly user_key: string };
  readonly applications: {
    readonly plain: HostedApplication;
    readonly vault: HostedApplication;
    readonly web: {
      readonly id: string;
      readonly client_id: string;
      readonly client_secret: string;
    };
    readonly public: {
      readonly id: string;
      readonly client_id: string;
    };
  };
  readonly resources: {
    readonly vault: Resource;
    readonly other: Resource;
    readonly target: Resource;
  };
  readonly services: {
    readonly secret: {
      readonly id: string;
      readonly client_id: string;
      readonly client_secret: string;
    };
    readonly key: {
      readonly id: string;
      readonly client_id: string;
      readonly key_id: string;
      readonly algorithm: string;
      readonly private_key_pkcs8_pem: string;
    };
  };
}
