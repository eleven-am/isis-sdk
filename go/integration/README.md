# Integration tests

These tests run the SDK against a real isis (postgres, isis, Envoy) and seed everything themselves through the isis admin API. They carry the `integration` build tag and skip unless `ISIS_SDK_IT_ISSUER` is set.

## Stack

    export COMPOSE_PROJECT_NAME=isis-sdk-it
    export ISIS_IMAGE=registry.example.com/isis:<version>
    export ISIS_MASTER_KEY=$(openssl rand -base64 32)
    export ISIS_BOOTSTRAP_PASSWORD=<administrator password>
    docker compose -f compose.yaml up -d postgres migrate
    docker compose -f compose.yaml run --rm --no-deps --entrypoint isis migrate bootstrap-admin \
      --address http://localhost:18080 --email admin@sdk.test --username admin \
      --given-name Admin --family-name Tester > totp.txt
    docker compose -f compose.yaml up -d isis envoy

`totp.txt` holds the authenticator URL and recovery codes; keep it out of version control.

## Run

    ISIS_SDK_IT_ISSUER=http://localhost:18080 \
    ISIS_SDK_IT_ENVOY_URL=http://127.0.0.1:18443 \
    ISIS_SDK_IT_ADMIN_PASSWORD_FILE=<file with the bootstrap password> \
    ISIS_SDK_IT_TOTP_FILE=totp.txt \
    go test -tags integration -timeout 20m ./integration/...

Envoy forwards to the test process on `host.docker.internal:18090`; the tests open that listener, and a second one on `127.0.0.1:18091` for the application callback and back-channel logout. The isolated fixture uses a TOTP-only administrator. Each guarded seed mutation opens and redeems its own browser approval, using a fresh TOTP step. Allow one 30-second step per approval. Seeding alone can take about 11 minutes, so the command sets a longer test timeout.

The TypeScript suite also runs under Bun (checked with 1.4.5) against the same stack and variables, from `../../ts`:

    bun --bun x vitest run --project integration

## itstack for other languages

`itstack` owns everything that is not SDK-specific: the admin API client, TOTP sign-in, per-mutation approvals, seeding the world, and the browser that follows redirects and approves consent. Other language SDKs reuse it through `cmd/itstack` instead of reimplementing it. The TypeScript suite in `../../ts/integration` does this: `npm run test:integration` builds `cmd/itstack`, seeds once, and runs the same scenarios as the Go tests against this stack. Both commands read only the `ISIS_SDK_IT_*` variables above and are built with `-tags integration`:

    go run -tags integration ./integration/cmd/itstack seed
    go run -tags integration ./integration/cmd/itstack browse <url> --stop-at <prefix> --jar <file>
    go run -tags integration ./integration/cmd/itstack signed-in --jar <file>

`seed` prints the seeded world as one JSON object on stdout: origins, the administrator and their user key, the applications, resources, services and their credentials. These are scratch values for the running stack; keep them in memory and never write them to a file. `scopes` maps each short scope name (`things.read`, `other.read`, `target.read`) to the scope name declared for this run.

`browse` signs in as the administrator when the jar holds no session, follows redirects (approving any consent screen with the optional scopes) until the location starts with `--stop-at`, prints that location, and saves the cookies to `--jar` as a JSON array of cookies. Calling it again with the same jar continues the same browser session, which is how a sign-out URL is followed after sign-in. The jar file belongs outside the repository.

`signed-in` loads the jar, asks the issuer's `/api/me` whether the session is still valid, and prints `true` or `false` (it exits non-zero only on errors). It never signs in, so it is how a test confirms that a sign-out ended the session.

## Clean up

    docker compose -f compose.yaml down -v
