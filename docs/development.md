# Development

## Commands

| Task | Command |
| ---- | ------- |
| Lint | `test -z "$(gofmt -l .)" && go vet ./... && golangci-lint run` |
| Unit tests | `go test -race ./...` |
| Integration tests | `go test -race -tags=integration ./...` |
| Generate | `go generate ./...` |

The integration tests need Docker. They start PostgreSQL and Valkey with testcontainers and use the same images as [`constellation-deploy`](https://github.com/techorionai/constellation-deploy/tree/v0.21.2). The image test (`resources/test/image`) builds the `Dockerfile` with the `docker` CLI. The `-race` flag needs a C compiler. Without one, run the tests without `-race`. If containers time out, add `-p 1`.

`resources/test/testserver` starts the service in the test process. Its options set short key periods and short loop intervals with `services.WithKeyPolicy` and `services.WithKeyIntervals`. These options do not go through the config checks. Production code does not use them.

By default, the test server registers its event types with a test events service in the test process. The option `testserver.WithEventsURL` and the method `Server.StartEventsImage` use a container of the real events image `testserver.EventsImage` instead. The test starts identity first with the URL of the future events container. Then it starts the container. The container reaches identity, PostgreSQL, and Valkey through the host with the `HostAccessPorts` function of testcontainers. The test `TestIssue33EventsImageIntegration` uses them. To use a new events release, change `EventsImage` and `EventsImageDigest`.

## Generated code

`internal/handlers/http/gen/identity.gen.go` comes from the OpenAPI file in `api/openapi/`. The CI runs `go generate ./... && test -z "$(git status --porcelain)"`. The check also finds a new file that the generator made and the author did not commit. Commit the generated file after each change of the contract copy.

`oapi-codegen` is a `tool` directive in `go.mod`. `go generate` runs `go tool oapi-codegen`. To update the tool, run `go get -tool github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen@<version>`.

## Update the contract copy

1. Get the file from a release tag of the [`constellation-contracts` releases](https://github.com/techorionai/constellation-contracts/releases). The file `api/openapi/CONTRACTS_VERSION` gives the tag that the service uses now. Use a newer tag to update:

   ```sh
   git -C ../constellation-contracts show vX.Y.Z:generated/openapi/Constellation.Identity.openapi.yaml > api/openapi/Constellation.Identity.openapi.yaml
   ```

2. Write the version in `api/openapi/CONTRACTS_VERSION`.
3. Copy the manifest of the identity service from the same tag:

   ```sh
   git -C ../constellation-contracts show vX.Y.Z:services/identity/manifest.json > api/openapi/identity-manifest.json
   ```

4. Copy the event type registration of the identity service from the same tag:

   ```sh
   git -C ../constellation-contracts show vX.Y.Z:generated/event-types/identity.event-types.json > api/openapi/identity.event-types.json
   ```

5. Run `go generate ./...`. Implement the new operations or the new fields.

## Rotation test values

The rotation test (`I5`) uses `ROTATION_PERIOD=4s`, `PUBLISH_DELAY=1s`, and `RETIRE_AFTER=2s`. With a rotation period that is equal to the retire time, the next rotation starts when the retired key ends, and the JWKS never goes back to one key.

## Dockerfile

The build stage uses `--platform=$BUILDPLATFORM` and `GOARCH=$TARGETARCH`, so QEMU runs only the final stage. The base images are pinned by digest. To update them, pull the new tag and write the new digest in the `Dockerfile`.
