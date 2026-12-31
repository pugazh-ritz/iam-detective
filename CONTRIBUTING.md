# Contributing

Open an issue with a minimal synthetic reproduction. Keep changes focused and add regression tests using mock HTTP responses. Never include live audit logs, tokens, private identities or internal resource names. Run these checks from the repository root before opening a pull request.

    gofmt -w *.go
    go vet ./...
    go test -race ./...
    go build ./...

Explain any new network calls, permissions and visibility gaps. Use a descriptive Conventional Commits title. Contributions are distributed under Apache-2.0.
