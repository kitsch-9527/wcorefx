# Contributing

Thanks for taking the time to contribute.

## Development setup

You need the Go version declared in [`go.mod`](go.mod) or a newer one. The
packages are Windows-only, so `go build` and `go vet` can be cross-compiled
from any operating system but the tests have to run on Windows.

```bash
go build ./...
go vet ./...
GOARCH=386 go test ./...    # also runs the tests that exist only for the 386 build
GOARCH=amd64 go test ./...
```

## Before opening a pull request

Run the checks that CI runs:

```bash
gofmt -l .                                     # must print nothing
go mod tidy && git diff --exit-code go.mod go.sum  # the module must be tidy
GOOS=windows GOARCH=386 go vet ./...
GOOS=windows GOARCH=amd64 go vet ./...
GOOS=windows go generate ./... && git diff --exit-code  # needs a toolchain newer than Go 1.20
staticcheck ./...
```

CI also builds everything with Go 1.20.14, the Go version of the Windows XP
toolchain; the module and `golang.org/x/sys` declare Go 1.20, so it builds the
tree as it is. The generator pinned in `internal/winapi/mksyscall.go` needs a
newer toolchain than Go 1.20; the generated file is committed, so a Go 1.20
build does not run it. See [docs/code-style.md](docs/code-style.md#1-toolchain-and-automation).

[staticcheck](https://staticcheck.dev) is installed with
`go install honnef.co/go/tools/cmd/staticcheck@latest`.

Then go through this list:

- [docs/code-style.md](docs/code-style.md) describes naming, error handling,
  documentation comments and tests. It is the standard reviews are held to.
- New and changed exported identifiers have a doc comment and a test.
- A change to the public API is listed in the pull request and in
  [`CHANGELOG.md`](CHANGELOG.md). Breaking changes are only made on purpose,
  as part of a planned release, and are discussed in an issue first.
- User-visible changes are reflected in the README.

## Commit messages

The subject is an imperative sentence without a full stop, for example
`Add DNS cache enumeration`. The body explains why the change was made and
what it affects. Mechanical changes such as renames get their own commits so
that history stays readable.

## Questions and bugs

Open an issue. For a bug, include the Windows version, the architecture of
the binary (`GOARCH`) and a short program or command that reproduces the
problem. Security issues are handled as described in
[SECURITY.md](SECURITY.md).
