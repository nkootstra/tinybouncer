# Contributing

Thanks for helping. Tiny Bouncer is a firewall, so changes are kept small, tested and easy to audit.

## Before you open a pull request

1. Run `make check`. It lints with `swift format`, checks that `tinybouncer` and
   `tinybouncer-mcp` do not depend on the fake extension, the policy service or the store, builds
   with warnings as errors and runs the tests. CI runs the same command, and a pull request merges only
   when it is green.
2. Keep the pull request to one change. Refactors and behaviour changes go in separate pull
   requests.
3. If you changed the Control API, the rule types or the rules file format, run `make schema` and
   commit the updated files in `Schemas/`; `make check` fails while one is out of date.
4. Sign off every commit (see below).

`make hooks` installs a pre-push hook that runs `make check` for you.

The store links the operating system's SQLite. On Linux, install its headers first (`apt-get
install libsqlite3-dev` on Debian and Ubuntu); the official Swift Docker images do not include
them. macOS has them in its SDK.

## Documentation

Update the documentation in the same pull request as the change. If a command, module, build step
or convention changes, `README.md`, `AGENTS.md` and this file change with it.

## AI assistance

AI tools are welcome. You are responsible for every line you submit: read it, test it and be able
to explain it yourself. Say in the pull request which model and tool you used and what they did.
Reviewers use that to review with a model from a different family, which catches more than a
second pass by the same one. Do not add `Co-Authored-By` or "Generated with" lines to commits.

## Tests

A test should fail if the behaviour it guards breaks. Test through public interfaces (the matcher,
the Control API, CLI output, MCP tool results), prefer one table-driven test to many near-copies,
and start a bug fix with a failing test that reproduces the bug. Use fakes only at operating-system
boundaries.

## Commit messages

Commits follow [Conventional Commits 1.0](https://www.conventionalcommits.org/en/v1.0.0/).

- Format: `type(scope): summary`, in the imperative, at most 72 characters, no full stop.
- Types: `feat`, `fix`, `perf`, `refactor`, `test`, `build`, `ci`, `docs`, `chore`.
- Scopes are modules. In use: `core`, `api` (ControlAPI and ControlAPISchema), `policy`
  (TinyBouncerService), `client` (TinyBouncerClient), `fake` (FakeExtension and
  `tinybouncer-demo`), `text` (UntrustedText), `cli`, `mcp`, `store` (TinyBouncerStore),
  `identity` (Identity), `ext` (ExtensionLogic and the system extension in `Apps/`), `app`
  (AppLogic and the app in `Apps/`). Reserved for a planned module: `menubar`.
- Body: two to five lines on why the change was needed and what was considered. The history is the
  record of why the code is the way it is.
- Breaking changes to the Control API or the rules file format take `!` after the scope and a
  `BREAKING CHANGE:` footer.

Pull requests are squash-merged, so the pull request title becomes the commit on `main`. Write it
as a Conventional Commit, for example `feat(core): rank rules by host specificity before port`.

## Developer Certificate of Origin

Tiny Bouncer uses the [Developer Certificate of Origin](https://developercertificate.org/) instead
of a contributor license agreement. Sign off each commit to certify that you wrote the change or
have the right to submit it under the MIT license:

```sh
git commit -s
```

The `sign-off` check in CI fails a pull request when any of its commits lacks a `Signed-off-by:`
line matching the commit's author or committer. `git rebase --signoff main` adds the missing ones.

## Dependencies

New dependencies are rare. Each one needs a reason in the commit body and a license compatible
with MIT, and `Package.resolved` is committed.

## Secrets and signing

Never commit certificates, keys, provisioning profiles, notarization credentials or a team ID.
Signing settings belong in a git-ignored `Local.xcconfig` on your own machine.
