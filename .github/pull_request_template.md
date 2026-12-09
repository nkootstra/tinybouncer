<!--
Title: a Conventional Commit, for example `feat(core): rank rules by host specificity before port`.
Pull requests are squash-merged, so the title becomes the commit on main.
-->

## What and why

<!-- What changes for a user, script or agent, and why it was needed. Link the issue: Closes #123 -->

## Testing

<!-- How you checked it. Name the tests that would fail if this broke. -->

## Checklist

- [ ] One change only; refactors and behaviour changes are in separate pull requests
- [ ] `make check` passes locally
- [ ] Every commit is signed off (`git commit -s`)
- [ ] No certificates, keys, team IDs or other signing material
- [ ] If this touches roles, proposals, the Control API or the MCP server: it cannot let an agent or script allow more traffic without a person approving it
