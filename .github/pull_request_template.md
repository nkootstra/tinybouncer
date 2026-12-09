<!--
Title: a Conventional Commit, for example `feat(core): rank rules by host specificity before port`.
Pull requests are squash-merged, so the title becomes the commit on main.
-->

## What and why

<!-- What changes for a user, script or agent, and why it was needed. Link the issue: Closes #123 -->

## Testing

<!-- Commands you ran and what they showed. Name the tests that would fail if this broke.
     Anything CI cannot cover (system extension, approval prompts): what you checked by hand, on which macOS version. -->

## Before and after

<!-- Delete this section if nothing visible changed.
     Menu-bar UI: fill the table with screenshots. CLI output: paste a fenced block for each instead.
     Remove hostnames, addresses and paths you would rather keep private. -->

| Before | After |
| ------ | ----- |
|        |       |

## AI assistance

<!-- Write "None", or name the model(s) and tool, e.g. "Claude Opus 4.5 in Claude Code".
     Say what it did (drafted code, wrote tests, reviewed) and what you rewrote or checked by hand.
     Reviewers use this to review with a model from a different family. -->

## Checklist

- [ ] One change only; refactors and behaviour changes are in separate pull requests
- [ ] I have read every changed line and can explain it without the AI tool
- [ ] README, AGENTS.md and CONTRIBUTING.md still describe the code after this change
- [ ] Every commit is signed off (`git commit -s`)
- [ ] No certificates, keys, team IDs or other signing material
- [ ] If this touches roles, proposals, the Control API or the MCP server: it cannot let an agent or script allow more traffic without a person approving it
