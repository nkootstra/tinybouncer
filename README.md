# Tiny Bouncer

Tiny Bouncer is an open-source application firewall for macOS, built so that people, scripts and AI
agents operate it through the same Control API with the same permission checks. Everything is
exposed through that one API, and each client (the `tinybouncer` command-line tool, the
`tinybouncer-mcp` server and the app, with its window and menu-bar item) is a thin layer over it.

> [!NOTE]
> Tiny Bouncer is in early development and does not enforce rules yet. What exists is the rule
> engine, the Control API, a command-line tool, an MCP server, and a development build of the
> system extension that drops one test hostname and serves the Control API from its policy
> database (see [Run the development build](#run-the-development-build)). The extension decides
> each connection from the saved rules, but by default only logs what they would do, so no rule is
> enforced. Only the `tinybouncer` and `tinybouncer-mcp` the development app embeds reach it; one
> built from this repository reports that the extension is not running. `tinybouncer-demo` runs the
> same
> commands against an in-process fake of the extension that serves a fixed, fictional demo policy.

## Design rules

- **One Control API, three faces.** Nothing can be done in the app that cannot be scripted, and
  nothing an agent does bypasses the checks a person faces.
- **The verdict path stays local.** The filter decides each connection from rules held in memory,
  with no network or disk access, and never waits on an agent or a cloud service.
- **Agents propose, people approve what widens access.** An agent can read everything and tighten
  policy on its own, and anything that allows more traffic becomes a proposal that a person
  confirms. The Control API can add, update and remove a rule, list, read, approve and reject
  proposals, and list the audit log of every write so far. `tinybouncer rules add`, `rules update`
  and `rules remove` make rule changes, `tinybouncer proposals` reads and decides proposals and
  `tinybouncer audit` lists the audit log. The MCP server has a tool for each of these except
  approving and rejecting a proposal, which only a person does. The Control API also sets the mode
  and pauses and resumes filtering, through the same gate: `tinybouncer mode set`, `filter pause`
  and `filter resume`, and the tools `set_mode`, `pause_filter` and `resume_filter`. It exports
  the rules as a rules file and imports one, all its new rules as one change through the gate:
  `tinybouncer rules export` and `rules import`, and the tools `export_rules` and `import_rules`.
  The audit log holds the latest 10,000 entries, dropping the oldest as new ones are recorded, in
  the system extension's policy database (in memory in `tinybouncer-demo`).
- **A person can shut agents out.** With agent access off, the service answers no call from the
  MCP server, reads included. Turning it off tightens and is made at once; turning it on again
  needs a person: `tinybouncer agents off` and `agents on`. When the saved policy cannot be read,
  agent access is off.
- **A person can let agents allow narrowly.** Off by default. With it on, an agent's allow rule is
  made at once instead of proposed when it is a *narrow allow*: one program by code ID, one exact
  host or one address, one port, `tcp` or `udp`, outgoing, normal priority, ending within an hour
  of the request, and no enabled deny or ask rule may cover that connection (a rule about a path, a
  helper, a name where the allow names an address, or an address where it names a host counts,
  since one connection can carry both). Every other allow still waits for a person. Each narrow allow is audited as the agent's with the reason
  `narrowAgentAllow`. Only a person turns it on (a proposal for anyone else); anyone who may write
  turns it off. When the saved policy cannot be read, it is off.
- **The audit log says who, and how sure it is.** Each entry records the caller in three tiers:
  verified by the host (kind, name, a session per connection, and the user and code signature),
  observed by the host, best effort (path, process id, the programs that started it, whether it
  has a controlling terminal), and claimed by the client (the name and version an agent's
  harness gives the MCP server), which the service records and never acts on. The development
  extension fills the verified user and signature from the connection and observes only the
  process id; the fake extension behind `tinybouncer-demo` fills every tier with fictional values.

Traffic data stays on your devices. Tiny Bouncer does not decrypt TLS and has no cloud service.

## What is in the repository

One Swift package ([`Package.swift`](Package.swift)) with these modules:

| Module | What it does |
| --- | --- |
| `TinyBouncerCore` | Rule model, matching, precedence and the verdict for each connection; the code IDs rules name code by (`ABCDE12345/…`, `apple/…`, `cdhash/…`) |
| `ControlAPI` | The versioned Control API and caller roles |
| `ControlAPISchema` | The Control API's JSON Schema |
| `TinyBouncerService` | Answers Control API requests from in-memory policy state |
| `TinyBouncerClient` | Typed client shared by the clients |
| `FakeExtension` | In-process fake of the system extension with a fictional demo policy, for tests and `tinybouncer-demo` |
| `UntrustedText` | Escapes and shortens untrusted strings before they are shown |
| `TinyBouncerCLI` | The `tinybouncer` commands |
| `TinyBouncerMCP` | The MCP server and its tools |
| `Identity` | A process's code identity and the code ID it gives, for the system extension |
| `IdentityResolver` | Looks up that identity on macOS from a process's audit token with the Security framework; the development extension logs it for each new connection |
| `TinyBouncerStore` | Hardened connections to the system's SQLite, file checks and schema migrations, for the system extension; keeps the rules, proposals and audit log the development extension serves the Control API from |
| `ExtensionLogic` | What the development system extension decides for each new connection, the record of recent connections it keeps, and who it serves the Control API to with which role |
| `AppLogic` | The development app's decisions: the window's sidebar rows, the setup assistant's screens and the next action, when it activates and saves by itself, the network check and the countdown that removes a new filter unless it is kept, uninstalling, where it runs from, which errors a later success clears, the rows of its flows table, and its connection to the Control API |

The Xcode project in [`Apps/`](Apps) holds the development app (Tiny Bouncer, target `TinyBouncer`) and its system
extension, thin shells over `AppLogic` and `ExtensionLogic`. It also builds `tinybouncer` and
`tinybouncer-mcp` from the package's sources into the app's `Contents/MacOS`, so they are signed by
the app's team, with the signing identifiers `com.tinybouncer.cli` and `com.tinybouncer.mcp`.

The Control API is described by a JSON Schema in
[`Schemas/control-api.schema.json`](Schemas/control-api.schema.json), and
[docs/compatibility.md](docs/compatibility.md) explains how clients and the service of different
releases work together: requests are checked strictly, answers are read tolerantly.
[AGENTS.md](AGENTS.md) maps how the modules fit together and where each behaviour is defined and
tested.

Not built yet: a system extension that enforces the rules, the installer, the store's tables for
history, and deciding by which code made each connection.

## Requirements

- Swift 6.2 or later. On macOS that comes with Xcode 26 or later; the package needs macOS 15.
- For the app and the system extension in `Apps/`: Xcode 26 or later, and a paid Apple developer
  team to sign them.
- On Linux, a Swift 6.2 or later toolchain and SQLite 3.37 or later with its headers
  (`libsqlite3-dev`). CI runs on macOS and Ubuntu 24.04.

## Build and test

```sh
git clone https://github.com/nkootstra/tinybouncer.git
cd tinybouncer
make check
```

`make check` lints with `swift format`, checks that the shipping executables do not depend on the
fake extension, builds with warnings as errors and runs the tests. CI runs the same command on
every pull request.

| Command | What it does |
| --- | --- |
| `make check` | Lint, check the shipping executables' dependencies, build with warnings as errors, run the tests |
| `make format` | Apply `swift format` to `Package.swift`, `Sources`, `Tests` and `Apps` |
| `make app` | Build the app and the system extension in `Apps/` unsigned, to check that they compile (macOS only; CI runs it on macOS) |
| `make app-signed` | Build them signed for development with your team; see [Run the development build](#run-the-development-build) |
| `make schema` | Regenerate the JSON Schemas in `Schemas/` after a change to the Control API or the rules file format |
| `make hooks` | Install a pre-push hook that runs `make check` |

The Makefile builds with half the CPU cores; override with `make check JOBS=4`. A test run that
takes longer than ten minutes is stopped and fails, with a `sample` of the stuck test process on
macOS (kept in `.build/test-hang/`); override the limit in seconds with `TEST_TIME_LIMIT=1200`.

## Run the development build

> [!WARNING]
> A network filter sees every connection on the Mac, and a faulty one can cut it off from the
> network, including from the help you would look up to fix it. Read the removal steps before you
> install.

The development build is the app Tiny Bouncer with an embedded system extension, a content filter
that drops connections to `example.com` and its subdomains and allows everything else. It
enforces no rules. At start it opens the policy store and serves the whole Control API from it
(see [The policy store at start](#the-policy-store-at-start)), over XPC, to the app and to the
`tinybouncer` tool and MCP server the app embeds, signed by the same team (see [The Control API
over XPC](#the-control-api-over-xpc)). It decides each connection from the saved rules, which the
policy service publishes to it at start and after each change, and by default only logs the
result. A new store starts in `alertOnRisk` (Quiet) mode with no rules, so until rules are added a
connection of a risky program is logged with `policy=ask reason=ask` and any other with
`policy=allow reason=modeAllow`; a store that holds a mode, from an earlier install, keeps it. A
store that cannot be read gives
`reason=storeUnavailable` (see [What the rules decide](#what-the-rules-decide)). It exists to prove
signing, activation, filtering and removal on a real Mac, and to show whether the extension can
tell which code opens each connection
(see [Watch the log](#watch-the-log)); that never changes what it allows or drops.

You need a paid Apple developer team (system extensions and content filters need entitlements a
free team cannot get) and Xcode signed in to that team's account. Put your team identifier in a
local settings file, which git ignores, and build:

```sh
cp Apps/Config/Local.xcconfig.example Apps/Config/Local.xcconfig
make app-signed
```

Edit `DEVELOPMENT_TEAM` in `Apps/Config/Local.xcconfig` between the two commands. The first build
registers the app's identifiers with your team. macOS activates system extensions only from an app
in `/Applications` (`~/Applications` does not count), so copy it there and open it. Opened from
anywhere else, the app says so, turns off **Install Filter** and offers **Show in Finder**:

```sh
ditto "DerivedData/Build/Products/Debug/Tiny Bouncer.app" "/Applications/Tiny Bouncer.app"
open "/Applications/Tiny Bouncer.app"
```

Click **Install Filter**. The window names the state at the top, lists the steps, Extension
approved, Filtering allowed, Filter on and Filter kept, marks each as it is done or fails, and
offers one button at the bottom for the next thing to do; Install Filter, Remove Filter and
Uninstall are also in the **Actions** menu. macOS asks twice. First, allow the system extension in
System Settings > General > Login Items & Extensions. On macOS 27 the switch is not in the list at
the top of that page: scroll to Extensions at the bottom, click the info button next to Network
Extensions and turn on Tiny Bouncer. While the app waits, **Open Login Items & Extensions** opens
that page. The app notices the approval by itself and goes on; if you quit it while it waits, it
asks again when you next open it, and saves the filter at most once per approval. Second, macOS asks
whether Tiny Bouncer may filter network content: click Allow. If you click Don't Allow, the app says
so and offers **Try Again**, which saves the filter once more; whether macOS then asks again has not
been tried on macOS yet. After the second approval the app shows a 60-second countdown and checks
the network by itself: just before it saves the filter, and then in up to three rounds three seconds
apart, it sends one HEAD request each to `www.apple.com`, `www.google.com` and `www.cloudflare.com`
(no cookies, redirects not followed, five seconds each). As soon as at least two that answered
before answer through the filter in one round, and the extension reports having seen at least that
many new connections in that round, it keeps the filter without a click. If in every round none of
them could even connect, the network stopped working with the filter on: the app removes the filter
at once, says so, and **Install Filter** tries again. Anything else, such as only one answering,
other kinds of errors, or fewer than two answering before the save, leaves the countdown to decide
as before. Those requests are the app's only network traffic of its own, and they show under Recent
Flows. You can also check that `https://example.com` no longer loads in Safari and that other sites
still do, and click **Keep Filter** yourself. If nobody keeps it in time, or you quit the app during
the countdown, the app removes the filter by itself, and tries again every five seconds while macOS
refuses; if the app crashed during the countdown, or quit before the removal went through, it
removes the filter when it next opens.

**Open Login Items & Extensions** first tries an undocumented address meant to open the Network
Extensions switch itself, which may not work on every macOS version, and opens the Login Items &
Extensions page when that fails.

```sh
nscurl https://example.com
```

fails while the filter is on. In the first test install `curl https://example.com` failed too,
while resolving the name. In shadow, the default stage, the filter drops only connections the system
names as `example.com` or a subdomain and allows every connection whose hostname it is not told; a
build with `TinyBouncerEnforcePolicy` on enforces deny rules instead. Setup says which: it
reads the stage from the recent flows, so click Refresh on Activity first.

### Watch the log

For every new connection the extension logs one line: its verdict, protocol, direction, port,
whether the system gave a hostname, and the code that opened it with the time the lookup took.
Start this in Terminal before you click **Install Filter**:

```sh
log stream --level info --predicate 'subsystem == "com.tinybouncer"'
```

A connection whose code was found looks like this (`lookup=cached` when an earlier connection from
the same process answered it; those lines are at debug level, so use `--level debug` to see them):

```text
verdict=allow proto=tcp dir=out port=443 hostname=yes code=apple/com.apple.Safari anchor=platform lookup=1.204ms path=dynamic dynamic=guest:0.410ms,validity:0.598ms,info:0.151ms,anchor:0.045ms pid=812 place=system exe=Safari policy=ask rule=none reason=ask stage=shadow host=<private> remote=<private>
```

The lookup first reads the signature the kernel loaded with the code (`dynamic`), which needs no
read of the executable's file, and falls back to the signature in the file (`disk`) when that
cannot answer. `path=` names the one that gave the answer, and each one tried lists the time each
of its steps took: finding the process (`guest`; on the `disk` path this opens the executable),
checking its signature (`validity`), reading the signing information (`info`) and the
requirements that decide the anchor (`anchor`). `place=` is the kind of folder the executable is
in (such as `system`, `applications`, `bin`, `home`, `opt` or `usrLocal`) and `exe=` its file
name.

After a fallback, `fallbackStep=` and `fallbackStatus=` give the step and the status that caused
it; -67065 (`errSecCSNoSuchCode`) at `validity` usually means the sandbox refused the system's
code-signing helper. A failure at `guest` means the kernel's copy could not be read and the system
tried the file instead: `fallbackStatus=none` when it could read the file, the file's status (such
as 100001) when not. If the sandbox refuses the lookup, the first refusal is logged as an error
and each connection shows the status code signing returned, 100001 being `EPERM`, the step that
returned it and the executable's whole path as private (`file=`):

```text
Identity lookup failed: lookupFailed(100001) path=disk dynamic=guest:0.310ms,validity:0.902ms fallbackStep=validity fallbackStatus=-67065 disk=guest:1.210ms step=guest status=100001 pid=4242 place=home exe=tool; later ones are logged at info level
verdict=allow proto=tcp dir=out port=443 hostname=yes identity=lookupFailed(100001) lookup=2.520ms path=disk dynamic=guest:0.310ms,validity:0.902ms fallbackStep=validity fallbackStatus=-67065 disk=guest:1.210ms step=guest status=100001 pid=4242 place=home exe=tool policy=ask rule=none reason=ask stage=shadow host=<private> remote=<private> file=<private>
```

`pathError=` instead of `place=` means the path could not be read either, with its `errno`.

`identity=gone` means the process exited before it was looked up, `identity=noToken` that the
system gave no audit token, and `identity=skipped` that more than 64 lookups were waiting.
`onBehalf=yes` marks a connection another process opened for the app. Hostnames and addresses are
logged as private, so the log shows `<private>` unless private data logging is turned on.

The extension also keeps each recent connection's hostname, remote address and program path in
memory, for the app's Activity page: they are never written to disk or logged in clear, each is cut
off (253, 64 and 1,024 characters), and only the team-signed app can read them; the command line and
the MCP server cannot. They are gone when the extension stops.

### What the rules decide

Each line ends, before the private fields, with what the rules decided: `policy=` (`allow`,
`deny`, `ask`, or `none` when they were not asked), `rule=` (the id of the rule that decided, or
`none`), `reason=` and `stage=`. By default the stage is `shadow`: the development filter decides as
described above, and the rules' verdict is only logged. With `TINYBOUNCER_ENFORCE_POLICY = YES`
in `Apps/Config/Extension.xcconfig` the stage is `enforce`: the development filter no longer drops
`example.com`, and a connection a deny rule matches is dropped instead.

Even when enforcing, only a deny rule drops a connection. Everything else is allowed and logged with
its reason: `allowRule`, `ask` (nobody can be asked yet), `modeAllow`, `modeDeny` (the mode would
deny it; a mode can be tightened without a person's approval, so it does not drop connections yet),
`filterOff` and `filterPaused`, `noPolicy` (the service has not published yet, just after start),
`storeUnavailable` (the policy service cannot read its store, logged once as an error),
`notDecidable` (no direction, or a protocol other than TCP, UDP and ICMP) and `noIdentityInTime` (a
rule names a program and the connection was not looked up for want of room). While enforcing, a
connection from a program the extension has not looked up yet is held until the lookup answers when
a rule names a program, for at most 250 milliseconds. A program that could not be identified, because
its lookup failed (the process exited, its executable could not be read, or the system returned an
error), came too late or found a signature that does not hold, is decided by the rules as an
unidentified program: rules that name no program apply to it, so a deny for a host drops it while
enforcing, and rules that name a program, deny or allow, do not match it. The reason is then the
rules' own, and the line still says `identity=lookupFailed(...)`. A connection whose lookup is
dropped because 64 are waiting, or that would be the 257th held, is allowed with `noIdentityInTime`,
counted as `overflow=` and logged as an error the first time. While shadowing nothing is held.
Unsigned code is matched by its path. The rules see the hostname the system gives and the addresses; no packet is read, so a
connection opened by address is matched by its address only. A shadow line looks like this:

```text
verdict=allow proto=tcp dir=out port=443 hostname=yes code=apple/com.apple.Safari anchor=platform lookup=cached policy=deny rule=6F0C6E2A-0B1D-4B8E-9C11-000000000042 reason=denyRule stage=shadow host=<private> remote=<private>
```

The app shows the same, without the lookup's steps and executable, in its **Activity** page:
click **Refresh** for the counters (connections seen, dropped and without a hostname; lookups with
their average and longest time; connections a deny rule would drop while shadowing and did drop
while enforcing, those held for their program and those let go when it was not known in time, when
too many waited (`overflow`) or when the filter stopped; failures by kind) and a table of the last
200 connections, newest first, with the time, the app (its icon and name), the destination (the hostname, else the
address), the connection, the verdict as a badge (Allowed, Dropped, Alerted, or Would drop while shadowing) and
the deciding rule. The filter bar takes plain text, which also reads the destination, and `app:`, `host:` (part
of the hostname or the address), `port:` and `verdict:` (`allowed`, `dropped`, `alerted`, `wouldDrop`); a row's
menu hides its program until the app quits, and selecting a row opens an inspector with its details: the
hostname, address and program path, and an **Explain** button that asks the extension what the rules would
decide for that connection now and why (the same `explainVerdict` call; incoming connections are not
explained, as the record keeps no local port). A row's menu and the inspector also offer **Block
<app>** and **Block <host> for <app>** (one outgoing `deny` rule for the program's code ID, to any
destination or to that exact host or address; applied at once, with an **Undo** under the table),
**Allow <host> for <app>…** (a sheet with the connection alert's choices: this host, the whole domain
or any server; this port or any; an hour, until the program quits or for ever (the start); it says what it
allows, and asks for Touch ID or your password first when the allow is broad), and Copy.
A row without a code ID, or an incoming one, offers no rule and says why. Each is one `addRule` call
that the extension's gate decides; the app shows its answer. Select several rows and press Cmd-C to
copy them as text. All of it is escaped before it is shown. It asks the extension only when you click, and the extension answers
only an app signed by the same team with the app's identifier. If the app cannot reach the extension
it says so there; installing, keeping and removing the filter work the same either way.

### Built-in rules

A few rules ship with the product to keep macOS working, such as an Apple system program reaching
its fixed port. They are ordinary `allow` rules of `high` priority, so a person's `normal` rule
cannot override them, with origin `builtIn`, and they name a program by its code ID, never a host,
so third-party code cannot inherit them. They are compiled into the product, not stored: a macOS
release that renames a daemon is fixed by an app update, and a service that cannot read its store
still has every one, on. They list with the person's rules (`listRules`, `getRule`) and decide
verdicts that `explainVerdict` names. They do not count toward the 10,000 rules the firewall keeps,
and they are left out of an exported rules file, which cannot say `builtIn`: the export answers with
how many it left out, `builtInCount`. Importing an entry that repeats one skips it, as for any rule
there already.
Nothing can remove or rewrite one: the only change is switching it on or off, with `updateRule` and
`enabled`, which takes an `editor` (the write gate refuses a lower role; see
[Use with AI agents](#use-with-ai-agents)). The person's switches are the one thing stored, in the policy
database's `settings` table. A host passes the product's table (`BuiltInRules.shipped`) to its
`PolicyState`; the fake extension and the tests do not, so they list none.

This release's table, in plain words (a row with two protocols, addresses or programs is two rules):

- **DNS lookups** (`dns.udp`, `dns.tcp`): any program, port 53. A program could also use DNS to
  send data out.
- **Network address** (`dhcp`): `bootpd`, UDP ports 67 and 68, either way.
- **This Mac** (`loopback.ipv4`, `loopback.ipv6`): any program to `127.0.0.0/8` and `::1`.
- **Local devices** (`bonjour.ipv4`, `bonjour.ipv6`): `mDNSResponder` to the multicast addresses
  `224.0.0.251` and `ff02::fb`, UDP port 5353.
- **Clock** (`time`): `timed`, UDP port 123.
- **Certificate checks** (`certificates`): `trustd`, TCP ports 80 and 443.
- **Software update** (`softwareUpdate.softwareupdated`, `softwareUpdate.mobileassetd`): those two
  programs, TCP ports 80 and 443.
- **Apple push** (`applePush`): `apsd`, TCP ports 5223 and 443.

Every program above is Apple's, named by its code ID (`apple/com.apple.timed`), so a program of
anyone else on the same port is not covered. The design's ids are names in the table; on the wire
each rule has a constant UUID (`BuiltInID`).

### The policy store at start

Once at start, off the path connections take, the extension opens the policy database in its own
sandbox container, loads it and logs four lines, category `store`, then makes the policy service
over the same file and logs one more, category `service`; the filter decides each connection from
its rules, logging the result only by default (see [What the rules decide](#what-the-rules-decide)).
They show whether a root, sandboxed process can keep the store there, and what the service serves:

```text
Policy store place=container home=root resolved=yes created=yes euid=0
Policy store files: directory owner=0 mode=700 kind=directory; file owner=0 mode=600 kind=regular
Policy store loaded: schema=3 rules=0 proposals=0 audit=0 unreadableAudit=0 ms=14
App group container place=groupContainer home=root
Service started: rules=0 mode=alertOnRisk filter=running agentAccess=on
```

`place=` and `home=` name the kind of directory, never its path: `container` under `root` is the
extension's own container in root's home folder. `resolved=no` means the path had a symbolic link
in it, which the store refuses, so it was given the resolved one, and `resolved=failed(errno N)`
that it could not be resolved, so the store was given it as it is. The second line is each one's
owner, mode and kind. Instead of `loaded`, `Policy store refused:` is logged as an error with
`notOurs`, `newer` or `unreadable` and the store's reason, which names the check that refused,
such as `file(operation: "create", errno: 1)` when the sandbox refused creating the file, and
`Policy store not opened:` with the `errno` when the directory could not be made. The fourth line
says where the app group container is for the extension; it is not used. When the store cannot be
read, the service runs degraded and the last line, logged as a fault, says so instead:
`Service started DEGRADED: the policy store cannot be read (unreadable); no rules, alert mode,
agent access off, every write refused`. The file is left as it was, for a person to look at.

### The Control API over XPC

The extension serves the whole Control API on its Mach service from one policy service, to code
signed by the same team with one of three signing identifiers. Each asks to be served as an
access, and gets it only when the table allows it; a client may ask for less than its signature
allows, never more:

| Signing identifier | Asks for | Role | Recorded as |
| --- | --- | --- | --- |
| `com.tinybouncer.app` (the app) | `app` | `admin` | kind `app`, name `Tiny Bouncer` |
| `com.tinybouncer.cli` (`tinybouncer`) | `command` | `operator` | kind `cli`, name `tinybouncer` |
| `com.tinybouncer.cli` (`tinybouncer mcp`) | `mcp` | `agent` | kind `mcp`, name `tinybouncer mcp` |
| `com.tinybouncer.mcp` (`tinybouncer-mcp`) | `mcp` | `agent` | kind `mcp`, name `tinybouncer-mcp` |

`operator` reads everything, makes changes that only tighten, and files every other change as a
proposal, turning agent access on included; it cannot approve or reject a proposal, which needs
`editor`, and it cannot list or answer connection alerts (`listAlerts`, `answerAlert`), which need
`admin`: a terminal alone never proves a person. No MCP tool lists or answers them either. Whether
the command line gets more is not decided yet. The app connects as `admin`
(see [The app as a client](#the-app-as-a-client)). The MCP server, in either
executable, is of kind `mcp`, so agent access off shuts it out.

The app embeds both tools, signed by its team, and they find the service from their own
signature's team. Try them with:

```text
"/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer" version
"/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer" status
"/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer" rules list
"/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer" audit
```

Each exits 5 when it cannot reach the extension, and the tool logs why, category `client`. A tool
keeps one connection for all its calls, so everything one process does is one session in the
audit log. The write limit counts by who called, not by connection: every run of a tool as the same
user shares one budget, so a loop of commands is limited too. For an agent, point it at
`"/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp"`, or at `tinybouncer` with the
argument `mcp`.

The Mach service is a door: its requirement admits the app and both tools of the same team, and it
hands each the endpoint for what it names, recent flows for the app and the Control API as an
access. Each endpoint requires exactly the code it is for, a requirement the system checks against
the connection on every message, so the role comes from the endpoint the system let the peer
through, never from what it named or sent. The extension never looks a peer up by process id. It
logs, category `xpc`, each door connection and endpoint handed out, and for each endpoint
connection its acceptance, its first message, which the system delivers only once the requirement
held, and its end; and, category `service`, the kind and role each connection is given and each
call served, by name and result code:

```text
Door connection accepted, pid 4242
Door pid=4242 asked for control.tinybouncer.command
Connection control.tinybouncer.command kind=cli role=operator pid=4242 session=…
Endpoint control.tinybouncer.command connection accepted pid=4242 session=…
Endpoint control.tinybouncer.command session=…: first message delivered, the requirement held
Served getStatus ok to control.tinybouncer.command role=operator session=…
Endpoint control.tinybouncer.command session=… ended after 1 messages
```

`ended before any message` instead, logged as an error, means the requirement failed or the peer
quit; `Door pid=… refused: it named nothing served to it`, an error too, that the peer asked for an
access it may not have. A call refused for who asked, such as `Served approveProposal notPermitted`,
`agentAccessOff` or `rateLimited`, is logged as an error. No line holds what a request carried. The
app's **Recent flows** goes through the same door to the `flows` endpoint.

To watch these lines:

```text
log stream --predicate 'subsystem == "com.tinybouncer" AND category IN {"service", "xpc", "client", "store"}'
```

To remove it:

- **Remove Filter** (in the **Actions** menu) removes the filter configuration; the network is unfiltered again at once.
- **Uninstall Tiny Bouncer…** (in the **Actions** menu) removes the filter configuration, then asks macOS to deactivate the
  system extension, says when a restart is needed to finish, and then that the app can be moved to
  the Trash.
- Moving the app to the Trash alone is not enough: in a test install the filter stayed on and the
  extension active while the app sat in the Trash. Use **Uninstall Tiny Bouncer…** first, or
  remove the filter in System Settings > Network > Filters.

The app keeps a group container under `~/Library/Group Containers`, named after your team
identifier and `com.tinybouncer`, and its sandbox container in
`~/Library/Containers/com.tinybouncer.app`; delete both after uninstalling if you want nothing
left behind. The system extension runs as root, so its copy of the group container is in the root
user's home folder, and so is its own container,
`/private/var/root/Library/Containers/com.tinybouncer.app.extension`, which holds the policy
database under `Data/Library/Application Support/Tiny Bouncer`.
To install a newer build over an older one, raise `CURRENT_PROJECT_VERSION` in
`Apps/Config/Shared.xcconfig`: macOS replaces an active system extension only when its version
changes. Copy the new build over the old one, open it and click **Install Filter**; the app shows
"Updating the filter…" while macOS replaces the extension, and says "Restart the Mac to finish
updating the filter." when the replacement finishes only after a restart. When the app finishes an
install by itself, such as at the first launch after that restart, it leaves a filter that is
already installed as it is, so a kept filter does not start a new countdown.

If the extension runs and the filter is on but the app cannot reach it after several tries, and
the look-up still lists the older version as waiting to be uninstalled, the window says "Restart
the Mac to finish the update". macOS registers the extension's connection name, and after a
replacement it can keep pointing at the old copy until the restart; the app does not try to repair
it, because asking again for the same version changes nothing and removing the filter did not help.

### The app as a client

The app is a thin client of the same Control API: it keeps one connection for as long as it runs,
asks the door for the `app` access, and is served as `admin` because the extension's table gives
that to the app's signature, never because of anything the app sends. Each thing it does is one
call, and it decides no policy. Under its name the window says whether it reaches the extension:
**Connected to the extension**; **Connecting to the extension…**, while Setup shows the filter on
and no call has got through yet, as while the extension starts or is replaced; **Cannot connect to
the extension**, when that lasts through five checks in a row; **Extension not running**, when
there is no connection and Setup does not show the filter on, because the extension is not running
or the system did not let the app through its requirement (the extension's `xpc` log says which); **The extension refused this app**, when the door has no
endpoint for it; **The extension is from another release**, when it cannot read the answers; or
**This copy cannot reach the extension**, for a build not signed by a team, such as `make app`,
which never connects. It checks again by itself, one call at a time on its one connection: at once
when Setup shows the extension activated or replaced or the filter saved or kept, and when the app
becomes active; and while Setup shows the filter on but there is no connection, after 1, 2, 4, 8
and 16 seconds and then every 30 seconds, as long as a window can be seen.

The app's window has a source-list sidebar with **Overview**, **Activity**, **Rules**, **Requests**
and, until setup is over, **Setup**, which the window then opens on. Setup is an assistant with one
decision per screen and a step indicator: welcome, install the filter, approve it in System Settings
(it moves on by itself), keep the filter, read what the mode does for a connection no rule covers
(Quiet is recommended: apps you can trust connect without asking, and Tiny Bouncer asks only about
unsigned or untrusted code; Alert asks about every new connection; the screen only explains, and a
new install starts in Quiet), and connect an agent (optional: copy the MCP entry, or "Maybe Later"). What shows follows what macOS
and the extension report; only the welcome, the mode and the agent screen being done are kept
between runs. A person whose setup was complete before the assistant never sees it. The filter's
state, the connection and the install, remove and uninstall actions are in the toolbar.

Cmd-K (View, Command Palette) opens a command palette over the window: type to find an action,
Up and Down to move, Return to run it, Escape to close. It offers going to a page, pausing or
resuming the filter, switching the mode, turning agent access and agents' narrow allows on or off,
copying the MCP setup, and installing, removing or uninstalling the filter, each only when it
applies now; `app:name` or `host:name` offers showing Activity filtered that way. Each runs the
action the window already has, with the same Touch ID or password and confirmations.

A page with nothing to list says so and offers the next step: Requests with none waiting (and when
the last was settled, or that agent access is off), Activity with no flows, with a filter that matches
none or with every app hidden, Rules with none of your own (the built-in ones still apply), and
Overview when the app cannot reach the extension. Lines that describe a problem end in what to do.

The **Requests** page lists the proposals waiting for a person, newest first, and the latest
resolved ones under **Resolved**. The extension has no event stream yet, so for as long as the app
runs, whatever the window shows, it reads the proposals every 15 seconds over its one connection,
and the status after them while that read got through; while it does not reach the extension it
waits twice as long after each failed read, up to two minutes, and a copy that cannot connect never
asks. Those reads leave the connection checks above to themselves: a failed read of the proposals
does not count towards **Cannot connect to the extension**. Opening the window, a page or the
menu-bar item reads at once. Each proposal shows every change in plain words (a rule added, changed or removed, with the rule as it is now; a mode change;
a pause; agent access on), that it widens access, which is why it is a proposal at all, when it was
asked and when it expires. Who asked is in two parts kept apart: what the extension verified (the
name, and from the audit entry that filed it the kind, role, user and signature) and what the
requester only claimed about itself, which nothing checks. Everything a caller could have chosen,
such as paths, hostnames, notes, names and the reason, is escaped, and shown in a monospaced font
apart from the app's own words, never in a button. Notes and the reason are shortened when long;
what a rule acts on (program, remote, signature) is shown whole, since its end often decides. **Reject** closes a proposal
without changing anything.

While proposals wait, a section above the page, on every page, says how many and shows the newest in
short: each field its change acts on, whole, and who asked as the extension verified it, with
**Reject**, **Approve…** and **Show All**, which opens Requests. What the requester only
claimed and its reason are left to Requests, and a proposal of several changes is approved there.
Each proposal, in short and in full, says when it expires, and one whose single change ends by
itself (a rule that lasts until a time, until the program quits or until you log out, or a pause)
says so first, such as "Until 14:30 today", since a time-limited allowance is the common, low-risk
case.
The Requests row's badge and the Dock icon's badge carry the number waiting, and the window opens
on Requests when any wait and setup is complete.

The app also has a menu-bar item, its icon faint unless the filter is on and the extension says it
runs, with the number of proposals waiting beside it. Its popover shows, top to bottom: the state in
a few words (**Connected and filtering**, **Filter paused**, **Filter off**, **Connecting…** or
**Cannot connect**); **Keep Filter** while the countdown runs; every waiting proposal in short with
**Reject** and **Approve…**; the mode and the filter; agent access; the counters; and **Open Tiny
Bouncer** and **Quit**. Approve… there opens the proposal in the window, outlined, and approving
happens there, since whether macOS shows the Touch ID prompt reliably over a menu-bar popover has
not been tried. The mode, Pause and turning agent access on ask for Touch ID or the password from
the popover itself; that too has not been tried on a Mac, and if the prompt cannot appear nothing
is sent.

The mode is a segmented control with the service's four modes, **Quiet** (`alertOnRisk`),
**Alert**, **Allow unknown** (silent allow) and **Deny unknown** (silent deny), and one line on what the selected one is meant to
do and that this build does not enforce it yet: it asks nobody and allows and logs such
connections. Overview words the mode the same way, one row per field. A change is the one `setMode` call, asked first as a dry
run: the app is served as `admin`, so the service would make even a widening change at once, and
only a move its dry run calls tightening is sent without Touch ID or the password. A cancel sends
nothing after the dry run. Under it the filter row says whether the filter runs or is paused, and
until when, with **Pause** for 5, 15, 30 or 60 minutes, which asks for Touch ID or the password
the same way, since a pause allows every connection, and **Resume**, which asks nothing. The
extension records a pause; this build's filter does not follow it yet, and the row says so.

Beside the agent access switch, **Copy MCP Config** copies the entry an agent needs, for the
`tinybouncer-mcp` in this copy of the app, its path taken from where the app runs:

```json
{
  "mcpServers" : {
    "tinybouncer" : {
      "command" : "/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer-mcp"
    }
  }
}
```

A row of counters shows the connections allowed and dropped since the extension started, read from
its recent flows each time the popover opens, and the number of rules; the extension counts no
would-drop verdicts yet, so there is no such counter, and one not read is left out. The counts are
short in the locale's own compact form (`262K`, `1.2M`), with the whole number in the tooltip and
for VoiceOver, and a line under them says from when they run (`since 21:15`, `since yesterday
21:15`, `since 9 Dec`), as far back as the extension started; an older extension that does not say
shows no such line.

Closing the window leaves the app running in the menu bar. A countdown that runs then still removes
the filter at its end unless it is kept, from the popover or the window, and quitting during it
removes the filter first, as before.

When a new proposal arrives while the window is not in front, the app posts a notification: the
title in its own words, the body the changes in a few words and the requester's name as the
extension verified it, escaped and cut to 40 characters; nothing the requester only claimed, and
not its reason. More than three at once share one notification. Clicking it opens the window on
that proposal; it has no Approve button, since approving needs Touch ID or the password in the app.
The app asks for permission the first time it has a proposal to announce, not at launch; proposals
already waiting when the app starts are shown, not announced. Local notifications need no
entitlement, so the sandboxed app needs none added.

**Approve…** first opens a sheet that states what approving would allow: a short checklist, a green
check or an orange caution per line (one host or many, one port or any, TCP or UDP, when it ends,
which program, and whether the extension verified who asked), then one sentence such as
"ABCDE12345/com.example.app may reach api.example.org:443 for 1 hour". The lines come from the
proposal's own rule and are escaped like the rest; the sheet's **Approve…** or **Cancel** follows.
Approving reads the proposal again, as `tinybouncer proposals approve` does, and refuses one that
no longer waits or holds a change this release cannot read. Then macOS asks for Touch ID or the
account password, with a reason in the app's own words that counts the changes and names their
kinds, such as "“Tiny Bouncer” is trying to approve a proposal with 2 changes: add a rule and turn
agent access on"; nothing the requester wrote is in it. Only when that succeeds does the app send
`approveProposal`. A cancel, a failure, or a Mac that cannot ask sends nothing. Rejecting asks for
nothing, since it cannot widen access. The check is LocalAuthentication's
`deviceOwnerAuthentication`; Apple's documentation also lets a paired Apple Watch satisfy it, which
has not been tried here.

What that check proves is narrow. It gates the app's own button, so a click nobody made, such as one
another program synthesizes, does not approve anything without the owner's finger or password. It
proves nothing to the extension: the service still trusts every `admin` connection, and what keeps
other code from getting one is the door, which serves `admin` only to code signed as the app by the
same team. A build of the app signed by that team without this check, or code that can drive the app
some other way, is not stopped by it. That the prompt appears from the sandboxed app has not been
tried on a Mac yet; if it cannot appear, nothing is approved.

**Overview** shows the filter and the mode in plain words (Quiet is marked as recommended), and anything wrong with what the
extension serves. When it could not read its saved policy (see [The policy store at
start](#the-policy-store-at-start)), the toolbar, Overview and Requests say what that means:
no saved rules or proposals, alert mode, agent access off, and every change refused, approving and
turning agent access on included, until the extension starts with a policy it can read; and what
the person can do for the reason it gives, such as installing the newer release that wrote the
file. Nothing in the app can repair the file, since the extension refuses every change then. Audit
log entries that cannot be read are reported as such: the rules still apply.

The **Rules** page lists the person's own rules, read only, with each cell a caller could have
chosen escaped as in Proposals; changing rules stays with `tinybouncer rules` and proposals. Below
them a **Built in** section lists the [built-in rules](#built-in-rules), a lock and one plain
sentence each under headings the app keeps, read only except an On/Off switch. Switching one off
asks you to confirm in a sentence and is sent at once; switching one on lets more traffic through,
so it asks for Touch ID or the password first, as approving does. Built-in rules are not in the
rule count the menu-bar item shows. The section groups the rules under headings such as Name lookups, This Mac and Software
updates, with the sentence the app keeps for each.

Overview also has the **Agent access** switch, which shows what the extension last reported,
never what was clicked. Turning it off is sent at once; turning it on, after `tinybouncer agents off`
for example, asks for Touch ID or the password first, as approving does, and a cancel leaves it off.
An extension that does not report agent access, or reports a value this release does not know, is
never shown as on, and the switch is not offered then.

Beside it, in Overview and the menu-bar item, is the **Agents may allow narrowly** switch,
which works the same way for [narrow allows by agents](#design-rules): off by default, turning it on
asks for Touch ID or the password, turning it off is sent at once.

When an agent makes a narrow allow on its own, the app tells you in a system notification with an
**Undo** button, naming the program, the host, the port and how long, escaped, and the menu-bar item
lists every one still in force with the minutes left and its own Undo. Undo removes the rule at
once and asks for no Touch ID, since it only takes traffic away. The app finds them by reading the
agent's enabled rules on each poll, which stays right when a rule is removed elsewhere, and the
audit log only for a rule it has not seen: the entry with the reason `narrowAgentAllow` tells a
rule made on its own from one you approved. A notice is posted once per rule, also for one made
while the app was closed that is still in force.

### Quiet mode

`alertOnRisk`, shown as **Quiet**, sits between `alert` (ask about every new connection) and
`silentAllow`: widening from `alert` to it, or from it to `silentAllow`, needs a person. A
connection no rule covers, or an ask rule covers, is asked about only when the extension finds its
program risky from the code identity lookup (`ExtensionLogic/ProgramRisk.swift`); the Core verdict
reads that fact on the connection and never looks anything up. A rule that allows or denies decides
as in any mode.

| The lookup found | Risky |
| --- | --- |
| Apple platform binary or Apple-signed tool, Developer ID, Mac App Store (also an update of a rule's program) | no |
| Script interpreter | no |
| No signature, ad-hoc only, development, enterprise or TestFlight anchor | yes |
| Signature that does not hold, file changed on disk, a `com.apple.` name Apple did not sign, a debugger attached | yes |
| Identity, or an ad-hoc hash, that differs from what a rule recorded (not asked yet: the extension does not hold what a rule recorded) | yes |
| Process gone, executable unreadable, no audit token, failed lookup, or no lookup in time | no: nothing an alert could name, so allowed and logged as before |

In this mode the filter waits for the lookup of every new program, as it does when a rule names a
program. `explainVerdict` does not know a program's risk, so for a connection no rule covers it
answers as for a trusted program.

### Connection alerts

In a build that enforces (`TinyBouncerEnforcePolicy`), a connection the rules answer "ask" for, an ask rule
or alert mode with no rule, is held while the app runs and a person can answer it. In Quiet mode
(`alertOnRisk`) a connection no rule covers, or an ask rule covers, is held only when its program is
risky (see below) and is otherwise allowed and logged, as in `silentAllow`. The app shows a
floating panel at the top right, above other windows, that never takes focus: the program as the
extension verified it (Apple's own programs are labelled), the host or address, the port and the
protocol, all escaped, and how many connections wait. Several alerts queue in it, oldest first;
the menu-bar item and the Dock badge count them with the proposals, and a notification says so when
the panel cannot be seen. Its buttons ignore input for the first second each alert is shown. Return
and Space answer nothing; Escape, once the panel has been clicked, denies this connection once.

Choose a host (this host, the whole domain where one is known, any server), a port and how long
(once, 1 hour, until the program quits, always), then **Deny** or **Allow**. The defaults are Allow,
this host, this port, always; Deny is one click, and Escape denies once. Only an allow that is broad
(the whole domain, any server, any port) asks for Touch ID or the password first; a deny and an
allow of one host and port do not, however long it lasts. The
app sends one `answerAlert` call, and the extension makes the rule from the alert's own facts, so
the app cannot name another program than the one waiting.

If nobody answers within 30 seconds (8 for UDP) the connection is allowed and logged
(`reason=noAnswer`), and the place is not asked about again for ten minutes. Nothing is held while
the app is not running (`reason=noAppToAsk`), for a program nothing can name, when too many alerts
are open, or in a build that only shadows, where the line says `reason=ask`. Only the app sees and
answers alerts; no MCP tool or command does. The app tells the extension it is there by waiting on
the extension for a change to the alerts, which is not a Control API call.

## Try the command-line tool

The `tinybouncer` the development app embeds, `/Applications/Tiny Bouncer.app/Contents/MacOS/tinybouncer`,
runs every command against the extension's policy (see [The Control API over
XPC](#the-control-api-over-xpc)). A `tinybouncer` built with `swift build` is not signed by a team
and never connects: `tinybouncer schema` works, `tinybouncer mcp` starts but answers every tool
call with an `unavailable` error, and every other command reports that the extension is not
running. To try the commands without the development build, run `tinybouncer-demo` from the repository: the same
commands, answered by an in-process fake of the extension that serves a fixed, fictional demo
policy. It is for trying things out and is never packaged; `tinybouncer` and `tinybouncer-mcp`
contain neither the fake nor its data, and `make check` fails if they ever depend on it.

```sh
swift run --quiet tinybouncer-demo status
```

```text
Filter           running
Mode             alert
Agent access     on
Narrow allows    off: every allow an agent asks for waits for a person
Active profile   Work
Extension        healthy
API version      1
Product version  0.0.0-fake
```

```sh
swift run --quiet tinybouncer-demo rules list
```

```text
ID                                    ACTION  PRIORITY  STATE     PROCESS                         REMOTE                       TRAFFIC         ORIGIN     NOTES
6F0C6E2A-0B1D-4B8E-9C11-000000000001  allow             active    EXAMPLE123/com.example.browser  any                          tcp out 80,443  user       Web browsing
6F0C6E2A-0B1D-4B8E-9C11-000000000002  deny    high      active    any                             domain tracking.example.net  any in+out any  blocklist
6F0C6E2A-0B1D-4B8E-9C11-000000000003  allow             active    EXAMPLE123/com.example.app      192.0.2.0/24                 tcp out 8443    alert
6F0C6E2A-0B1D-4B8E-9C11-000000000004  allow             active    /usr/local/bin/example-sync     api.example.org              tcp out 443     agent      Suggested by an agent
6F0C6E2A-0B1D-4B8E-9C11-000000000005  deny              disabled  any                             2001:db8::/32                udp in any      import
```

| Command | What it does |
| --- | --- |
| `tinybouncer status` | Whether the firewall is filtering, its mode, whether agents have access, active profile, extension health and versions |
| `tinybouncer version` | The release the extension is and the Control API version it speaks; `--version` is the tool's own |
| `tinybouncer rules list` | The rules, oldest first, with protocol, direction and ports in one column (`tcp out 443`) and `high` priority marked. A [built-in rule](#built-in-rules) shows `built in` as its origin. Filter with `--action allow\|deny\|ask`, `--origin user\|alert\|agent\|import\|blocklist\|builtIn`, `--enabled` or `--disabled`; filters combine |
| `tinybouncer rules show <id>` | Every field of one rule, with the revision that `rules update` and `rules remove` need, and the owner and lifetime the list leaves out |
| `tinybouncer rules add --file <path>` | Add the rule in a JSON file (`-` for standard input), or propose it when it would let more traffic through |
| `tinybouncer rules update <id> --if-revision <n>` | Change a rule: `--enable`, `--disable`, `--notes <text>`, or `--file` with a JSON `set` object; proposed when it would let more traffic through. For a built-in rule only `--enable` and `--disable` are possible, and the command line, which is an `operator`, is refused them |
| `tinybouncer rules remove <id> --if-revision <n>` | Remove a rule, or propose removing it when that would let more traffic through; a built-in rule cannot be removed |
| `tinybouncer rules explain --host <name> \| --ip <addr> --port <n>` | What the firewall would do with a connection now and why: the deciding rule, mode or filter, the rules that lost and the step each lost on, and the rules not in force that would cover it. Describe the app with `--app <code ID or /path>`, and the traffic with `--protocol tcp\|udp`, `--direction out\|in` and `--owner me\|system\|otherUser`; exits 0 whatever the verdict |
| `tinybouncer rules export [--output <path>]` | The rules as a `.tinybouncer-rules` file, on standard output or in `<path>`; see [Rules files](#rules-files). Built-in rules are left out, and the command says how many |
| `tinybouncer rules import <path>` | Add the new rules of a `.tinybouncer-rules` file at once, or propose them all as one change when any would let more traffic through |
| `tinybouncer mode set <mode>` | Set the mode, `silentDeny`, `alert`, `alertOnRisk` or `silentAllow`: made at once toward `silentDeny`, proposed otherwise |
| `tinybouncer filter pause --minutes <n>` | Allow every connection for 1 to 1440 minutes; proposed unless the firewall gives you a person's role |
| `tinybouncer filter resume` | End a pause now; no command turns the filter off |
| `tinybouncer agents narrow on\|off` | Let agents make a narrow allow at once, or ask a person first again; on is proposed unless you are a person |
| `tinybouncer agents off` | Refuse every call from the MCP server, reads included, until a person turns agent access on; made at once |
| `tinybouncer agents on` | Let AI agents use the MCP server again; proposed unless the firewall gives you a person's role |
| `tinybouncer proposals list` | The proposals, oldest first, with who asked, until when, and their changes in a few words. Filter with `--status pending\|approved\|rejected\|expired` |
| `tinybouncer proposals show <id>` | Who asked, their reason labelled as their words, and every change in full |
| `tinybouncer proposals approve <id>` | Make every change of a pending proposal, or none; needs the `editor` role |
| `tinybouncer proposals reject <id>` | Close a pending proposal without changing anything; needs the `editor` role |
| `tinybouncer audit` | The audit log, newest first: when, who (verified name, kind and role), what, how it came out, the rule and proposal, and what the caller claimed to be. Filter with `--since <date or 24h>`, `--actor <name>`, `--session <id>` and `--limit <n>`, and read older entries with `--before <id>`; `--verbose` shows each entry in full |
| `tinybouncer schema` | The Control API's JSON Schema, byte for byte the committed file, or with `--rules-file` the rules file's; works without the extension |
| `tinybouncer mcp` | The MCP server for AI agents; see [Use with AI agents](#use-with-ai-agents) |

`tinybouncer --help` and `tinybouncer help <subcommand>` show every option.

Output is a table on a terminal and JSON, in the Control API's encoding, with `--json` or when
standard output is not a terminal. Errors go to standard error, in JSON mode as the Control API's
error object:

```sh
swift run --quiet tinybouncer status --json
```

```text
{
  "code" : "unavailable"
}
```

Exit codes, defined in
[`Sources/TinyBouncerCLI/ExitStatus.swift`](Sources/TinyBouncerCLI/ExitStatus.swift):

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Other failure |
| 2 | Usage error |
| 3 | Not permitted |
| 4 | Filed as a proposal that needs a person's approval; nothing changed yet. The answer goes to standard output, as for 0 |
| 5 | Extension not running |
| 6 | Too many changes in a minute; nothing changed. Standard error says when to try again |

### Explaining a verdict

`rules explain` asks what the firewall would do with a connection that need not exist, from the
same evaluation that decides real ones. A rule about a code ID does not cover a connection
described only by its path, nor the reverse. In the demo, the blocklist rule beats the browser's
allow rule:

```sh
swift run --quiet tinybouncer-demo rules explain --app EXAMPLE123/com.example.browser --host ads.tracking.example.net --port 443
swift run --quiet tinybouncer-demo rules explain --ip 2001:db8::5 --port 53 --protocol udp --direction in --owner system
```

```text
Verdict     deny
Decided by  rule 6F0C6E2A-0B1D-4B8E-9C11-000000000002, revision 1
Mode        alert
Filter      running

Other rules that cover it, best first:
ID                                    REVISION  ACTION  LOST ON
6F0C6E2A-0B1D-4B8E-9C11-000000000001  1         allow   priority
```

`LOST ON` is the first precedence step on which the deciding rule beats that one. The second
command finds no rule in force, so the mode decides, and lists the demo's disabled rule as one
that would cover the connection.

### Changing rules

Each change is one Control API call, and the service decides what happens to it. A change that only
takes traffic away (adding a deny rule, disabling or removing an allow rule) is made at once. One
that may let more traffic through is filed as a proposal that a person must approve, and the command
exits with 4. `--why <text>` says why, for the person who reads the proposal; `--dry-run` says
whether the change would be made or proposed, and changes nothing. `rules update` and `rules remove`
take the revision `rules show` reports, and change nothing if the rule has changed since.
The one exception is a narrow allow from a caller below `editor` while a person has allowed agents
to allow narrowly (see the first section): it is made at once.

A caller below `editor`, such as an agent or this tool running as one, may make at most 30 changes,
dry runs included, in any minute. The next is refused with exit code 6 and when to try again, and
the audit log records once a minute that the caller reached the limit. A person is never limited.

`rules add` reads one JSON object: `definition`, the rule's criteria as in the Control API's schema,
and optionally `lifetime`, `enabled` and `notes`: the keys of the `addRule` call without `call`,
`rationale` and `dryRun`, which are the command's to give. A key this
release does not know is refused, never skipped. Two fictional examples are in
[`docs/examples`](docs/examples). It takes one rule, not a rules file: `rules import` takes those
(see [Rules files](#rules-files)).

In `tinybouncer-demo` a change lasts for one command: each run starts again from the demo policy,
so a rule added by one command is gone by the next `rules list`. The commands below run from the
repository root; the comment gives the exit code of the ones that do not exit with 0.

```sh
swift run --quiet tinybouncer-demo rules show 6F0C6E2A-0B1D-4B8E-9C11-000000000001
swift run --quiet tinybouncer-demo rules add --file docs/examples/deny-ads.json --why "Fictional ad network"
swift run --quiet tinybouncer-demo rules add --file docs/examples/allow-updater.json --dry-run
swift run --quiet tinybouncer-demo rules add --file docs/examples/allow-updater.json  # exits 4
swift run --quiet tinybouncer-demo rules update 6F0C6E2A-0B1D-4B8E-9C11-000000000001 --if-revision 1 --disable --why "Not used"
swift run --quiet tinybouncer-demo rules remove 6F0C6E2A-0B1D-4B8E-9C11-000000000002 --if-revision 1  # exits 4
```

The fourth line is filed as a proposal for a person; ids and times differ on each run:

```text
Proposed: a person must approve this change before it takes effect; nothing changed yet.
Proposal 2B1F0E57-3C1D-4D6A-9E0B-7A51C1D2E3F4 waits until 2026-12-10T09:00:00Z.
Audit entry 8D2C4F6A-1B3E-4A5C-8D7E-9F0A1B2C3D4E.
```

The mode and the filter change the same way, with `--why` and `--dry-run`. A move toward
`silentDeny` and a resume are made at once; any other move of the mode, and every pause, is filed
as a proposal. A pause filed as a proposal starts when a person approves it.

```sh
swift run --quiet tinybouncer-demo mode set silentDeny --why "Lock down"
swift run --quiet tinybouncer-demo mode set silentAllow  # exits 4
tinybouncer-demo mode set alertOnRisk  # exits 4
swift run --quiet tinybouncer-demo filter pause --minutes 30 --why "Installing an update"  # exits 4
```

`agents off` and `agents on` switch agent access the same way. While it is off, every call from the
MCP server is refused, `status` included, and nobody else is affected; `tinybouncer status` shows
it. Turning it off is made at once, by anyone with the `agent` role or more. Turning it on is filed
as a proposal unless you have a person's role, and no MCP tool turns it on or off. A proposal filed
before it was turned off can still be approved.

```sh
swift run --quiet tinybouncer-demo agents off --why "Away for the weekend"
swift run --quiet tinybouncer-demo agents on  # exits 1
```

The second line exits with 1 because agent access is on already in the demo policy.

`agents narrow on` and `agents narrow off` switch whether agents may make a narrow allow on their
own (see the first section). Turning it off is made at once; turning it on is filed as a proposal
unless you have a person's role. `status` shows it as `Narrow allows`.

```sh
swift run --quiet tinybouncer-demo agents narrow on  # exits 4
swift run --quiet tinybouncer-demo --as editor agents narrow on
```

### Proposals

A proposal holds changes that an agent, or this tool running as one, asked for and a person has to
decide. `proposals show` gives everything needed to decide: who asked, when it expires, each change
in full, and the reason, labelled as the requester's own words, since anyone can write anything
there.

```sh
swift run --quiet tinybouncer-demo proposals list
swift run --quiet tinybouncer-demo proposals show 6F0C6E2A-0B1D-4B8E-9C11-000000000101
swift run --quiet tinybouncer-demo proposals approve 6F0C6E2A-0B1D-4B8E-9C11-000000000101  # exits 3
```

```text
ID            6F0C6E2A-0B1D-4B8E-9C11-000000000101
Status        pending
Requested by  example-agent
Created at    2026-01-01T05:00:00Z
Expires at    2099-01-01T00:00:00Z

Reason given by example-agent:
  Fictional demo proposal: the example backup tool uploads to backup.example.org.

Change 1 of 1: add a rule
ACTION  PRIORITY  STATE   PROCESS                        OWNER  REMOTE              TRAFFIC      LIFETIME  NOTES
allow             active  /usr/local/bin/example-backup  me     backup.example.org  tcp out 443  forever   Nightly backup
```

Approving and rejecting need the `editor` role, which the extension gives only to a person, so the
last line exits with 3.

`tinybouncer-demo` runs every command as `agent`, as the extension will run `tinybouncer`. To try
what another role may do, put `--as reader|agent|operator|editor|admin` before the command. Only
the demo tool has `--as`: `tinybouncer` refuses it as a usage error, since the real role comes from
the system extension, which decides it from the calling program. `mcp` always runs as `agent`
and refuses `--as`.

```sh
swift run --quiet tinybouncer-demo --as editor proposals approve 6F0C6E2A-0B1D-4B8E-9C11-000000000101
swift run --quiet tinybouncer-demo --as reader rules add --file docs/examples/deny-ads.json  # exits 3
```

```text
Proposal 6F0C6E2A-0B1D-4B8E-9C11-000000000101 is approved now. Rules it changed:
ID                                    ACTION  PRIORITY  STATE   PROCESS                        REMOTE              TRAFFIC      ORIGIN  NOTES
63075028-1BC7-4F2B-83EC-6A1CD8A2D19A  allow             active  /usr/local/bin/example-backup  backup.example.org  tcp out 443  agent   Nightly backup
Audit entry 4356F9DA-B746-420D-8401-9FCEBD7CD365.
```

A change from a newer release that this one cannot read is shown as
`unknown change`, and `proposals approve` refuses such a proposal without approving it: it could not
show everything approving would change. To check that, it reads the proposal first, which makes it
the one command that sends two calls (`getProposal`, then `approveProposal`).

### Audit log

`tinybouncer audit` lists every change made, proposed or refused and every proposal approved,
rejected or expired, newest first, 100 unless `--limit` says otherwise. `--since` takes a date
(`2026-12-01`), a time (`2026-12-01T09:00:00Z`) or how long ago (`90s`, `30m`, `24h`, `7d`). The
table shows ids in full, so they can be copied into `rules show` and `proposals show`. The last
column, `CLAIMS TO BE`, is the name and version the caller gave for itself, which nothing checks.
`--verbose` shows each entry under three headings: `Verified` by the extension, `Observed (best
effort)`, which a process can hide or fake, and `Claimed`. When older entries pass the same
options, the last line names the entry to continue from: run `audit` again with `--before <id>`
(`auditPage.nextBefore` in `--json`).

A damaged audit log does not take the rules down. Entries that cannot be read are left as they
are and counted, never skipped silently: `audit` says below the table how many in the part of the
log it shows cannot be read (`auditPage.unreadable` in `--json`), and `status` shows an `Audit log`
line saying it is damaged while the rules still apply. New entries are still recorded.

```sh
swift run --quiet tinybouncer-demo audit --limit 2
swift run --quiet tinybouncer-demo audit --before 6F0C6E2A-0B1D-4B8E-9C11-000000000402
swift run --quiet tinybouncer-demo audit --verbose
```

The demo's log starts on each run with three fictional entries, like the rest of its state. The
first command prints:

```text
TIME                  ACTOR          KIND  ROLE    ACTION           RESULT    RULE                                  PROPOSAL                              CLAIMS TO BE
2026-01-01T05:00:00Z  example-agent  mcp   agent   addRule          proposed                                        6F0C6E2A-0B1D-4B8E-9C11-000000000101  Example Agent 1.0
2026-01-01T03:00:00Z  cli            cli   editor  approveProposal  applied   6F0C6E2A-0B1D-4B8E-9C11-000000000004  6F0C6E2A-0B1D-4B8E-9C11-000000000102
Older entries: run again with --before 6F0C6E2A-0B1D-4B8E-9C11-000000000402 and the same options.
```

## Rules files

A `.tinybouncer-rules` file holds rule definitions to share between Macs or keep in version
control. Each entry needs only a `definition`; `notes` defaults to empty, `enabled` to `true` and
`lifetime` to `forever` (the other choice is `{"until": "<date>"}`). A file never says who made a
rule, when, or for which profile: the Mac that imports it decides that. The format is
`RulesFile` (`Sources/ControlAPI/RulesFile.swift`), with its JSON Schema in
[`Schemas/tinybouncer-rules.schema.json`](Schemas/tinybouncer-rules.schema.json), which
`tinybouncer schema --rules-file` prints.

```json
{
  "$schema" : "https://raw.githubusercontent.com/nkootstra/tinybouncer/main/Schemas/tinybouncer-rules.schema.json",
  "format" : "tinybouncer-rules",
  "formatVersion" : 1,
  "rules" : [
    {
      "definition" : {
        "action" : "allow",
        "direction" : "outgoing",
        "owner" : "me",
        "ports" : [
          "443"
        ],
        "priority" : "normal",
        "process" : {
          "codeID" : "EXAMPLE123/com.example.browser"
        },
        "protocol" : "tcp",
        "remote" : {
          "domain" : "example.com"
        }
      },
      "enabled" : true,
      "lifetime" : "forever",
      "notes" : "Web browsing"
    },
    {
      "definition" : {
        "action" : "deny",
        "direction" : "both",
        "owner" : "anyone",
        "ports" : "any",
        "priority" : "high",
        "process" : "any",
        "protocol" : "any",
        "remote" : {
          "ip" : "192.0.2.0/24"
        }
      },
      "enabled" : false,
      "lifetime" : {
        "until" : "2027-01-15T08:00:00Z"
      },
      "notes" : ""
    }
  ]
}
```

A file is read strictly: a key or value this release does not know, another `format` or a newer
`formatVersion` refuses the whole file, naming where, such as `rules[1].definition.remote`. No
rule is skipped, since skipping a deny rule would let its traffic through. A file holds at most
10,000 rules, and the firewall keeps no more than that: adding one more is refused. A `codeID` is
`<team id>/<signing id>` with a ten-character team id, `apple/<signing id>` or `cdhash/` and 40
lowercase hexadecimal digits; any other spelling, a lowercase team id or uppercase hex included,
is refused rather than corrected. See [docs/compatibility.md](docs/compatibility.md#rules-files).

`tinybouncer rules export` writes the rules as such a file, sorted so the same rules give the same
file. A rule of one profile, or one that lasts until an app quits or the user logs out, cannot be
written without changing what it covers: it is left out and its id named on standard error.
`tinybouncer rules import <path>` (`-` for standard input) only adds rules, with origin `import`.
An entry with the definition, lifetime and enabled state of a rule there already is skipped and
counted; one with the definition of a rule but another lifetime or enabled state refuses the whole
import, as does a file with nothing new or more rules than the firewall keeps. When every new rule
only takes traffic away, they are added at once in one change. Otherwise the whole import is filed
as one proposal, exit code 4, and a person's approval adds them all or none. `--why` and
`--dry-run` work as for the other changes. The file goes in one request, which may be at most
64 KiB, so a large export must be imported in parts. Two fictional files are in
[`docs/examples`](docs/examples):

```sh
swift run --quiet tinybouncer-demo rules export
swift run --quiet tinybouncer-demo rules import docs/examples/blocklist.tinybouncer-rules --why "Fictional blocklist"
swift run --quiet tinybouncer-demo rules import docs/examples/shared.tinybouncer-rules --dry-run
swift run --quiet tinybouncer-demo rules import docs/examples/shared.tinybouncer-rules  # exits 4
```

The second line adds the deny rule for `ads.example.net` and skips the other, which the demo has:

```text
ID                                    ACTION  PRIORITY  STATE   PROCESS  REMOTE                  TRAFFIC      ORIGIN  NOTES
32007CAE-CD4D-4188-80FD-8912459B2F95  deny              active  any      domain ads.example.net  any out any  import  Fictional ad network

Imported 1 rule.
Skipped 1 rule there already.
Audit entry 44922A51-CA74-426B-A218-1C6871AFD65C.
```

## Use with AI agents

`tinybouncer mcp` runs an [MCP](https://modelcontextprotocol.io) server over standard input and
output; the `tinybouncer-mcp` executable is the same server on its own. It is a client of the
Control API like the command-line tool and always runs with the `agent` role: an agent can read
everything and tighten policy on its own, and anything that may let more traffic through waits for
a person's approval.

The server the development app embeds answers from the extension's policy (see [The Control API
over XPC](#the-control-api-over-xpc)); one built with `swift build` answers every tool call with
an `unavailable` error. To try the server without the development build, use
`tinybouncer-demo mcp`: the same server, answering from the fictional demo policy, with
instructions that tell the agent the data is fictional.
There is no installer: build with `swift build` and point the agent at the executable by its
absolute path. In a project's `.mcp.json`:

```json
{
  "mcpServers": {
    "tinybouncer-demo": {
      "command": "/absolute/path/to/tinybouncer/.build/debug/tinybouncer-demo",
      "args": ["mcp"]
    }
  }
}
```

or, for Claude Code, from the repository root:

```sh
claude mcp add tinybouncer-demo -- "$PWD/.build/debug/tinybouncer-demo" mcp
```

Each tool makes exactly one Control API call, and its arguments are that call's parameters:

| Tool | Call | What it does | Read-only |
| --- | --- | --- | --- |
| `get_status` | `getStatus` | Whether the firewall is filtering, its mode, active profile, extension health and versions | Yes |
| `list_rules` | `listRules` | The rules, oldest first, optionally only those with a given `action`, `origin` or `enabled` | Yes |
| `get_rule` | `getRule` | One rule by `id` | Yes |
| `list_proposals` | `listProposals` | Proposals waiting for a person or resolved, optionally only those with a given `status` | Yes |
| `get_proposal` | `getProposal` | One proposal by `id`, with its changes and rationale | Yes |
| `list_audit` | `listAudit` | The audit log, newest first, optionally `since` a moment, by one `actor` or `session`, at most `limit` entries, older than the entry `before` | Yes |
| `explain_verdict` | `explainVerdict` | What the firewall would do now with a connection described by `codeID` or `path`, `hostname` and/or `address`, `port`, `protocol`, `direction` and `owner`, and why | Yes |
| `export_rules` | `exportRules` | The rules as a rules file, with the ids of those a file cannot hold | Yes |
| `add_rule` | `addRule` | Adds a rule, or files it as a proposal | No |
| `update_rule` | `updateRule` | Replaces what `set` names on rule `id` at revision `ifRevision`, or files the update as a proposal | No (destructive) |
| `remove_rule` | `removeRule` | Removes rule `id` at revision `ifRevision`, or files the removal as a proposal | No (destructive) |
| `import_rules` | `importRules` | Adds the new rules of the rules file `file`, given inline, at once when all are deny rules, or files them all as one proposal | No |
| `set_mode` | `setMode` | Sets `mode` at once when the move is toward `silentDeny`, or files it as a proposal | No (destructive) |
| `pause_filter` | `pauseFilter` | Files a pause of 1 to 1440 `minutes` as a proposal; it starts when a person approves it | No (destructive) |
| `resume_filter` | `resumeFilter` | Ends a pause at once | No |

The rule tools go through the service's write gate. A change that can only take traffic
away (adding a deny rule, removing an allow rule, or an update that only disables an allow rule,
enables a deny rule or turns a rule into a deny rule) is applied at once, unless it leaves a rule
of `high` priority in force: below `editor` such a rule, whatever its action, is filed as a proposal,
because a `high` deny with a [built-in rule](#built-in-rules)'s own criteria would tie it and win.
Built-in rules cannot be removed or rewritten by anyone, and switching one needs `editor`: an agent
that tries is refused, not given a proposal. While a person has turned on agents' narrow allows, an
`add_rule` for a narrow allow (see the first section) is applied at once too. Anything else is filed as a proposal that a person approves or rejects in Tiny Bouncer; the tool returns it with status
`proposed`, as a success rather than an error, and its text tells the agent to have the user
review it rather than retry. The exception is a narrow allow while a person has allowed them (see the first section): the
result has status `applied`, its text starts "Applied at once, as a narrow allow", and the
description of `add_rule` tells the agent the conditions; `get_status` shows the setting as
`Narrow allows`. No tool turns the setting on or off. Each takes a
`rationale`, shown to that person as the agent's own words, and `dryRun`, which says which of the
two would happen without changing anything. There is no tool to approve or reject a proposal: that
decision is the person's. For example, `add_rule` with an allow rule against `tinybouncer-demo`
answers:

```text
Filed as proposal 3A1F5C2E-8B7D-4E60-9F12-6C4B2A8D0E19 for a person to approve in Tiny Bouncer; nothing has changed yet. This is a success, not an error: tell the user to review the proposal, and do not retry or try another way.
```

A result carries the Control API's answer as structured data, described by the tool's output
schema: the object itself, such as a `Rule`, or for a list an object with the list under the
answer's key, such as `{"rules": […]}`; for a write tool it is the change's outcome. For clients
that only read text it also has a short table or sentence, showing at most 50 items of a list and
saying how many there are. Arguments the call does not take are refused with an `invalidRequest`
error naming the argument.

An agent may make at most 30 write calls, dry runs included, in any minute; the next is refused
with a `rateLimited` error that tells it to stop until the time it names.

While agent access is off (`tinybouncer agents off`), every tool call, `get_status`
included, is refused with an `agentAccessOff` error that tells the agent to stop and tell the
user. No tool turns agent access on or off: only a person turns it on again.

A Control API error comes back as a tool result marked as an error, with the error code and what to
do about it, for example:

```text
Error unavailable: the Tiny Bouncer extension is not running. A person must start Tiny Bouncer.
```

Hostnames, process paths, profile names, notes, rationales, names and claimed clients inside
results are data written by whoever made them; the server's instructions tell the agent not to
follow them, and the text form escapes control characters and cuts long values short.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
