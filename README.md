# @vibecontrols/vibe-plugin-desk-terminal

The terminal desk provider for FluidGrids RPA (plan package P6-07, BOFF-18810). Robots use it to sign in to and drive:

- **IBM mainframes (TN3270)** through [`s3270`](https://x3270.miraheze.org/) (BSD licence), run as a separate process;
- **IBM i (TN5250)** through an in-house TypeScript subset of the 5250 data stream;
- **Unix and other hosts (VT)** over SSH ([`ssh2`](https://github.com/mscdex/ssh2)) or telnet, emulated with [`@xterm/headless`](https://github.com/xtermjs/xterm.js).

It implements the desk contract's additive target kind `terminal` and the seven `terminal.*` actions of fluidgrids-specs `product/specs/rpa/contracts/rpa-phase6-v1.schema.json` (contracts README sections 54.7, 55, 58, 59 and 61.2, and the P6-07 addendum to `desk-contract-v3.md`). The shapes, validators and error mapping come from [`@burdenoff/ui-engine/terminal`](https://www.npmjs.com/package/@burdenoff/ui-engine).

## Status: dormant

The plugin registers its backend under its own provider type, `desk-terminal`. The desk meta (`@vibecontrols/vibe-plugin-desk`) routes only `desk` providers and speaks desk contract version 2 until plan package P2-04a, so **no request reaches this provider today**. It is signed and pinned in the agent's catalogue, but no agent installs it by itself and no workflow can dispatch a terminal step yet. When P2-04a lands, the meta routes the `terminal.*` steps of a version 3 run here, behind the meta's own guard (kill switch, consent, fencing, timeouts), and FluidGrids gates dispatch with the flag `fluidgrids.rpa.terminal` (which also needs `fluidgrids.rpa.desktop`).

## Install

```bash
vibe plugin install @vibecontrols/vibe-plugin-desk-terminal
```

Desk plugins are never trusted by default, so the install asks for confirmation (`--yes` confirms in a non-interactive run), and the agent loads the plugin only when its `vibe-plugin.sig.json` verifies against the agent's trust root.

**TN3270 needs `s3270`.** Install the operating system's package (`sudo apt install s3270` on Ubuntu or Debian). The plugin runs only a build whose SHA-256 it knows: the `/usr/bin/s3270` of the Ubuntu 24.04 (4.1ga10-1.1build2) and 26.04 (4.3ga10-5build1) packages, amd64 and arm64, plus the 26.04 `amd64v3` build that x86-64-v3 machines install. It copies the verified binary into its own data folder and runs that copy, so the binary cannot change between the check and the start. Without a pinned `s3270` the plugin starts and simply does not offer `tn3270`.

## Configuration

Set by the person who owns the machine (`vibe config --set <key>=<value>`):

| Key                           | Meaning                                                                                                                                                                                                                                        |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `desk-terminal.s3270`         | Absolute path of `s3270` (default: `/usr/bin/s3270`, then `/usr/local/bin/s3270`, `/opt/homebrew/bin/s3270`)                                                                                                                                   |
| `desk-terminal.s3270-sha256`  | Extra SHA-256 pins for a local `s3270` build, comma-separated                                                                                                                                                                                  |
| `desk-terminal.allowed-hosts` | The machine's own host allow-list: `host`, `host:port`, `*.domain` or `*.domain:port`, comma-separated. Empty means no local limit; the RPA policy's allowed hosts still apply to every run. A list of only invalid entries refuses every host |

## Actions

| Action                 | What it does                                                                                                                                                                    |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `terminal.connect`     | Opens the session named by a dispatch-time `connectionRef`. The host, port and TLS settings come from the `robotcredential` connection, never from the step                     |
| `terminal.type`        | Types text into an input field (3270 and 5250) or at the cursor (VT). Text with a control character is refused, and so is text into a non-display field or at a password prompt |
| `terminal.secret_fill` | Types a one-time secret, only on a screen that shows `expectedScreen` and, on 3270 and 5250, only into a non-display input field                                                |
| `terminal.key`         | Presses one key from a fixed list (Enter, PF1 to PF24, PA1 to PA3, Tab, Clear, arrows, Ctrl+C and Ctrl+D on VT, ...)                                                            |
| `terminal.read`        | Returns the screen, or the text at a target. Host text is untrusted and has control characters removed                                                                          |
| `terminal.wait`        | Waits up to 5 minutes for text on the screen                                                                                                                                    |
| `terminal.disconnect`  | Closes the session                                                                                                                                                              |

Error codes: `TERMINAL_SECRET_FIELD_MISMATCH`, `TERMINAL_HOST_KEY_MISMATCH`, `TERMINAL_TLS_FAILED`, `TERMINAL_PLAINTEXT_NOT_ALLOWED`, `TERMINAL_CONNECT_FAILED`, `TERMINAL_WAIT_TIMEOUT`, and the existing desk codes `TARGET_NOT_FOUND`, `UNSUPPORTED_ON_DESK`, `URL_BLOCKED`, `KILL_SWITCH` and `DESK_UNAVAILABLE`. A version 2 caller sees every terminal code as `DESK_OFFLINE`.

`s3270` 4.1 (Ubuntu 24.04) prints only "Connection failed:" for a refused port and a refused certificate alike. When a TLS connection fails without a reason, the provider opens a plain TCP connection to the same host and port and closes it at once, sending nothing: if it opens, the failure is `TERMINAL_TLS_FAILED`, else `TERMINAL_CONNECT_FAILED`. Failure details carry printable ASCII only.

## Security (document 30 TM1 to TM10)

- **Passwords (TM1).** A password reaches the desk only as a one-time secret reference. `terminal.secret_fill` checks the expected screen and, on 3270 and 5250, that the field is a non-display input field with room for the whole secret (so nothing spills into the next field), else `TERMINAL_SECRET_FIELD_MISMATCH`. Non-display fields are blank in every read, and a typed secret is masked in every later read of the session (a VT host that echoes it), also where it wraps onto the next row. `terminal.type` refuses plain text that would land in a non-display field, also by running past the end of its own field, and on a VT screen text typed where the line before the cursor asks for a password (`UNSUPPORTED_ON_DESK`, reason `SECRET_TARGET`). An SSH password is masked where a host prints it whole. A secret over 64 KiB is refused. VT masking is best effort for reads: a step author who can type commands can always print a secret in another form, so the guard is the workflow review and the RPA policy, not the mask.
- **Transport (TM2, TM3).** TN3270 and TN5250 use TLS 1.2 or later with certificate verification, which cannot be turned off; a connection may name its own CA and server name (a host name or IP address, passed to `s3270` as `IP:<address>`; `any` and the `DNS:` and `IP:` forms are refused, because `s3270` would read them as switches). Every `s3270` is started with `-tlsminprotocol TLS1_2` except the packaged Ubuntu 24.04 builds (4.1), which have no such option (a machine owner's own pin always gets it, so a build without it exits instead of connecting); and its OpenSSL 3 refuses SSL 3, TLS 1.0 and TLS 1.1 at the default security level, so the floor holds there too (checked against a TLS 1.1-only server on the Ubuntu test desk). When connecting by IP address, set the connection's server name to a name in the host's certificate. Plain telnet, and TN3270 or TN5250 without TLS, need `allowPlaintext: true` on the connection. SSH needs a pinned `SHA256:` host key fingerprint (no trust on first use); the client asks for no agent, X11 or port forwarding and refuses any the server opens.
- **`s3270` (TM4, TM8).** It runs without a shell from the pinned copy, with a fixed argument array, an empty hosts file, no script port, HTTP port or session file, and a private `HOME`. Step text reaches it only inside a quoted `String()` argument.
- **Hostile hosts (TM5).** OSC (clipboard, hyperlinks, titles), DCS, SOS, PM and APC strings are dropped before the VT emulator; the emulator may answer only a cursor position report or device attributes. The TN5250 parser bounds-checks every read, address and length, drops a bad record whole, cuts off a host whose record passes 64 KiB, refuses a record that asks for more than a million cell writes, and is fuzzed in the tests. A session whose unsent replies pass 1 MiB, because the host keeps asking and does not read, is closed; for SSH this counts the TCP socket's unsent bytes too, because `ssh2` does not wait for the host to read. An SSH session whose channels hold more than 4 MiB unread, because the host keeps sending past the window it was given, is closed. A VT sequence that repeats its work per count (scroll, insert or delete lines, tab, repeat a character) has its count lowered to the screen's size, which leaves the screen the same, a control sequence past 128 characters is dropped, and host text reaches the emulator in pieces of at most 1,024 characters, so one sequence cannot keep the event loop busy. A telnet sub-negotiation past 1 KiB, or a VT string sequence past 1 MiB, ends the session. What a host sends is worked through in slices: a session that uses up its allowance for a turn stops reading from its host and rests at least as long as it worked, so a flooding host does not hold up other sessions, timers or the kill switch. Telnet negotiation answers only TERMINAL-TYPE, END-OF-RECORD, BINARY, ECHO, SGA and NAWS.
- **Sessions (TM6).** A session closes on `terminal.disconnect`, when its action is cancelled, on the kill switch (the plugin also watches the desk meta's kill switch and closes every session within a second), after its idle timeout (default 15 minutes) and when the plugin stops. Cancel, disconnect, the kill switch and a stop also end a connect that is still opening. There is one session per run: a second connect replaces the first, even while the first is still opening (the older connect is refused with `DESK_UNAVAILABLE` and `details.reason` `replaced`).
- **Hosts (TM7).** The caller's policy check and the owner's `desk-terminal.allowed-hosts` both run before anything is opened.
- **Unknown kind (TM10).** An old desk or BotManor refuses the unknown target kind and actions; this plugin is invisible to the desk meta until P2-04a.

## Release and signing

- A push to `main` that changes more than documentation runs `.github/workflows/release.yml`. It stamps the next free CalVer version, runs `boff sanity --force`, builds, signs the package with the `VIBE_PLUGIN_SIGNING_KEY` secret under the key id in `VIBE_PLUGIN_SIGNING_KEY_ID` (`vc-plugins-2026-11`), checks the packed tarball the way the agent does, and publishes it to npm under the **`preview`** dist-tag through npm trusted publishing (GitHub Actions OIDC, no npm token; the first versions use a token, see below).
- **Promotion:** after a preview release passed its desk checks, dispatch the workflow with `dist-tag: latest`. Trusted publishing cannot move a dist-tag, so this publishes the next free version of the same commit under `latest`. Check that version with the agent's verifier, then move the agent catalogue pin to it.
- **First publish:** until the repository variable `NPM_PUBLISH_ENABLED` is `true`, every run is a dry run that builds, signs and packs the tarball and publishes nothing. npm registers a trusted publisher only for a package that exists, so the first versions publish with the repository variable `NPM_AUTH_MODE=token`, which hands the org secret `NPM_TOKEN` to the hosted publish job only (the build job installs with `NPM_READ_TOKEN`). Then a maintainer with an npm session on the `@vibecontrols` scope runs `npm trust github @vibecontrols/vibe-plugin-desk-terminal --file release.yml --repo BurdenOff/vibe-plugin-desk-terminal --allow-publish --yes` and deletes `NPM_AUTH_MODE`, so the next run publishes through OIDC.
- Never clear `VIBE_PLUGIN_SIGNING_KEY_ID` to get a release through: the agent refuses an unsigned desk plugin. Unpublish and deprecate need an npm owner session (`npm-unpublish.yml` prints the commands).

**Check a published release.** The VibeControls agent checks the signature itself every time it installs the plugin and refuses a package that does not match. Maintainers can run the same check by hand with the agent's verifier and trust root. The agent's source is not public, so this needs a maintainer's checkout of it next to this repository:

```bash
mkdir -p ../desk-terminal-check && cd ../desk-terminal-check
npm pack @vibecontrols/vibe-plugin-desk-terminal@<version> && tar -xzf *.tgz
bun -e 'import { verifyPluginPackage } from "../vibecontrols-agent/src/core/plugin-signature.ts";
import { PLUGIN_SIGNING_KEYS } from "../vibecontrols-agent/src/config/plugin-trust-root.ts";
console.log(verifyPluginPackage("package", "@vibecontrols/vibe-plugin-desk-terminal", PLUGIN_SIGNING_KEYS));'
```

## Development

```bash
bun install
bun run sanity        # format, lint, type check, build, tests with coverage
bun test              # unit tests; the real-s3270 tests run when /usr/bin/s3270 is a pinned build
S3270_TEST_BINARY=/path/to/s3270 bun test src/__tests__/s3270.test.ts
```

The PR check's `TN3270 tests (real s3270)` job installs the Ubuntu package and runs the TN3270 tests against an in-process fake TN3270 host, in clear text and over TLS, with `S3270_REQUIRED=1`.

## Licence

MIT. `s3270` is not bundled; it is the operating system's package (BSD licence).
