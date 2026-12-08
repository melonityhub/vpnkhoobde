# REA and Apktool reverse-engineering toolkit

A reproducible, repository-local environment for authorized software analysis with [REA](https://github.com/morluto/rea) and [Apktool](https://github.com/iBotPeaches/Apktool).

## What is installed

- **REA 7.0.0**: agent-oriented reverse-engineering CLI and stdio MCP server.
- **Apktool 2.9.3**: Android resources/smali decoder and rebuilder, connected to REA.
- **Java 21.0.13.1**: an isolated runtime for Apktool.
- **Node.js 22.23.4**: an isolated runtime satisfying REA's exact engine floor.

All versions are pinned. npm dependencies are lockfile-verified, the Apktool JAR has an additional SHA-256 check, and no global or system package is modified. See [the inventory](docs/TOOLS.md) for details.

## Quick start

Host requirements: Linux x86_64, npm 10+, Python 3 with pip, `curl`, `tar`, and `sha256sum`.

```bash
npm run setup
npm run doctor
```

Use the wrappers directly:

```bash
bin/rea --help
bin/apktool --version
```

Or activate the local environment in Bash:

```bash
source scripts/activate.sh
rea --help
apktool --version
java --version
```

The setup is idempotent and does not require `sudo`.

## First authorized APK analysis

```bash
mkdir -p workspace output
cp /path/to/authorized/example.apk workspace/example.apk
sha256sum workspace/example.apk | tee output/example.sha256

# Structured resource analysis through REA
bin/rea inspect-apktool-client --json
bin/rea decode-android-resources "$PWD/workspace/example.apk" --json > output/resources.json

# Direct decode to resources and smali
bin/apktool d workspace/example.apk -o output/example-apktool
```

Inputs and outputs under `workspace/` and `output/` are ignored by Git.

## Using REA with an agent

REA can be invoked by this coding agent through `bin/rea`. It also provides a standard stdio MCP server:

```bash
bin/rea mcp
```

Register the absolute path to `bin/rea` plus the `mcp` argument in an MCP-capable client, then restart that client. Installation alone cannot dynamically add native tools to a client that does not support generic MCP registration. See [MCP configuration and full usage](docs/USAGE.md#mcp-server).

## ExpressVPN plan-tier result

The supplied ExpressVPN 13.1.0 package was traced from subscription models through entitlement parsing to the visible **Plan type** row. The app uses the explicit `xv.t.t` entitlement (`0=Freemium`, `1=Basic`, `2=Advanced`, `3=Pro`), not guessed feature combinations.

Use the evidence-based, offline parser without exposing account credentials:

```bash
printf '%s\n' '{"entitlements":{"xv.t":{"t":2}}}' | python3 src/expressvpn_tier.py -
python3 -m unittest discover -s tests -v
```

For a complete probe-style JSON report—including every `xv.t.t`, SDK `tier` field, entitlement record, receipt, and JWT time check—use `user_code/probev2.py`. Its complete parser copy is beside it at `user_code/expressvpn_tier.py`, allowing both files to run from a standalone Windows folder:

```bash
python3 user_code/probev2.py --input claims.json --show-json
user_code/setup-probev2.sh  # isolated dependencies for online modes
```

See the [complete investigation, endpoint evidence, limitations, and corrected implementation](docs/EXPRESSVPN_PLAN_TIER.md).

A safe standalone offline report generator is also available under [`final/`](final/README.md). It converts authorized JSON exports into a dynamically expanded, tier-aware CSV sorted by remaining days; it deliberately does not perform bulk credential validation or extract VPN credentials.

## Documentation

- [ExpressVPN 13.1.0 plan-tier investigation and corrected parser](docs/EXPRESSVPN_PLAN_TIER.md)
- [Complete usage, workflows, MCP setup, updates, and troubleshooting](docs/USAGE.md)
- [Pinned versions, rationale, limitations, and supply-chain controls](docs/TOOLS.md)
- Built-in command references: `bin/rea --help` and `bin/apktool` (without arguments)

## Responsible use

Use this environment only for software and devices you own or are explicitly authorized to inspect. Respect licenses, privacy, access controls, and applicable law. Reverse-engineered output must be validated against primary evidence.
