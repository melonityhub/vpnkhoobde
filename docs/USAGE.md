# Toolkit usage guide

## Scope and authorization

Use these tools only on software and devices you own or are explicitly authorized to inspect. Reverse engineering can be restricted by license terms and local law. Do not use this toolkit to bypass access controls, licensing, privacy safeguards, or security protections.

Treat every APK as untrusted input. Run analysis in an isolated account or disposable VM when possible. Never execute code extracted from an unknown APK.

## Installation and environment

From the repository root:

```bash
npm run setup
npm run doctor
```

Setup is repository-local, idempotent, and does not use `sudo`. The wrappers work without shell activation:

```bash
bin/rea --version
bin/apktool --version
```

For a conventional shell experience:

```bash
source scripts/activate.sh
rea --version
apktool --version
java --version
```

Activation exports:

- `JAVA_HOME`: the pinned local Java runtime.
- `REA_APKTOOL_COMMAND`: the verified repository Apktool wrapper.
- `PATH`: prepends local Java and command wrappers.

## Recommended workspace

The ignored `workspace/` and `output/` directories keep analysis artifacts out of Git:

```bash
mkdir -p workspace output
cp /authorized/path/example.apk workspace/example.apk
chmod a-w workspace/example.apk
sha256sum workspace/example.apk | tee output/example.sha256
```

Keep the original artifact read-only and write each run to a new output directory.

## REA

REA exposes high-level reverse-engineering workflows through its CLI and MCP server. This repository configures its Apktool integration automatically.

Discover the installed surface rather than relying on stale examples:

```bash
bin/rea --help
bin/rea capabilities --json
bin/rea providers --json
bin/rea doctor --json
bin/rea inspect-apktool-client --json
```

Decode Android resources from an authorized APK:

```bash
bin/rea decode-android-resources "$PWD/workspace/example.apk" --json \
  > output/resources.json

# Select locales or omit strings when appropriate
bin/rea decode-android-resources "$PWD/workspace/example.apk" \
  --locales de --locales pt-BR --string-tables-only --json \
  > output/localized-strings.json
bin/rea decode-android-resources "$PWD/workspace/example.apk" \
  --no-strings --json > output/manifest.json
```

Use absolute target paths with REA. Large Evidence responses should be redirected to files and queried with REA's inspection commands rather than pasted into chat. Run `bin/rea decode-android-resources --help` for the installed version's complete options and limits.

REA also supports numerous file formats without external providers. Use `capabilities`, command help, and `doctor` to distinguish built-in workflows from optional engines such as Ghidra, JADX, IDA, or Hopper.

### MCP server

Start the stdio MCP server with:

```bash
bin/rea mcp
```

The process speaks MCP over standard input/output; it is not an interactive terminal program. An MCP-capable client can register the absolute wrapper and `mcp` argument:

```json
{
  "mcpServers": {
    "rea": {
      "command": "/absolute/path/to/vpnkhoobde/bin/rea",
      "args": ["mcp"]
    }
  }
}
```

Restart the client after changing its MCP configuration. Arena Agent Mode can always invoke the checked-in CLI wrapper directly. Whether a generic MCP server appears as native chat tools depends on the host client's registration support; installing a server cannot add tools to a running client by itself.

## Apktool

Apktool decodes Android resources and smali and can rebuild a modified project. It does not recover original Java/Kotlin source.

```bash
# Decode, refusing to overwrite an existing output directory
bin/apktool d workspace/example.apk -o output/example-apktool

# Decode resources only (skip sources)
bin/apktool d --no-src workspace/example.apk -o output/example-resources

# Decode sources only (skip resources)
bin/apktool d --no-res workspace/example.apk -o output/example-smali

# Rebuild after authorized changes
bin/apktool b output/example-apktool -o output/example-unsigned.apk

# Install a vendor framework file when the target requires one
bin/apktool if workspace/framework-res.apk

# Show complete command help
bin/apktool
```

A rebuilt APK is unsigned. Do not overwrite the source APK. Signing and device installation are deliberately separate steps so they require an explicit operator decision. Store signing keys outside this repository and never commit credentials.

## Practical APK workflow

1. Confirm authorization and preserve the original file.
2. Record its SHA-256 and acquisition context.
3. Run `npm run doctor` and record tool versions.
4. Decode the manifest and resources with REA.
5. Decode resources and smali with Apktool when file-level inspection is needed.
6. Search for relevant components, permissions, strings, endpoints, and smali call sites.
7. Correlate findings across the manifest, resources, and bytecode.
8. Record commands, artifact hash, evidence locations, limitations, and uncertainty.
9. If authorized modifications are needed, rebuild to a new filename and use an explicit Android signing workflow.

Example searches:

```bash
rg -n "android:exported|android:permission|usesCleartextTraffic" output/example-apktool
rg -n "https?://|api[_-]?key|CertificatePinner" output/example-apktool
rg -n "Ljavax/crypto|Landroid/webkit/WebView|setJavaScriptEnabled" output/example-apktool
```

Text matches are leads, not conclusions. Validate behavior through surrounding code and, when authorized, controlled runtime observation.

## Updating pinned tools

Versions and verification values are intentionally pinned in `package.json`, `package-lock.json`, and `scripts/setup-tools.sh`.

1. Read upstream release notes and security advisories.
2. Prefer the official artifact when its release host is reachable.
3. Update exact versions, paths, and SHA-256 values together.
4. Update wrappers if upstream layout or requirements changed.
5. Run setup and doctor from a clean checkout.
6. Test decode/rebuild against a small, non-sensitive fixture.
7. Commit lockfile and documentation changes together.

Never remove integrity verification merely to make a download or install succeed. See [TOOLS.md](TOOLS.md) for the Apktool packaging limitation in this environment.

## Troubleshooting

### Missing tool or Java

```bash
npm run setup
npm run doctor
```

The bootstrap currently supports Linux x86_64 and requires npm, Python 3 with pip, `curl`, `tar`, and `sha256sum`.

### npm prints an engine warning during first setup

The host Node.js launches npm, so npm may warn that REA requires a newer patch. Setup installs Node.js 22.23.4 locally and `bin/rea` explicitly uses it. The warning is harmless if setup and doctor finish successfully.

### REA reports an unsupported Node.js version

Use `bin/rea`, not a globally installed `rea`. The wrapper explicitly launches the pinned local Node.js version.

### REA cannot find Apktool

Use `bin/rea` or source `scripts/activate.sh`. Confirm that `REA_APKTOOL_COMMAND` is an absolute path, then run:

```bash
bin/rea inspect-apktool-client --json
```

### Apktool decode fails

Check the artifact hash, free disk space, and file permissions. Some OEM APKs require a matching framework installed with `apktool if`. For REA, increase the decode timeout for a large APK. Never assume a partial decode is complete.

### JADX or Java/Kotlin source analysis is unavailable

That is expected in the base environment. REA's JADX provider requires a full JDK and the exact audited `jadx-headless-mcp` JAR. Follow REA's installed Android guide and `doctor --provider jadx` remediation if that capability is needed; do not point REA at an arbitrary unverified JAR.

### Clean uninstall

```bash
rm -rf .tools node_modules output workspace
```

Rerun `npm run setup` to restore the environment. No system package, global npm package, or shell startup file is modified.
