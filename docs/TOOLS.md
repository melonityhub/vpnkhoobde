# Installed tool inventory

| Component | Pinned version | Purpose | Upstream |
| --- | ---: | --- | --- |
| Node.js | 22.23.4 | Supported private runtime for REA | <https://www.npmjs.com/package/node> |
| REA (`rea-agents`) | 7.0.0 | Agent-oriented reverse-engineering CLI and MCP server | <https://github.com/morluto/rea> |
| Java (`jdk4py` runtime) | 21.0.13.1 | Isolated runtime for Apktool | <https://pypi.org/project/jdk4py/> |
| Apktool | 2.9.3 | Android resource/smali decode and rebuild | <https://github.com/iBotPeaches/Apktool> |

## Apktool packaging note

The official Apktool project publishes its executable JAR through GitHub Releases. This environment's allowlist permits GitHub source/API access but blocks GitHub's separate release-asset CDN. To keep installation functional and reproducible here, setup uses the Apktool 2.9.3 JAR redistributed inside the pinned `@postar/apktool-node@0.3.4` npm package. The wrapper invokes the JAR directly and does not execute that package's application code.

Setup verifies the embedded JAR as SHA-256 `7956eb04194300ce0d0a84ad18771eebc94b89fb8d1ddcce8ea4c056818646f4` and verifies that it reports version 2.9.3. This version satisfies REA's Apktool 2.7.0+ compatibility requirement and includes fixes for the pre-2.9.2 and Windows pre-2.9.3 advisories documented by REA. It is not the current Apktool 3.x release.

When the official release-asset host is available, upgrading to the official Apktool 3.0.3 JAR is recommended. Update the wrapper, exact digest, documentation, and tests together.

## Supply-chain controls

- npm dependencies use exact versions and are resolved by `package-lock.json` integrity hashes.
- A root override moves REA's compatible `cross-spawn` dependency to patched 7.1.2.
- The Apktool carrier tarball and extracted JAR have separate explicit SHA-256 checks.
- The Java runtime is installed from an exact Linux x86_64 wheel on PyPI and checked against a pinned SHA-256.
- Executables live under ignored `.tools/` or `node_modules/`; they are not committed.
- Wrappers select absolute repository-local paths instead of similarly named host commands.
- Setup does not use `sudo`, install global packages, or modify shell startup files.

## Dependency audit note

As of the pinned REA 7.0.0 release, `npm audit` flags dependencies bundled inside the upstream package: `cross-spawn` 7.0.6 for Windows command/argument handling and `minimatch` through optional Frida support. npm overrides cannot replace bundled dependencies. This toolkit runs on Linux, does not configure Frida by default, and pins the latest REA release available at setup time, but those facts do not remove the upstream findings. Review the advisories and update REA when an upstream release refreshes the bundles; avoid untrusted Frida glob patterns in the meantime.

## Capabilities and intentional omissions

Apktool specializes in Android resources and smali. REA coordinates structured analysis, supports many non-Android formats internally, and can expose its tools over MCP.

A full JDK, JADX provider, ADB, emulator, Android SDK build-tools, signing keys, and commercial decompilers are not silently installed. They are unnecessary for Apktool resource analysis and may require additional downloads, licenses, devices, or operator trust decisions. REA's Java/Kotlin decompilation provider specifically requires a full JDK and its pinned `jadx-headless-mcp` release; the compact Java runtime installed here does not claim that capability. Add these components explicitly only when an authorized workflow requires them.
