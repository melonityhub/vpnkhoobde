# ExpressVPN 13.1.0 plan-tier investigation

## Scope and conclusion

This report covers the supplied ExpressVPN Android 13.1.0 APKM (`com.expressvpn.vpn`, version code `13010040`). The package was unpacked and the base APK was decoded with Apktool 2.9.3; the arm64 Kape SDK was also inspected.

**Conclusion:** the value rendered in **My Subscription → Plan type** is derived from the entitlement field **`xv.t.t`**, not from combinations of feature-entitlement names. In this build the exact mapping is:

| `xv.t.t` | Internal enum | Display label |
|---:|---|---|
| 0 | `FREEMIUM` | Freemium (not rendered by the three-label paid-plan component) |
| 1 | `BASIC` | Basic |
| 2 | `ADVANCED` | Advanced |
| 3 | `PRO` | Pro |

Unknown, missing, malformed, and boolean values must not be guessed. The supplied screenshot in `evidence/subscription-advanced.png` is consistent with integer `2`: the UI uppercases the localized `Advanced` resource to `ADVANCED`.

A second authoritative representation exists in the current Kape SDK subscription model: the first-class `tier` property with enum values `TIER_BASIC`, `TIER_PRO`, `TIER_ADVANCED`, `TIER_FREEMIUM`, and `TIER_UNSPECIFIED`. The specific Android plan screen nevertheless resolves its displayed tier through `getAllEntitlements()` and `xv.t.t`.

## Package provenance

- Outer ZIP: `google_drive/app_13.1.0.zip`
- Outer ZIP SHA-256: `8f4f57b528fc51dd09b877c393eb89747a8dba807131de811c2ad6536692f9b8`
- Extracted APKM: `workspace/apkm/app_13.1.0.apkm`
- Base APK SHA-256: `ef2279b10e502cbfdba5c2b227ffd3c800dbb2d0335371e7df08767a4e7fa8e2`
- Kape SDK version found in the arm64 library: `33.0.0`

The APKM also contains ABI, density, and language splits. Generated workspaces are intentionally excluded from Git.

## Reconstructed application flow

The following chain establishes which value reaches the visible plan row:

1. `Lao5.s()` calls `Subscriptions.listSubscriptions()` and converts each `KpMessagesPaymentsCommonV1Subscription` to the app model `Lso5`.
2. `Lco5.d(...)` copies ID, status, billing, source, and related fields. Although the SDK model exposes `getTier()`, this conversion does **not** copy it.
3. The subscription workflow in `jb2.smali` collects active subscription IDs and calls `com.kape.android.subscription.internal.a.c(ids)`.
4. That class calls `Subscriptions.getAllEntitlements()`, which returns a map whose keys are subscription IDs and whose values are serialized JSON strings.
5. For each requested ID, method `a.d(json)` parses the record as `GetTierBySubscriptionIdUseCaseImpl$EntitlementResponse`, reads `xv.t`, then its integer field `t`, and maps the integer to the internal `wha` tier enum.
6. `Lu9` stores the result as `ActiveSubscription(subscriptionId=..., tier=...)`.
7. The subscription UI maps paid tiers to a three-value UI enum and `src.m(...)` selects resources for Basic, Pro, and Advanced. It then applies `Locale.ROOT` uppercase before rendering. `src.n(...)` builds the row labeled “Plan type.”

This flow also explains why simply reading the subscription list is not enough to reproduce the exact UI behavior, despite that service model having its own `tier` field.

### Exact fallback behavior

For a requested subscription ID, the app first attempts a direct lookup in the complete entitlement map. If that does not produce a recognized tier, it scans all records. The scan accepts only a record where:

- `xv.t.t == 0`, and
- `xv.vpn` is present.

That narrow case resolves to `FREEMIUM`. The app does not infer Basic, Advanced, or Pro from blocker, password-manager, dedicated-IP, or other feature combinations.

## Static evidence index

Generated paths below can be recreated from the supplied package and are not committed:

- `output/apktool-base/smali/wha.smali` — unobfuscated enum names and ordinals: `UNSPECIFIED`, `BASIC`, `PRO`, `ADVANCED`, `FREEMIUM`.
- `output/apktool-base/smali/com/kape/android/subscription/internal/a.smali` — `getAllEntitlements()`, direct subscription-ID lookup, fallback scan, and exact integer dispatch.
- `output/apktool-base/smali/com/kape/android/subscription/internal/GetTierBySubscriptionIdUseCaseImpl$EntitlementResponse*.smali` — Gson serialized names `xv.t`, `xv.vpn`, and `t`.
- `output/apktool-base/smali_classes3/com/kape/client/sdk/subscriptions/SubscriptionTier.smali` — SDK enum.
- `output/apktool-base/smali_classes3/com/kape/client/sdk/subscriptions/KpMessagesPaymentsCommonV1Subscription.smali` — model exposing `getTier()`.
- `output/apktool-base/smali_classes3/co5.smali` — subscription conversion that does not copy `getTier()`.
- `output/apktool-base/smali/jb2.smali` — active subscription IDs are correlated with entitlement-derived tiers.
- `output/apktool-base/smali/src.smali` — visible resource selection and “Plan type” row.

Visible resources in this build:

| Resource ID | English text |
|---|---|
| `0x7f140544` | Advanced |
| `0x7f140545` | Basic |
| `0x7f140546` | Pro |
| `0x7f140547` | Plan type |

## Services and endpoint evidence

There are two relevant service families. They should not be conflated.

### Subscription Receipt Service (SRS)

The arm64 Kape SDK contains:

- production base: `https://cp.expressapisv2.net/srs2/`
- path/key: `subscription_receipts`
- request/response types: `SrsCreateReceiptRequest`, `SrsCreateReceiptResponse`, and `SrsCreateReceiptResponseItem`
- response item field: `srt`
- refresh header: `X-FORCE-REFRESH`

This corroborates the supplied checker's request to `https://cp.expressapisv2.net/srs2/subscription_receipts`. An SRT supplies entitlement data consumed by the SDK/token layer. JWT payload decoding alone does not verify authenticity; signature and claim validation remain required when the result is used as a trusted decision.

### Subscription Management Service (SMS)

The SDK contains the production SMS domain `https://www.expressvpn.com/` and path fragment `api/v2/subscriptions/simple/`, together with `SmsListSubscriptionsRequest` and `SmsGetSubscriptionDetailsRequest`. Their response models carry `KpMessagesPaymentsCommonV1Subscription`, whose serialized fields include `tier`.

Static string adjacency does not, by itself, prove HTTP verbs or every final URL variant. It does establish the configured service base, path, request types, response types, and model field. The Android screen uses the SMS list for subscription identity/status and the entitlement map for the displayed tier.

The older `https://www.expressapisv2.net/apis/v2/subscription` string in `libxvclient.so` is a separate legacy path; no evidence found ties it to this screen.

## Why the supplied checker misclassifies plans

The preserved original is `user_code/probe_original.py`. Its principal problems are:

1. **It ignores `xv.t.t`.** The actual app has an explicit tier entitlement.
2. **It guesses from feature bundles.** Features can be rolled out, removed, region-gated, separately licensed, or changed without changing the paid plan. Dedicated IP and blocker combinations are therefore not an authoritative tier schema.
3. **It labels the top tier `Express Pro`.** This Android build's visible resource is `Pro`.
4. **It takes `srts[0]` without subscription correlation.** Accounts may have multiple subscription records; the app correlates records by subscription ID.
5. **It silently decodes an unverified JWT.** Decoding is useful for inspection but is not signature verification.
6. **It prints VPN credentials and supports bulk credential files.** Those behaviors are unnecessary for tier detection and increase credential-exposure and account-abuse risk.
7. **It collapses network, parsing, authentication, and throttling failures.** This makes an operational failure look like an account or tier result.

The original feature heuristic should not remain as an automatic fallback. If retained for historical research, its output should be explicitly marked non-authoritative and must never override `xv.t.t` or `subscription.tier`.

## Corrected implementation

`src/expressvpn_tier.py` is a dependency-free parser that:

- implements the verified integer mapping;
- accepts direct entitlement objects, decoded receipt claims, the SDK's all-entitlements map, and subscription response models;
- correlates map entries with `--subscription-id`;
- reproduces only the app's narrow Freemium fallback;
- accepts authoritative SDK tier enum strings as a secondary representation;
- refuses feature-bundle guessing and ambiguous multi-subscription results;
- reports its source and whether the result is authoritative;
- performs no login and never prints account or VPN credentials.

Examples:

```bash
# Direct entitlement response
printf '%s\n' '{"entitlements":{"xv.t":{"t":2}}}' \
  | python3 src/expressvpn_tier.py -
# Advanced

# SDK all-entitlements map (values may be serialized JSON strings)
python3 src/expressvpn_tier.py entitlements.json --subscription-id SUBSCRIPTION_ID --json

# Parse a receipt JWT stored in a protected local file
python3 src/expressvpn_tier.py receipt.jwt --json
```

The JWT mode is explicitly a parser, not a verifier. Do not pass secrets on a command line, commit account data, or save raw credentials/results in this repository.

### Full probe-compatible diagnostic (`probev2.py`)

`user_code/probev2.py` is the single-account diagnostic counterpart to the supplied `probe.py`. A byte-for-byte copy of the complete verified detector is placed beside it at `user_code/expressvpn_tier.py`, so both files can be copied into a standalone Windows directory without requiring the repository's `src` package. It prints structured JSON containing:

- the final tier, source, raw value, and confidence flag;
- every `xv.t.t` value and every recursively discovered `tier` field;
- each entitlement record, its entitlement keys, its full `xv.t` object, and whether `xv.vpn` is present;
- all receipt items rather than silently selecting `srts[0]`;
- JWT header and `exp`/`nbf`/`iat` checks, with an explicit warning that decoding does not verify the signature;
- SRS HTTP metadata, response keys, per-receipt errors, and an aggregate summary.

Credentials and tokens are never printed. Account/subscription identifiers are masked by default, and `--show-json` includes only recursively sanitized claims. Feature-based plan guessing and combo-file/bulk account checking are not supported.

Install the isolated online-mode dependencies and view all options:

```bash
# Linux/macOS repository checkout
user_code/setup-probev2.sh
.tools/probev2-venv/bin/python user_code/probev2.py --help

# Windows PowerShell standalone folder
py -m pip install -r .\requirements-probev2.txt
py .\probev2.py
```

Offline inspection needs no third-party dependency:

```bash
python3 user_code/probev2.py --input receipt.jwt
python3 user_code/probev2.py --input claims.json --show-json
cat claims.json | python3 user_code/probev2.py --input -
```

For an already obtained token, keep it in an environment variable rather than a command-line argument:

```bash
EXPRESSVPN_ACCESS_TOKEN='...' \
  .tools/probev2-venv/bin/python user_code/probev2.py \
  --access-token-env EXPRESSVPN_ACCESS_TOKEN
```

The legacy email flow is available for a single authorized account and prompts for the password without echoing it. Running with no arguments now matches the original probe and prompts for both email and password:

```bash
.tools/probev2-venv/bin/python user_code/probev2.py

# Email may alternatively be supplied while the password remains interactive:
.tools/probev2-venv/bin/python user_code/probev2.py \
  account@example.com --certificate /protected/path/certificate.der
```

For a standalone Windows folder, keep `probev2.py`, `expressvpn_tier.py`, `probe.py` (or `probe_original.py`), and the original uncommitted `main.py` together. The sibling-first imports avoid any dependency on `src` or `user_code` Python packages.

The certificate may be DER, PEM, or base64. Alternatively provide `EXPRESSVPN_CERT_B64` or an adjacent uncommitted `main.py` containing `CERT_B64`. The old positional password syntax is accepted only for compatibility and emits a warning; the hidden prompt is preferred. No certificate or account secret is included in the repository.

Run the regression suite with:

```bash
python3 -m unittest discover -s tests -v
```

Fixtures cover all four verified integer values, SDK enum values, multiple subscriptions, the exact Freemium fallback, malformed/unknown values, and rejection of the old feature heuristic.

## Dynamic testing status and limits

No supplied account credentials were written to files, commands, logs, screenshots, or documentation. No account login was needed for the tier conclusion: the direct enum names, exact parser branch, data flow into `ActiveSubscription`, visible resource selection, and screenshot agree.

A dynamic emulator capture could validate a particular live account at a point in time, but it would add account and interception risk without changing the recovered mapping. If dynamic validation is later performed, use an isolated emulator, enter credentials interactively, redact tokens/IDs, do not disable TLS protections on a production account, and compare only sanitized entitlement shapes and displayed labels.
