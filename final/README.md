# Final standalone account-export report

`accchecker.py` is a single-file, standard-library-only analyzer for **authorized local JSON exports**. It does not import the other repository modules.

## Important scope

The attached `main.py` is a concurrent credential-list checker that authenticates many username/password pairs and extracts VPN credentials/configurations. This final tool intentionally does **not** reproduce bulk login checking, credential validation, token harvesting, OVPN credential extraction, or `ExpressVpnHits.txt` handling. Those functions could enable credential stuffing or unauthorized account access.

Instead, this tool implements the requested reporting work safely and offline:

- default interactive selection of `list/bank.txt` when Enter is pressed;
- dynamic CSV output under `output/`;
- descending `days_left` sorting;
- two CSV header rows: interpretation first, machine field/path second;
- important interpreted fields first and dynamically discovered API fields last;
- multiple independent plan-tier methods and a final precedence result;
- automatic redaction of passwords, tokens, VPN credentials, private keys, and secrets;
- creation of the configured `etc/` directory without moving credential-bearing files.

## Directory layout

```text
final/
├── accchecker.py
├── config.default.json
├── README.md
├── list/
│   └── bank.txt
├── output/       # created automatically
└── etc/          # created automatically
```

## Input format

`list/bank.txt` is not a combo/password list. Formats such as `email:password`, `Email:...`, `User:...`, and `Pass:...` are detected and rejected without echoing the credential value. Each non-comment line must instead be one of:

1. a path to an authorized JSON/JSONL export; or
2. an inline JSON object.

Relative paths are resolved against `final/list/`.

Example:

```text
# final/list/bank.txt
../exports/account-one.json
../exports/account-two.jsonl
{"entitlements":{"xv.t":{"t":2}},"currentTermEnd":"2027-08-01T00:00:00Z"}
```

A referenced file may contain one JSON object, an array of objects, or one JSON object per line.

## Usage

Windows PowerShell:

```powershell
cd .\final
py .\accchecker.py
```

Linux/macOS:

```bash
cd final
python3 accchecker.py
```

The no-argument interface mirrors the original application's banner/menu style while keeping operations offline and authorized:

```text
[1]  Analyze Single JSON Export
[2]  Analyze Export List
[3]  Show Configuration / Tier Mapping
[4]  Exit
```

Choose `2`, then this prompt appears. Pressing Ctrl+C at an operation prompt now cancels that operation cleanly and returns to the menu instead of showing a Python traceback:

```text
Input list [bank.txt]:
```

Press Enter to select `final/list/bank.txt`, or type another filename located in the configured list directory. Option `1` analyzes one local JSON/JSONL export, and option `3` displays the active paths, sort order, tier precedence, mappings, redaction status, and offline-network status.

Non-interactive default execution:

```bash
python3 final/accchecker.py --non-interactive
```

Explicit list:

```bash
python3 final/accchecker.py --input-list another-list.txt
```

## Tier columns and precedence

The CSV reports each method independently:

1. `tier_xv_t_t_*` — authoritative Android display path `xv.t.t`:
   - `0 = Freemium`
   - `1 = Basic`
   - `2 = Advanced`
   - `3 = Pro`
2. `tier_sdk_*` — first-class SDK `subscription.tier` enum.
3. `tier_explicit_plan_*` — recognized explicit `plan`, `plan_type`, or product values.
4. `tier_feature_*` — old feature-bundle interpretation, clearly marked non-authoritative and used only as the last configured fallback.

`final_plan_type`, `final_plan_source`, and `final_plan_detail` contain the final interpretation. `tier_conflict` is true when authoritative methods disagree. Precedence is configurable in `config.default.json`.

## Dynamic CSV behavior

Core columns appear first:

- final plan and source;
- expiration and `days_left`;
- status;
- device count, including `xv.vpn.c`;
- auto-renewal and payment/source;
- every raw/mapped tier method and JSON path;
- entitlement summary.

Every newly observed leaf field is flattened under a `raw.*` column and appended after core columns. This allows later API response additions to appear without source changes. Sensitive path fragments are replaced with `<redacted>` before CSV generation. Identifiers are masked by default.

The first CSV row describes each column. The second row contains stable machine names and JSON paths. Set `two_header_rows` to `false` if a consumer requires a conventional one-row header.

## Configuration

Edit `config.default.json` to change:

- list, output, and etc directories;
- default list filename;
- output prefix;
- tier mappings and precedence;
- sort direction;
- dynamic-field collection;
- identifier masking and sensitive-key redaction.

Paths are interpreted relative to the configuration file unless absolute.

## Security notes

- Keep raw exports outside version control.
- Do not place passwords, access tokens, refresh tokens, or VPN credentials in `bank.txt`.
- Dynamic output is redacted by key path, but review CSV files before sharing because unknown future fields may contain sensitive data under unexpected names.
- JWT parsing and field interpretation do not constitute signature verification.
