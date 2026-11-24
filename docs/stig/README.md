# STIG coverage maps

One CSV per STIG, one row per rule. The CSVs are a coverage map: they show
which published control each hardening setting implements and which controls
the tool has never looked at.

**A STIG is not an answer key.** It is written for DoD networks. Some controls
score nothing in CyberPatriot, and some break the image (DoD banner text, DoD
time source, CAC/PKI, FIPS mode). The goal is traceability and gap-finding, not
"apply the whole STIG". See `docs/STIG_ROADMAP.md`.

## Files

| File | Source | Rules |
|---|---|---|
| `win11.csv` | `U_MS_Windows_11_V2R11_STIG.zip` (Release 11, benchmark date 30 Sep 2026) | 257 |
| `ubuntu2204.csv` | `U_CAN_Ubuntu_22-04_LTS_V2R10_STIG.zip` (Release 10, 30 Sep 2026); also applied to Mint 21 | 191 |
| `QUEUE.md` | The AssemblyLine work queue | |

## Getting the zips

Download them by hand from <https://public.cyber.mil/stigs/downloads/> into
`ReferenceMaterial/stig/`. **Never commit them.** The directory is gitignored.
The extracted titles are a US Government work, so committing the CSV is fine.

## Usage

```bash
python3 scripts/stig_import.py ReferenceMaterial/stig/U_MS_Windows_11_V2R11_STIG.zip -o docs/stig/win11.csv
python3 scripts/stig_import.py ReferenceMaterial/stig/U_CAN_Ubuntu_22-04_LTS_V2R10_STIG.zip -o docs/stig/ubuntu2204.csv
python3 scripts/stig_import.py --self-test
```

A bare `*_Manual-xccdf.xml` also works as the source. The script needs only the
Python 3 standard library. It aborts without writing on a wrong XCCDF
namespace, zero rules, an unknown severity or an existing CSV with a different
header.

## Columns

`vuln_id,rule_id,stig_id,severity,title,status,covered_by,issue,note`

- Machine-written, refreshed on every import: `vuln_id`, `rule_id`, `stig_id`,
  `severity` (`CAT I`, `CAT II`, `CAT III`), `title`.
- Hand-written, never overwritten: `status`, `covered_by` (use
  `crate::module::item`), `issue`, `note`.

## Re-importing a new release

Rules are keyed on `vuln_id` (stable across releases; `rule_id` changes its
revision suffix) and the file is sorted by `stig_id`. New rules arrive with an
empty status. Dropped rules become `Removed` and keep their notes. A rule that
returns goes back to an empty status. Read the CSV diff and triage the empty
rows.

## Status vocabulary

An empty status means "not triaged yet".

| Status | Meaning |
|---|---|
| `Covered` | A table entry or task implements it; `covered_by` names it |
| `Gap` | Applicable and not implemented; `issue` names the GitHub issue |
| `ReadmeGated` | Applied only when the README does not require the service (RDP, SMB shares, FTP, SSH, Apache...). Gated through `readme_services`, never by string matching |
| `SkipDoD` | DoD-only: banner text, DoD time source, PKI/CAC, DoD-specific software. Scores nothing, can break the image |
| `SkipRisky` | Breaks scoring or required programs: FIPS mode, strict AppLocker/WDAC, blocking removable media, disabling the CCS Client's dependencies |
| `Manual` | Needs a human (physical security, documentation, site procedures) |
| `Removed` | Set by the importer: the rule is not in the current release |
