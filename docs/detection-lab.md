# Detection Lab

Open **Detection Lab** in the sidebar, or visit [/detections](https://sentinelboard-six.vercel.app/detections) after signing in.

The lab connects three analyst tasks: inspect the evidence, test a detection hypothesis, and export a reproducible starting point for review. It does not launch commands, change events, tag techniques automatically, or run response actions.

## Investigate

1. Start with the latest 500 workspace events, or choose **Load local file**. Local files are held in memory in the current tab and are not uploaded to Supabase.
2. Select a host or IP in the evidence map. A line means both entities were recorded in the same event. It does not prove a network connection, attack path, identity, or causality.
3. Use **Timeline replay** to step through events in timestamp order. Replay advances one event per step; it does not reproduce real incident timing.
4. Search observations or enable **Matches only**. Select an event to see its raw fields and the exact conditions each rule matched.
5. Choose **Export investigation**. The Markdown brief contains only events in the current filtered and replayed view, with identifiers, timestamps, provenance, and match reasons.

Workspace analysis is an explicitly refreshed snapshot. Refresh to pick up new telemetry. The map displays up to six hosts and six IP addresses ranked by event count, while all loaded events remain searchable. Times are displayed in UTC.

## Test a hypothesis

The six original starter rules cover:

| Observation | ATT&CK hypothesis | Important context |
| --- | --- | --- |
| Word spawning Windows PowerShell | T1059.001 | Authorized document automation can match. |
| PowerShell with the full `-EncodedCommand` switch | T1059.001 | Abbreviated or differently spaced switches are outside this narrow rule. |
| `schtasks.exe` task creation | T1053.005 | Installers and administrators also create tasks. |
| `whoami.exe` execution | T1033 | Common in legitimate troubleshooting. |
| Certutil URL cache activity | T1105 | Process creation alone does not establish a transfer. |
| Vssadmin shadow-copy deletion request | T1490 | A command line does not establish success or malicious intent. |

Rules require Windows process creation telemetry: Sysmon Event ID 1, Security Event ID 4688, or a record explicitly declaring `logsource.product: windows` and `logsource.category: process_creation`. Supported field layouts include common Sysmon, Windows EventData, and Wazuh `data.win` payloads. A title mentioning PowerShell is insufficient. Contradictory provider/channel metadata is rejected.

**Eligible telemetry** counts events recognized as Windows process creation; individual rules also require their condition fields. Missing fields do not match. A zero-match result is not a clean bill of health.

## Tune and export

Open **Rule studio** to choose a hypothesis and edit field/operator/value conditions. Conditions are combined with AND and compared case-insensitively. The supported operators are literal `equals`, `contains`, and `endswith`; `*` and `?` in input are literal characters, not wildcards.

Changing the logic creates a custom draft with a new UUID, neutral title/description, informational severity, and no inherited ATT&CK tags. Give it a descriptive title and explain its intent. **Reset rule** restores the bundled version.

**Export Sigma draft** writes the same supported conditions as YAML selections joined with AND. Literal wildcard characters and backslashes are escaped for Sigma, and untrusted values are safely quoted for YAML. Exports have `status: experimental`.

Sigma is a rule format, not a deployed SIEM query. Review false positives and source coverage, then convert and test against the target backend's field mappings and pipeline. The lab does not parse arbitrary Sigma files, compile SPL/KQL/EQL, or validate production detection effectiveness. See the [official Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html) and [processing pipelines](https://sigmahq.io/docs/digging-deeper/pipelines).

Rules and local files reset on reload. Download the rule and investigation brief before leaving the tab.

## Local file contract

Accepted containers: a JSON array, a single event, an object with an `events` array, or JSONL. Limits: **2 MB and 500 events**. Use SentinelBoard event objects with a nonempty `title` (at most 200 characters) and a valid ISO 8601 `event_time` including a timezone. Vendor logs must be wrapped or normalized into this envelope.

Optional fields include `source`, `severity`, `category`, `hostname`, `source_ip`, `dest_ip`, `raw_data`, `id`, `external_id`, and `is_sample`. Supported sources and categories are the same as the event importer. Missing source/severity default to `manual`/`info`. Explicit invalid fields reject the file rather than silently discarding evidence. The original raw payload and explicit sample marker are preserved.

Local IDs identify rows within a file; they are not cryptographic integrity hashes. Original identifiers are retained when supplied. No bundled telemetry is inserted into a workspace by this feature.

## How to explain the implementation

- **Evidence map:** build a graph from co-occurring normalized host/IP fields; retain the supporting event IDs on every node and edge.
- **Detection engine:** normalize known raw field paths, establish log-source eligibility, then evaluate all rule conditions. Match reasons include the observed field values.
- **Replay:** apply a timestamp-ordered prefix of the snapshot. Entity selections stay anchored to the full snapshot, so rewinding cannot silently widen a filter.
- **Export:** apply the same visible event scope and attach supporting detection reasons. Rules are derived from the same condition objects used by the evaluator.
- **Security boundary:** existing authenticated reads and RLS protect workspace access. Files are parsed locally, evidence is rendered as text, and no privileged key or new backend endpoint is involved.

This is a bounded investigation and rule-authoring tool. It is not a replacement for a SIEM, an automated incident verdict, or proof that all ATT&CK behavior is covered.
