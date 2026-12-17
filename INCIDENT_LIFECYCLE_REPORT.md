# Incident episode lifecycle and alert deduplication

## Root cause

The Grafana webhook used a stable alert identifier (`ruleUid` or alert name) to form `Incident.signature`, then reused the newest incident whose human lifecycle status was `open`, `investigating`, or `mitigated`. A Grafana `resolved` notification was recorded as an `IncidentAlertEvent`, but intentionally did not resolve or close the `Incident`. A subsequent firing for the same alert therefore matched the still-open row. Its `count` and `last_seen` changed, while `first_seen` remained anchored to the earlier episode.

Investigation telemetry bounds are derived from `Incident.first_seen` and `last_seen`. Merging the 5:51 PM and 11:31 PM MST episodes consequently gave the later investigation a window spanning both episodes and the intervening period. The event table already retained Grafana's `startsAt`, but the upsert did not use it as an episode key. The alert fingerprint was also a last fallback after alert name, rather than the preferred identity for a specific alert instance.

## Implementation

- Use the Grafana fingerprint as the preferred alert-instance identity, followed by rule UID and alert name. Keep compatibility aliases for identifiers previously stored under the old priority.
- Match an episode on its provider start timestamp (`startsAt`, stored as `IncidentAlertEvent.triggered_at`). Repeated firing notifications for the same start remain on one incident. A new start creates a new incident even while the prior incident remains open.
- Match resolution notifications back to that episode. Record recovery in the alert timeline but leave incident status unchanged; a person still resolves or closes it through the existing lifecycle endpoint.
- If a new notification matches an episode already embedded in a legacy merged incident, fork that episode into a new incident on replay. Copy the matching episode's alert events, retain the originals and all previous investigations on the old incident, and give the fork its own `first_seen`/`last_seen` so investigation telemetry uses a bounded episode window.
- No database migration was needed: the existing alert-event timestamps and normalized fingerprint already carry the required identity data. No investigation-engine, threshold, scenario, or LLM changes were made.

## Regression coverage

`tests/test_alerts_integrations_rules.py` covers firing, repeated firing, resolved, subsequent firing, status remaining open after Grafana recovery, a separate incident and time anchor for the later episode, and forking an already-merged legacy episode while retaining the old incident timeline. It also checks legacy alert-name identity against the new fingerprint identity.

## Investigate the latest Database Lock episode independently

The reported later episode at 11:31 PM MST on Dec 16 starts at **2026-12-17 06:31 UTC**; its 11:33 PM MST end is **2026-12-17 06:33 UTC**. After deploying this change, resend the exact Grafana firing notification for the Database Lock episode, preserving its fingerprint and `startsAt`. For a legacy merged record, the replay forks the matching episode and returns the new `incident_id`; subsequent notifications for that same start deduplicate to that incident.

Use the returned ID to inspect and investigate the episode:

```bash
curl -sS -H "Authorization: Bearer $PROJECT_TOKEN" \
  "$API_URL/api/incidents/$EPISODE_INCIDENT_ID"

curl -sS -X POST \
  -H "Authorization: Bearer $PROJECT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"workflow":"agentic"}' \
  "$API_URL/api/incidents/$EPISODE_INCIDENT_ID/investigate"
```

The detail should show the later `first_seen` and that episode's alert timeline. The original incident remains available with its historical events and investigations. If replaying a notification is not possible, fetch the incident list, find the row whose alert timeline contains `starts_at: 2026-12-17T06:31:00Z`, and use the authorized webhook delivery/replay workflow to re-ingest that exact firing before investigating the returned incident ID.

## Verification and limits

- Focused alert lifecycle/normalization tests: **11 passed**.
- Full offline backend suite: **258 passed, 3 deselected**; the excluded tests are the two hosted LLM smoke tests and the real local Streamable HTTP MCP test. Python compilation and `git diff --check` passed.
- No live Grafana webhook payload or persisted incident row was available in this workspace, so the supplied INV identifier and actual episode timeline could not be independently inspected. The time-window isolation and legacy split are verified in SQLite-backed API tests, not against the hosted deployment.
- Notifications without an explicit `startsAt` use the latest unrecovered episode for deduplication. Distinguishing two episodes that have no start timestamps in the payload or stored timeline is not possible from alert name/fingerprint alone.
