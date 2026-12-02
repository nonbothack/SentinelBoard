# SentinelBoard design chart

Stack: React 19, TypeScript, Vite, Tailwind 4, Radix/shadcn components, Supabase.
Platforms: responsive web; established dark-only theme.
Visits: on

## Top tasks
1. Review security events and resume an incident from the dashboard.
2. Enrich an IOC and inspect provider evidence.
3. Replay event evidence and test a detection rule in Detection Lab.

## Users and context
SOC analysts at a desk, with keyboard navigation and occasional narrow-screen access. Favor readable evidence and concise actions over promotional content.

## Brand
- Color: existing warm dark layers and blue `--accent-primary: #4f8fff`, from `src/index.css` and the original project blueprint.
- Type: existing sans-serif chrome and monospace security data. No new fonts.
- Keep: severity colors, explicit severity words, shield identity, 56px navigation rail with labels on hover/focus, existing routes and order.
- Style: existing workbench design; no replacement preset applied.

## Accepted
- Dark-only theme is an existing product decision, not an unimplemented light-mode toggle.
- Severity colors, sample-data labels and operational status labels are meaningful information. Do not remove them to reduce detector counts.
- The icon rail is an established navigation choice. A mobile navigation redesign needs a separate decision.

- Detection Lab: source scope and explicit sample labels remain visible. Desktop co-occurrence links become a compact entity index on phones; native buttons retain the same filters. Mobile jump controls supplement the existing panel order.

## Off limits for a visual treatment
Authentication contracts, database schemas, RLS, enrichment/detection logic, ingestion, telemetry provenance, and service integrations. No fabricated production data or metrics. No new runtime dependencies.

## Tool provenance
This pass used the actual `erkamyaman/unslop-anything` repository, v3.4.0 at `45e97c36979db0db2af9d9946197d18574b6d358`, cloned locally. The `treat` workflow, web/source profile, detector, treatment guide and fresh visual review were used. The skill was not added to application dependencies.
