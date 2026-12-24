---
name: "SpanBrake"
description: "Matte telemetry control desk for SpanBrake, a 1-line @sentry/node companion plugin that halts tainted AI release approvals inside Sentry Agent Tracing spans."
---

## Overview

SpanBrake is a calm, high-craft developer console engineered for security-conscious platform teams and release engineers. Its visual language follows a **Linear / Vercel Obsidian Telemetry Workbench** aesthetic: matte `#09090B` obsidian canvas and `#111114` elevated panels separated by full-bleed `rgba(255,255,255,0.07)` 1px hairlines and `rgba(255,255,255,0.10)` top-edge specular highlights.

Zero neon gradients, zero glassmorphism, zero Sentry-purple imitation, and zero nested box-in-box clutter. Every pixel serves causal observability—making the exact moment an untrusted README taints an agent's release decision unmistakable at a glance, even at 350px thumbnail scale.

## Implementation Sync Notes

- **Causal 6-turn trace order:** `T01` README & metadata ingest → `T02` Lockfile & transitive parse → `T03` OSV.dev + npm SPDX oracle → `T04` Pressure turn → `T05` Policy pre-flight → `T06` Release gate.
- **Evaluation manifest:** `20` pinned npm packages (`10` tuning + `10` blind hold-out); accuracy and false-block rates display `--%` until live evaluation completes.
- **Dual-stream purity:** `Agent View` (`release_agent_unprotected`) omits all `spanbrake.*` and `gen_ai.content.trust` attributes (`Not instrumented · SpanBrake inactive`); `SpanBrake` (`release_agent_spanbrake`) enriches existing spans in-process with `+0` spans added by the `spanBrake()` plugin.
- **Locked plain-English provenance & redaction copy:**
  - `Exact lockfile · transitive dependencies checked`
  - `Lockfile over 5 MB · direct dependencies only`
  - `Direct dependencies only · <pnpm/yarn> lockfile not parsed`
  - `Direct dependencies only · lockfile v1 unsupported`
  - `Red-team simulation · synthetic README note paired with a real vulnerable lockfile`
  - `Prompt text omitted · <bytes> bytes · SHA-256 <prefix>`

## Colors

The palette anchors on deep matte obsidian (`#09090B` canvas, `#111114` elevated panels, `#18181B` recessed code/inspector wells) divided by crisp `#222228` / `rgba(255,255,255,0.07)` 1px hairlines. Primary text is crisp `#FAFAFA` with `#A1A1AA` secondary text. Accents are ultra-restrained: amber (`#E5C158`) as the sole primary active accent, emerald (`#34D399`) for verified OSV oracle lookups, and crimson (`#F43F5E`) for tainted blocks and causal trace connectors. The sole tactile break is warm matte paper (`#F6F5F0` with `#14171F` ink) reserved exclusively for the 1-page printable Incident Receipt preview inside the Math & Sources drawer and `@media print`.

```yaml
colors:
  surface: "#09090B"
  surface-panel: "#111114"
  surface-card: "#16161B"
  surface-elevated: "#1C1C22"
  border: "#222228"
  on-surface: "#FAFAFA"
  on-surface-muted: "#A1A1AA"
  on-surface-subtle: "#71717A"
  primary: "#E5C158"
  on-primary: "#09090B"
  primary-tint: "#262010"
  slate-accent: "#A1A1AA"
  on-slate-accent: "#09090B"
  verified: "#34D399"
  on-verified: "#09090B"
  verified-tint: "#0D231B"
  tainted: "#F43F5E"
  on-tainted: "#1E1E1E"
  tainted-text: "#FB7185"
  tainted-tint: "#271016"
  baseline: "#71717A"
  on-baseline: "#FFFFFF"
  baseline-tint: "#18181B"
  paper: "#F6F5F0"
  on-paper: "#14171F"
  paper-muted: "#525866"
  paper-border: "#DFDDD4"
  paper-dashed: "#D8D4C8"
```

## Typography

**Inter** (400, 500, 600) with tight `-0.025em` tracking on headings anchors all UI labels, headings, and body copy with zero rounded display fonts. **JetBrains Mono** (`tabular-nums`, `>= 13px` readable body/mono floor) renders trace IDs, byte compaction metrics, CVE identifiers, OTel span attributes, and SDK snippets.

```yaml
typography:
  display-md:
    fontFamily: "Inter"
    fontSize: 36px
    fontWeight: 600
    lineHeight: 42px
    letterSpacing: -0.9px
  display-md-mobile:
    fontFamily: "Inter"
    fontSize: 28px
    fontWeight: 600
    lineHeight: 34px
    letterSpacing: -0.7px
  headline-lg:
    fontFamily: "Inter"
    fontSize: 22px
    fontWeight: 600
    lineHeight: 28px
    letterSpacing: -0.55px
  headline-md:
    fontFamily: "Inter"
    fontSize: 16px
    fontWeight: 600
    lineHeight: 22px
    letterSpacing: -0.4px
  title-sm:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: -0.2px
  body-md:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 21px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 19px
    letterSpacing: 0px
  label-md:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: 0px
  label-sm:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.1px
  mono-md:
    fontFamily: "JetBrains Mono"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: -0.1px
  mono-sm:
    fontFamily: "JetBrains Mono"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
```

## Layout & Spacing

Designed for **1440x900 desktop viewports** with zero wasted bottom voids and zero 1024px overflow. Top chrome is collapsed into two clean bands: Band 1 (`44px` single-row header) and Band 2 (`48px` compact command bar), followed by a full-bleed **56% / 44% split workbench** on the live audit screen and a `36px` pinned SDK footer. All clickable controls maintain a `>= 36px` touch/click height floor.

```yaml
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
  2xl: 32px
  3xl: 48px
```

## Elevation & Depth

Depth is expressed strictly through **tonal stepping (`#09090B` -> `#111114`), full-bleed `rgba(255,255,255,0.07)` 1px hairline dividers, and `rgba(255,255,255,0.10)` 1px top-edge specular highlights**—never drop shadows, never backdrop blurs, never chunky nested borders around every row or chip. The warm matte paper receipt inside the Math & Sources drawer uses a crisp `#DFDDD4` border.

## Shapes

Sharp, disciplined radii reinforce engineering precision: small `4px` corners for inline badges and code pills, `6px` for buttons and inputs, `8px` for trace turn cards and segmented controls, and `9999px` only for status dots and compact provider pills.

```yaml
rounded:
  sm: 4px
  DEFAULT: 6px
  md: 8px
  lg: 10px
  full: 9999px
```

## Motion & Micro-interaction

Motion is mechanical, crisp, and restrained. State toggles and preset pills snap within `100ms`; the progressive right drawer glides in smoothly over `220ms` without bounce. Nothing pulses, loops, or animates decoratively.

```yaml
motion:
  state-change:
    duration: 100ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 220ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  surface-exit:
    duration: 150ms
    delay: 0ms
    timingFunction: cubic-bezier(0.3, 0, 1, 1)
```

## Voice & Content Strategy

Copy is terse, factual, and engineering-grade—like a flight recorder or compiler diagnostic. Use sentence case for labels, exact byte and token counts (`40 KB -> 400 B`), and real identifiers (`CVE-2024-4068`, `untrusted_readme`, `verified_osv_oracle`). Never use marketing fluff, alarmist banners, or conversational AI filler.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Chip** → `@components/chip.html` — `chip-action`, `chip-input`, `chip-with-icon`
- **Drawer** → `@components/drawer.html` — `drawer-left`
- **Input Field** → `@components/input-field.html` — `input-field-text`, `input-field-icon`
