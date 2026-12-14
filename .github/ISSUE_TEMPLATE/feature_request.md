---
name: New detection request
about: Ask for a new detection skill or offline triage tool (or another improvement)
title: "[detection] "
labels: enhancement
assignees: ""
---

**What should secai detect?**

<!-- One paragraph. Name the weakness, misconfiguration or indicator,
     and the question the new skill/tool would answer. -->

**Skill or tool?**

<!-- - skill (`skills/`): checks a live target, request-based, budgeted
     - tool (`tools/`): analyses an artefact offline (logs, exports,
       configs, binaries) with zero network
     Most requests fit an offline tool. If yours needs live requests,
     say why an offline variant would not work. -->

**Evidence in → decision → findings out**

<!-- What input does it read, what fixed rule decides, and what does a
     finding row look like? Which level could it reach (L1 lead only, or
     L3+ with a proof)? -->

**Sample input (redacted)**

<!-- A minimal example that SHOULD fire. Remove hostnames, IPs,
     credentials and personal data. -->

**False-positive control**

<!-- A lookalike input that must NOT fire (a hardened config, a patched
     version, a benign tool). Every new detection ships with one. -->

**References**

<!-- Advisory, CVE, vendor doc, ATT&CK technique, or prior art in other
     tools. Check `skills/registry.json` and `tools/` for overlap first. -->

**Willing to contribute it?**

<!-- PRs welcome: see CONTRIBUTING.md. -->
