---
name: accessibility
description: WCAG 2.2 AA accessibility standards for Threat Modelling Studio, React Flow diagrams, and axe-core audits.
---

# Accessibility Skill (WCAG 2.2 AA)

## Core Requirements
- All interactive controls must be keyboard-operable with visible focus indicators (`:focus-visible`) and logical tab order.
- Colour must never be the sole indicator of severity, trust boundaries, or quality gate status; pair colour with text labels, icons, or patterns.
- Maintain >= 4.5:1 contrast for normal text and >= 3:1 for large text and UI components.
- Provide `aria-live` polite/assertive regions for async state changes (autosave, AI analysis, validation errors).

## Diagram Editor Accessibility
- Every React Flow canvas must have a keyboard-accessible **Table View** alternative listing all nodes, trust boundaries, and data flows with full edit/threat-inspection capability.
- Support keyboard shortcuts for panning, zooming, node selection, and opening linked threats, documented in an accessible shortcut dialog.
- Run `@axe-core/playwright` on all primary views in CI with zero critical or serious violations.
