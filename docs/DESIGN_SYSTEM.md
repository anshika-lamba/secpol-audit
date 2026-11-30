# secpol-audit frontend design system

## Product concept

The interface is an evidence instrument for QNX security engineers. Its visual signature is a projected privilege-transition topology: the same three-process path shown in the foreground is echoed as a restrained spatial wireframe, with small packets moving along the two declared transitions. The visual is not a generic particle field; it is a representation of the product's core object.

## Art direction

- **Foundation:** graphite/near-black surfaces (`#080b0e`, `#0d1318`, `#11191f`) with near-white primary text.
- **Accent:** signal lime (`#c7ee78`) for selected states, focus, and evidence-positive states. Red is reserved for denied/error semantics; blue is reserved for a distinct data category.
- **Typography:** system sans for narrative and interface labels; monospace for process names, commands, identifiers, and records. No remote fonts or runtime assets.
- **Surfaces:** hairline neutral borders, modest radii, restrained elevation. No glass-card stack or gradient wash.
- **Hierarchy:** proposition → interactive evidence replay → evidence model → remediation → scope and limitations → workbench.

## Spatial enhancement

`docs/index.html` contains a dependency-free WebGL scene spanning the hero background, masked away from the headline to preserve legibility, and visually tied to the actual two-hop process diagram. It draws a bounded 3D wire lattice, three process anchors, the two-hop route, and small packets moving along the route. The vertex shader applies perspective depth, low-frequency camera drift, pointer parallax, and a restrained scroll-linked camera offset. HTML process labels and scenario controls remain the source of truth; the scene is illustrative rather than a live kernel graph.

Runtime constraints:

- no Three.js or external runtime dependency; native WebGL is used when available;
- device pixel ratio capped at 1.35;
- animation pauses when the scene is off-screen or the document is hidden;
- reduced-motion preference stops the scene and hides the canvas, retaining the static process diagram;
- pointer movement and ordinary page scroll gently influence the scene camera without intercepting scrolling;
- if WebGL is unavailable, a static 2D topology fallback is drawn and the HTML process path remains fully readable.

## Interaction and accessibility

- Semantic links navigate; buttons change the evidence scenario or open the mobile navigation.
- The mobile navigation exposes `aria-expanded`, closes on link selection and Escape, and restores focus to its trigger on Escape.
- Skip-to-content and visible focus rings are present.
- The scenario state is represented in text and border treatment, not color alone.
- The process path has a textual accessible label; Canvas is `aria-hidden`.
- The workbench preserves its seven navigable views and keyboard-operable receipt rows.
- Both surfaces use responsive layouts; no horizontal overflow was observed at 390px or at a 720px viewport (a 200%-zoom-width check for a 1440px desktop layout).

## Verification record

The v7 frontend was checked with the repository test suite and a local Chromium interaction pass. The browser pass covered the M3/M0 switch, mobile navigation by keyboard, Escape/focus restoration, reduced-motion fallback, all seven workbench views, mobile overflow, and JavaScript page errors. Python tests and evidence replay checks are recorded in the submission handoff.

The WebGL scene is an illustrative projection of the declared process path, not a live kernel graph. The actual claims remain grounded in the committed KPROBE and SECPOLEV evidence records displayed in the workbench.


## Workbench motion

The workbench adds a restrained pulse to allowed transition arrows to make the active path easier to follow. It is disabled under `prefers-reduced-motion`. The pulse is not a status source; the text and evidence-state labels remain authoritative.

## Topology renderer (v8)

The landing hero's policy topology is scenario-aware: M3 shows the two-hop lime escalation path; M0 shows the coral first-hop denial and dims the unreached node. WebGL uses aspect-correct perspective and clamped point sizes. A perspective 2D fallback mirrors the scenario state. Reduced-motion preferences retain a static topology while stopping camera drift and packet animation. See `V8_FRONTEND_NOTES.md` for verification scope and the WebGL-rendering caveat.


## Cross-surface consistency (Phase 3)

The public Overview, Workbench, Blast Explorer, and Codelab share a graphite foundation (`#080b0e` / `#10171c`), near-white text, muted secondary labels, hairline borders, modest corner radii, and signal lime (`#c7ee78`). Lime indicates focus, selection, and positive evidence; coral remains reserved for denied/error semantics; amber for caution. Narrative uses system sans; identifiers, commands, and records use monospace.

The Codelab retains its step navigation, progress state, quizzes, copy controls, and evidence legend, but now sits beneath the shared product masthead and uses the common palette and responsive spacing. Blast Explorer retains its data visualization and evidence matrix while adopting the shared header, typography, panel treatment, and navigation. Cohesion means shared visual grammar, not identical information architecture.
