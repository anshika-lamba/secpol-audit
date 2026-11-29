# v7 frontend implementation notes

## What changed from v6

- Replaced the hero's Canvas 2D projection with a dependency-free WebGL scene.
- The scene uses actual 3D coordinates, a perspective projection in the vertex shader, a depth-bearing wire lattice, process anchors, and moving packets along the two-hop path.
- Pointer position and ordinary scroll gently influence camera orientation; scrolling is never intercepted.
- Rendering is bounded to a 1.35 device-pixel ratio and pauses when the hero leaves the viewport or the document is hidden.
- `prefers-reduced-motion` stops the renderer and hides the animated canvas; the HTML path remains fully visible.
- If WebGL cannot be initialized, a static 2D perspective topology is drawn. The scene is decorative explanation only; all product state remains in semantic HTML and evidence data.
- Added a restrained pulse to allowed path arrows in the workbench, disabled for reduced motion.
- Added regression assertions for the WebGL implementation, fallback, and reduced-motion contract.

## Verification performed

- `python -m pytest -q`: 272 passed.
- `python harness/verify_offline.py`: 5/5 committed QNX log replays MATCH.
- `python harness/verify_offline.py --fixtures`: 5/5 synthetic fixture replays MATCH.
- Host C parser: compiled with `-Wall -Wextra -Werror` and passed.
- Node syntax checks passed for inline JavaScript in the landing page and generated workbench.
- Chromium interaction checks: no page errors; M0/M3 scenario switch works; 390px viewport has zero horizontal overflow; mobile nav opens, Escape closes it and restores focus; reduced-motion hides the animated scene.

## Explicit limitation

The available Chromium runtime in this build environment did not expose a WebGL context, so the browser check exercised the static 2D fallback, not the live WebGL shader rendering. The WebGL path is implemented in the artifact but must still be visually verified in a WebGL-capable browser/GPU before claiming that the 3D scene has been end-to-end browser-validated. No QNX target boot was performed as part of this frontend pass.
