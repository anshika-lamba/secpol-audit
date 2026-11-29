# v8 frontend patch notes

## Topology renderer corrections

- Clamped WebGL point sizes to a visible 3–18 CSS-pixel-equivalent range after perspective scaling; node and evidence-packet sizes are now independently controlled.
- Corrected horizontal perspective projection for the canvas aspect ratio in both the WebGL vertex shader and the 2D fallback.
- Split the policy path from the low-alpha lattice buffer. M3 draws both hops in signal lime; M0 draws only the first, denied hop in coral and suppresses the unreached second hop.
- Connected both hero and evidence-replay scenario controls to the topology renderer, so the scene follows the selected M3/M0 state.
- Increased mobile canvas visibility and allowed the topology to show through the evidence panel while preserving its text and node-card contrast.
- Reduced-motion mode now displays a static scene instead of hiding the canvas; animated packets, pointer parallax, and camera movement are stopped.
- The 2D perspective fallback also reacts to M3/M0 and remains visible in reduced-motion mode.

## Verification

- `python -m pytest -q`: 272 passed (including new frontend regression assertions).
- `python harness/verify_offline.py`: all 5 committed QNX log comparisons matched.
- `python harness/verify_offline.py --fixtures`: all 5 fixture comparisons matched.
- Inline JavaScript syntax check: passed with Node.js.
- Chromium Playwright smoke test: no page errors; M0/M3 switch updates; reduced-motion canvas remains displayed; mobile horizontal overflow is 0.
- Screenshots captured at desktop and mobile sizes.

## Important limitation

The Chromium environment used for these screenshots does not expose a WebGL context (`getContext('webgl')` returns null), so these screenshots exercise the improved 2D perspective fallback, not the WebGL shader. The WebGL shader changes are syntax-checked as JavaScript string content but have not been GPU-rendered or visually validated in this environment. Do not treat the screenshots as proof of live WebGL output.
