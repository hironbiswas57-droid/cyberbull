# Cyberbull UI reference asset register

**Source folder:** `E:\defendus_cyberbull\assets`  
**Use:** Visual references for Cyberbull's original UI implementation.  
**Distribution:** None of these image/GIF files are copied into the Cyberbull repo or public Render bundle. Their creators and reuse terms are not fully documented in the folder. Confirm rights before redistributing any source artwork.

| Reference file | Visible/source clue | Design cues considered | Production treatment |
|---|---|---|---|
| `AI Website Design - UXMEE.jpg` | UXMEE wordmark | Dark workspace, subtle technical traces | Reference only; no screenshot or artwork reused |
| `AIR.jpg` | No clear attribution in filename | Quiet dark field with a small green focal element | Reference only |
| `Cyberkongz _ Landing page _ NFT _ WEB 3_0 - Yuliia Salivon.jpg` | Filename credits Yuliia Salivon; Cyberkongz/NFT design | Strong hero hierarchy and layout adaptation across sizes | Reference only; no logo, copy, pixel art, or layout copied |
| `Daniella.jpg` | No clear attribution in filename | Serif message paired with a restrained generative form | Reference only; Cyberbull uses its own text and generated geometry |
| `download (25).jpg` | No clear attribution in filename | High contrast and coarse geometric transitions | Reference only |
| `download (26).jpg` | No clear attribution in filename | Layered windows and depth | Reference only; no window imagery reused |
| `download (27).jpg` | Screenshot includes “Code by meowish” | Spatial motion and sparse points | Reference only; no supplied code or artwork reused |
| `Graphic Realism Motion Design - Nexus Creative System Animation.jpg` | Nexus title | Typography scale and grid rhythm | Reference only |
| `Hacker Hacker Man GIF – Hacker Hacker Man Hacking – Ищите GIF-файлы и обменивайтесь ими.gif` | Search/result wording in filename | Dark field with a restrained motion cue | Reference only; not embedded |
| `Reblog by @driveradio · 1 image.gif` | Filename credits `@driveradio` | Slow 3D movement and low contrast | Reference only; not embedded |
| `Starfoullah'2097.gif` | No clear attribution in filename | Network-like green traces | Reference only; not embedded |
| `Transaction Video.jpg` | No clear attribution in filename | Diffuse lights and depth cues | Reference only; Cyberbull uses its own Three.js scene |

## UI implementation

The landing-page canvas is generated from original Cyberbull Three.js geometry: small muted-sage points and links that drift slowly behind the hero shield. It is intentionally not a recreation of any reference asset. The animation starts only while the hero is visible, pauses when the tab is hidden, uses a capped device-pixel ratio, and falls back to the existing CSS illustration when WebGL is unavailable or reduced motion is requested.

Three.js is loaded and bundled locally (MIT license); there is no external rendering CDN. The dashboard's navigation and existing controls remain TypeScript-driven.
