# Robot renderer (development only)

Renders the robot companion (F21) into the PNG frames in `src/Ravionix.AIGuard.Desktop/Assets/Robot`. The app only
plays those frames. No three.js, browser or web engine ships, and normal builds and CI never need npm or this folder.

The scene is the owner-approved design (`design/robot-wall-widget.html` in the reviewer's folder): `render.html` holds
the robot alone, with each mood set directly and each frame rendered at a fixed time, so the frames are reproducible.

## Regenerate the frames

```powershell
cd tools/robot-render
npm ci --ignore-scripts      # exact versions from package-lock.json; no install scripts run
npm audit                    # report the result with the change
node render.mjs              # writes 5 moods x 24 frames (255 x 240) into the app's Assets/Robot
```

- `AIGUARD_MOODS=alert node render.mjs` re-renders only the listed moods (both sides) and leaves the others as committed.
- `puppeteer-core` drives the Chrome (or Edge) already installed; it never downloads a browser. Set
  `AIGUARD_BROWSER` to a browser's path to choose another one.
- The page loads three.js from `node_modules` only, and `render.mjs` aborts every request that is not a local file, so a
  render can't reach the network.
- Each mood is a 2-second loop at 12 frames a second; the app plays it forward then back. The frames are committed, and
  `RobotTests` checks the set and its size budget (under 3 MB).
