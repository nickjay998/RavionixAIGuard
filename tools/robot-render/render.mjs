// F21: renders the robot companion into PNG frames for the desktop app (dev-time only; never shipped).
// Uses the Chrome or Edge already installed (puppeteer-core never downloads a browser) and blocks every request that is
// not a local file, so a render can't reach the network. See README.md.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import puppeteer from 'puppeteer-core';

const here = path.dirname(fileURLToPath(import.meta.url));
const assets = path.resolve(here, '..', '..', 'src', 'Ravionix.AIGuard.Desktop', 'Assets', 'Robot');
// Right frames (docked right) at the top of Assets/Robot; left frames (docked left) in Assets/Robot/Left.
const SIDES = { right: assets, left: path.join(assets, 'Left') };
const browsers = [
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
];
const executablePath = process.env.AIGUARD_BROWSER ?? browsers.find(fs.existsSync);
if (!executablePath) {
  throw new Error('No installed Chrome or Edge found; set AIGUARD_BROWSER to one.');
}

// Each mood is a short loop the app plays forward then back (so it joins up without a jump).
const FPS = 12;
const SECONDS = 2;
const SCALE = 1.5; // 255 x 240 pixels: sharp at Small and Medium on a 100-150% screen.
// AIGUARD_MOODS=alert re-renders only those moods (F21d); the other frames stay as committed.
const ONLY = process.env.AIGUARD_MOODS?.split(',').map((m) => m.trim()).filter(Boolean);
const MOODS = {
  sleep: { blinkAt: -1, talking: false },
  calm: { blinkAt: 1.2, talking: false },
  scan: { blinkAt: -1, talking: false },
  happy: { blinkAt: -1, talking: false },
  alert: { blinkAt: -1, talking: true },
};

const browser = await puppeteer.launch({
  executablePath,
  headless: true,
  args: ['--allow-file-access-from-files', '--disable-background-networking', '--no-first-run', '--use-angle=swiftshader', '--enable-unsafe-swiftshader'],
});
try {
  const page = await browser.newPage();
  await page.setRequestInterception(true);
  page.on('request', (request) => (request.url().startsWith('file://') ? request.continue() : request.abort()));
  await page.setViewport({ width: 170, height: 160, deviceScaleFactor: SCALE });
  for (const [side, out] of Object.entries(SIDES)) {
  await page.goto(`${pathToFileURL(path.join(here, 'render.html')).href}?scale=${SCALE}&side=${side}`);
  await page.waitForFunction('window.ready === true');
  const canvas = await page.$('#robot');

  fs.mkdirSync(out, { recursive: true });
  for (const [mood, options] of Object.entries(MOODS).filter(([m]) => !ONLY || ONLY.includes(m))) {
    for (let i = 0; i < FPS * SECONDS; i++) {
      await page.evaluate((m, t, o) => window.renderAt(m, t, o.blinkAt, o.talking), mood, i / FPS, options);
      const file = path.join(out, `${mood}-${String(i).padStart(2, '0')}.png`);
      await canvas.screenshot({ path: file, omitBackground: true });
    }

    console.log(`${side} ${mood}: ${FPS * SECONDS} frames`);
  }
  }
} finally {
  await browser.close();
}
