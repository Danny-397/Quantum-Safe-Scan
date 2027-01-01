// Renders assets/social-card.html to both share images. Needs Playwright:
//   npm install --no-save playwright && npx playwright install chromium
//   node tools/build_social_card.cjs
// The website image comes out over 1 MB. Reduce it to 256 colours (Pillow's
// quantize, or pngquant) before committing: some chat apps skip large previews.
const path = require('path');
const { pathToFileURL } = require('url');
const { chromium } = require('playwright');

const root = path.join(__dirname, '..');
const cards = [
  { file: 'assets/social-preview.png', width: 1280, height: 640, scale: 1 },  // GitHub
  { file: 'frontend/og-image.png', width: 1280, height: 672, scale: 1.875 },   // website, 2400x1260
];

(async () => {
  const browser = await chromium.launch();
  for (const { file, width, height, scale } of cards) {
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: scale });
    await page.goto(pathToFileURL(path.join(root, 'assets/social-card.html')).href);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: path.join(root, file) });
    console.log(file);
  }
  await browser.close();
})();
