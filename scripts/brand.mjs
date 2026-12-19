// Renders site/brand/og.html → site/public/og.png (1200×630) and site/brand/icon.svg → PNG icons + favicon.ico.
// Runs in CI (needs Chrome): npm i --no-save puppeteer-core@24 @fontsource/inter@5.2.8 && node scripts/brand.mjs
import { copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const root = process.cwd();
const brand = join(root, "site/brand");
const out = join(root, "site/public");
const { default: puppeteer } = await import("puppeteer-core");
const browser = await puppeteer.launch({
  executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome",
  args: ["--no-sandbox", "--font-render-hinting=none"],
});
const page = await browser.newPage();

await page.setViewport({ width: 1200, height: 630, deviceScaleFactor: 1 });
await page.goto(pathToFileURL(join(brand, "og.html")).href, { waitUntil: "networkidle0" });
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: join(out, "og.png"), type: "png" });

const svg = readFileSync(join(brand, "icon.svg"), "utf8");
copyFileSync(join(brand, "icon.svg"), join(out, "favicon.svg"));
const icon = async (size, file) => {
  await page.setViewport({ width: size, height: size, deviceScaleFactor: 1 });
  await page.setContent(`<html><body style="margin:0;background:transparent">${svg.replace("<svg", `<svg width="${size}" height="${size}"`)}</body></html>`);
  return page.screenshot({ type: "png", omitBackground: true, ...(file ? { path: join(out, file) } : {}) });
};
await icon(512, "icon-512.png");
await icon(192, "icon-192.png");
await icon(180, "apple-touch-icon.png");
const pngs = [await icon(16), await icon(32), await icon(48)];
await browser.close();

// favicon.ico with embedded PNGs (supported by every current browser).
const header = Buffer.alloc(6);
header.writeUInt16LE(0, 0);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(pngs.length, 4);
let offset = 6 + 16 * pngs.length;
const dir = pngs.map((png, i) => {
  const size = [16, 32, 48][i];
  const e = Buffer.alloc(16);
  e.writeUInt8(size, 0);
  e.writeUInt8(size, 1);
  e.writeUInt16LE(1, 4);
  e.writeUInt16LE(32, 6);
  e.writeUInt32LE(png.length, 8);
  e.writeUInt32LE(offset, 12);
  offset += png.length;
  return e;
});
writeFileSync(join(out, "favicon.ico"), Buffer.concat([header, ...dir, ...pngs.map((p) => Buffer.from(p))]));
console.log("wrote og.png, favicon.svg, favicon.ico, apple-touch-icon.png, icon-192.png, icon-512.png");
