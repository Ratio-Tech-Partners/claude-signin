// Screenshots the live website (desktop and phone) so a person can check how it looks.
// SITE_URL=https://… node site-shots.mjs  (needs puppeteer-core and Chrome)
import { mkdirSync } from "node:fs";
const { default: puppeteer } = await import("puppeteer-core");
const url = process.env.SITE_URL;
mkdirSync("shots", { recursive: true });
const browser = await puppeteer.launch({ executablePath: process.env.CHROME_PATH || "/usr/bin/google-chrome", args: ["--no-sandbox"] });
const page = await browser.newPage();
for (const [name, vp] of [["desktop", { width: 1366, height: 900 }], ["phone", { width: 390, height: 844, isMobile: true, deviceScaleFactor: 2 }]]) {
  await page.setViewport(vp);
  await page.goto(url, { waitUntil: "networkidle0" });
  await new Promise((r) => setTimeout(r, 2500));
  await page.screenshot({ path: `shots/${name}.png`, fullPage: true });
}
await browser.close();
console.log("wrote shots/desktop.png and shots/phone.png");
