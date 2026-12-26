'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {pathToFileURL} = require('node:url');
const {chromium} = require('playwright-core');

async function test() {
  const [html, input, mode] = process.argv.slice(2);
  const credential = fs.readFileSync(0, 'utf8');
  const browser = await chromium.launch({
    executablePath: process.env.APATE_TEST_CHROMIUM || undefined,
    headless: true, args: ['--disable-background-networking']
  });
  try {
    const context = await browser.newContext({offline: true, acceptDownloads: true});
    const external = [];
    context.on('request', r => {
      const protocol = new URL(r.url()).protocol;
      if (!['data:', 'blob:', 'file:'].includes(protocol)) external.push(protocol);
    });
    const page = await context.newPage();
    page.setDefaultTimeout(fs.statSync(input).size >= 50_000_000 ? 360000 : 20000);
    const keyOnly = process.env.APATE_TEST_KEYBOARD === '1';
    const activate = selector => keyOnly ? page.locator(selector).press('Enter') : page.click(selector);
    await page.goto(pathToFileURL(html).href);
    await page.setInputFiles('#pick', input);
    if (mode === 'rk') await page.locator('#key').press('Space');
    await page.fill('#secret', credential);
    await activate('#open');
    await page.waitForSelector('#space');
    assert.equal((await page.inputValue('#secret')).length, 0, 'credential clearing');
    await activate('#select');
    assert.equal(await page.isVisible('#tooBig'), true, 'size warning');
    assert.equal(await page.isDisabled('#save'), true, 'export cap');
    await activate('#select');
    await activate('#verify');
    await page.waitForFunction(() => /全部内容验证通过|All contents verified/.test(document.querySelector('#status').textContent));
    await page.locator('#list label').filter({hasText:'range.bin'}).locator('input').press('Space');
    await activate('#save');
    await page.waitForSelector('#download');
    const download = page.waitForEvent('download');
    await activate('#download');
    await (await download).saveAs('one.zip');
    await activate('#lock');
    assert.equal(await page.locator('#list label').count(), 0, 'lock');
    assert.deepEqual(external, [], 'protocols ' + external.join(','));
  } finally {
    await browser.close();
  }
}

test().catch(e => {
  // Do not print Playwright call logs containing text-field values.
  console.error('Browser recovery check failed', e.name, e.name === 'AssertionError' ? e.message.split('\n')[0] : '');
  process.exitCode = 1;
});
