import { strict as assert } from "node:assert";
import { execFileSync } from "node:child_process";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
const { chromium } = await import(process.env.PW_MODULE);
const root = process.env.PUZZLE_ROOT;
const read = file => readFileSync(root + "/" + file, "utf8").trim();
const a = "http://" + read("a.addr");
let b = "http://" + read("b.addr");
const endpoint = "/.edgeweir/challenge/verify";
function configure(mode, offset = 0, kid = "k", alt = "image") {
  writeFileSync(root + "/next-settings", JSON.stringify({mode, offset, kid, alt}));
  renameSync(root + "/next-settings", root + "/settings");
}

const browser = await chromium.launch({ headless: true });
try {
  const ctx = await browser.newContext({hasTouch:true, deviceScaleFactor:2, locale:"fr-FR",
    reducedMotion:"reduce", viewport:{width:375,height:812}});
  const page = await ctx.newPage();
  page.setDefaultTimeout(20000);
  const errors = [];
  page.on("pageerror", e => errors.push(e.message));
  page.on("request", r => {
    if (!r.url().startsWith(a+"/") && !r.url().startsWith(b+"/")) errors.push("external");
  });
  const token = () => page.locator('[name="t"]').first().inputValue();
  const target = t => {
    const fields = Buffer.from(t.split(".")[1],"base64url").toString().split("|");
    assert.equal(fields[2],"4");
    assert.equal(Number(fields[6])-Number(fields[5]),120);
    const sealed = fields[9].split(":")[2];
    assert.match(sealed,/^[\w-]{56}$/);
    return JSON.parse(read(sealed));
  };
  const post = (url,t,answer) => ctx.request.post(url+endpoint, {
    form:{t,a:answer,r:"/return"},maxRedirects:0,headers:{"User-Agent":ua,Origin:url},
  });
  const ua = await page.evaluate(()=>navigator.userAgent);
  const submit = async sel => {
    const [response] = await Promise.all([
      page.waitForResponse(r=>r.url().endsWith(endpoint)),page.locator(sel).press("Enter")
    ]);
    await page.waitForLoadState("domcontentloaded");
    return response;
  };
  for (const kind of ["slider","click","rotate"]) {
    await ctx.clearCookies();
    configure(kind);
    const first=await page.goto(a+"/start");
    assert.equal(first.status(),403);
    assert.equal(first.headers()["x-edgeweir-challenge-kind"],kind);
    assert.match(first.headers()["content-security-policy"],/default-src 'none'/);
    assert.doesNotMatch(first.headers()["content-security-policy"],/unsafe-|https?:/);
    assert.match(first.headers()["cache-control"],/no-store/);
    assert.equal(await page.locator("html").getAttribute("lang"),"en");
    await page.locator("#controls").waitFor();
    assert(await page.evaluate(()=>[...document.querySelectorAll("#board img")].every(img=>img.complete && img.naturalWidth>0)));
    await page.screenshot({ path: "out/puzzle/" + kind + ".png", fullPage: true });
    const before = await token();
    const refresh=await submit('[value="refresh"]');
    assert.equal(refresh.status(),403);
    await page.waitForFunction(old=>document.querySelector('[name=t]').value!==old,before);
    const fresh=await token();
    assert.equal((await post(a,before,"0")).headers()["x-edgeweir-challenge-state"],"used");
    const points=target(fresh);
    const cell = (v,i)=>Math.floor(v[2*i]/300)+3*Math.floor(v[2*i+1]/300);
    const tile=i=>page.locator("#tiles button").nth(i);
    const slider=page.getByRole("slider");
    await ctx.setOffline(true);
    if(kind==="click"){
      for(const i of [2,1,0]) await tile(cell(points,i)).tap();
      await page.locator("#undo").tap();
      assert(await page.locator("#verify").isDisabled());
      await tile(cell(points,0)).tap();
    }else{
      await slider.tap();
      assert.notEqual(await slider.inputValue(),"0");
      await page.locator("#reset").tap();
      assert.equal(await slider.inputValue(),"0");
    }
    await ctx.setOffline(false);
    const wrong=await submit("#verify");
    assert.equal(wrong.status(),403);
    await page.getByRole("alert").waitFor();
    await page.setViewportSize({width:812,height:375});
    const t=await token(), expected=target(t);
    const val = kind==="click"?expected.join(","):String(expected[0]);
    const session=await ctx.newCDPSession(page);
    await session.send("Emulation.setPageScaleFactor",{pageScaleFactor:2});
    assert.equal(await page.evaluate(()=>visualViewport.scale),2);
    if(kind==="click"){
      for(let i=0;i<3;i++)await tile(cell(expected,i)).press("Space");
    }else{
      const step=kind==="slider"?100:36;
      for(let i=0;i<Math.floor(expected[0]/step);i++)await slider.press("PageUp");
      // Browsers round PageUp differently for a 359-degree range.
      const remaining = expected[0] - Number(await slider.inputValue());
      for(let i=0;i<Math.abs(remaining);i++)await slider.press(remaining < 0 ? "ArrowLeft" : "ArrowRight");
    }
    assert.equal(await page.locator("[name=a]").inputValue(),val);
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    const [success]=await Promise.all([
      page.waitForResponse(r=>r.url()===a+endpoint),page.locator("#verify").press("Enter")
    ]);
    assert.equal(success.status(),303);
    await page.getByText("origin a").waitFor();
    assert.equal((await page.goto(b+"/accepted")).status(),200);
    assert.equal(await page.locator("body").innerText(),"origin b");
    const cookie=(await ctx.cookies()).find(c=>c.name==="__ew_pass");
    assert(cookie?.httpOnly);
    const other=await ctx.request.get(a.replace("127.0.0.1","localhost")+"/other",{
      headers:{Cookie:"__ew_pass="+cookie.value,"User-Agent":ua}});
    assert.equal(other.status(),403);
    await ctx.clearCookies();
    await session.send("Emulation.setPageScaleFactor",{pageScaleFactor:1});
    await page.setViewportSize({width:375,height:812});
    await page.goto(a+"/start");
    const twice=await token(), both=target(twice);
    const answer=kind==="click"?both.join(","):String(both[0]);
    configure(kind,0,"next");
    const results=await Promise.all([post(b,twice,answer),post(b,twice,answer)]);
    assert.deepEqual(results.map(r=>r.status()).sort(),[303,409]);
    assert.equal(results.filter(r=>r.headers()["set-cookie"]).length,1);
    assert.equal((await page.goto(a+"/after-rotation")).status(),200);
    configure("image",0,"next");
    assert.equal((await page.goto(a+"/after-rollback")).status(),200);
    await ctx.clearCookies();
    configure(kind);
    await page.goto(a+"/start");
    const stale=await token();
    configure(kind,121);
    assert.equal((await post(a,stale,"0")).headers()["x-edgeweir-challenge-state"],"expired");
    configure("image");
    assert.equal((await post(a,stale,"0")).headers()["x-edgeweir-challenge-state"],"expired");
    assert.equal((await page.goto(a+"/start")).headers()["x-edgeweir-challenge-kind"],undefined);
    configure(kind);
    await page.goto(a+"/start");
    const alt=await submit("#fallback");
    assert.equal(alt.headers()["x-edgeweir-challenge"],"captcha");
    await page.locator("#a").fill("K7PXQ");
    await page.locator("#a").press("Enter");
    await page.getByText("origin a").waitFor();
    await ctx.clearCookies();
    const disabled=await browser.newPage({javaScriptEnabled:false,locale:"zh-CN",reducedMotion:"reduce"});
    await disabled.goto(a+"/start");
    const fallback = disabled.getByRole("button", { name:"改用图片验证码" });
    await fallback.waitFor({ state:"visible" });
    assert(await fallback.isEnabled());
    assert(await disabled.locator("#controls").isHidden());
    await fallback.press("Enter");
    await disabled.locator("#a").fill("K7PXQ");
    await disabled.locator("#a").press("Enter");
    await disabled.getByText("origin a").waitFor();
    await disabled.close();
    await page.bringToFront();
    const check=await page.goto(a+"/start");
    assert.equal(+check.headers()["x-test-failures"],["slider","click","rotate"].indexOf(kind)+1);
    console.log(kind,"refresh, touch, wrong, keyboard, cross-node, cross-site, replay, rotation, expiry, rollback and no-JS image OK");
  }
  configure("rotate",0,"k","pow_high");
  const manual=await browser.newPage({javaScriptEnabled:false,reducedMotion:"reduce"});
  await manual.goto(b+"/start");
  const angle=target(await manual.locator("[name=t]").inputValue())[0];
  await manual.locator("#manual").fill(String(angle));
  await manual.locator("#manual").press("Enter");
  await manual.getByText("origin b").waitFor();
  await manual.close();
  await page.bringToFront();
  await page.goto(a+"/start");
  await page.locator("#fallback").tap();
  await page.getByText("origin a").waitFor();
  execFileSync("docker",["restart","-t","1",process.argv[2]+"-b"]);
  // Docker may allocate a different ephemeral port on restart.
  b = "http://" + execFileSync("docker", ["port", process.argv[2]+"-b", "8080/tcp"], {encoding:"utf8"}).trim();
  assert.equal((await page.goto(b+"/after-restart")).status(),200);
  await ctx.clearCookies();
  const unsafe=await ctx.request.post(b+"/purchase",{data:"test"});
  assert.equal(unsafe.status(),403);
  assert.equal(unsafe.headers()["x-edgeweir-challenge"],"required");
  assert.deepEqual(errors,[]);
  console.log("high PoW, restart, non-idempotent POST, CSP OK");
  // Compare uncached challenge responses, including the local socket and
  // the test recorder. The old image pool is the control.
  for (const mode of ["image", "slider", "click", "rotate"]) {
    configure(mode);
    const times = [];
    let failures = 0;
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < 20; i++) {
        const start = performance.now();
        const res = await ctx.request.get(a + "/start");
        times.push(performance.now() - start);
        if (res.status() !== 403 || (res.headers()["x-edgeweir-challenge-kind"] ?? "image") !== mode) failures++;
        await res.dispose();
      }
    }
    times.sort((x, y) => x - y);
    console.log(mode, "3x20 p50/p95 ms", ((times[29]+times[30])/2).toFixed(2), times[56].toFixed(2), "errors", failures);
    assert.equal(failures, 0);
  }
  const peak = execFileSync("docker", ["exec", process.argv[2]+"-a", "cat", "/sys/fs/cgroup/memory.peak"], {encoding:"utf8"});
  console.log("OpenResty A peak bytes", peak.trim());
  assert(Number(peak) > 0 && Number(peak) <= 128*1024*1024);
}finally{await browser.close()}
