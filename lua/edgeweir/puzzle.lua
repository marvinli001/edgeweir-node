-- Public PNGs only. Each click button represents a disjoint third of each
-- axis. Mouse, keyboard and touch all submit the centre of the chosen cell.
local M = {}

M.style = [[
#puzzle{max-width:320px;margin:24px auto 0}
#board{position:relative;margin:12px auto;overflow:hidden;border-radius:12px}
#board img{display:block;width:100%;height:auto;user-select:none;pointer-events:none}
#board #piece{position:absolute;inset:0 auto auto 0;width:16.666667%}
#board.click,#board.rotate{max-width:216px}
#tiles{display:grid;grid-template-columns:repeat(3,1fr);position:absolute;inset:0}
#tiles button{position:relative;background:transparent;cursor:pointer;border:0}
#tiles button:focus-visible,#tiles button[aria-pressed=true]{outline:3px solid #172d40;outline-offset:-5px}
#tiles button:not(:empty):after{content:attr(data-order);position:absolute;right:1px;top:1px;
  background:#172d40;color:white;border-radius:50%;width:20px;line-height:20px;font-size:14px}
#puzzle input[type=range]{display:block;width:100%;min-height:44px;margin:0;accent-color:var(--brand)}
#puzzle button,#puzzle .btn{min-height:44px;white-space:normal;height:auto}
#puzzle button:disabled{opacity:.55;cursor:default}
#puzzle .actions{display:flex;flex-wrap:wrap;gap:12px;align-items:center}
#puzzle .alt{margin:0;text-decoration:underline;text-underline-offset:4px}
#puzzle output{display:block;font:14px/24px var(--mo);text-align:center}
#puzzle .manual{display:block;max-width:100%;height:auto;margin:12px auto}
#puzzle .prompt{font-weight:600;font-size:16px}
@media (forced-colors:active){#tiles button:focus-visible{outline-color:Highlight}}
]]

local script = [=[
(function(){
  const form=document.getElementById('puzzle'), range=form.querySelector('input[type=range]');
  const status=form.querySelector('output'), submit=document.getElementById('verify');
  const undo=document.getElementById('undo'), reset=document.getElementById('reset');
  const selected=[], tiles=Array.from(form.querySelectorAll('#tiles button'));
  let sent=false;
  function update(){
    if(range){
      const v=Number(range.value), piece=document.getElementById('piece');
      if(piece) piece.style.transform='translateX('+(v/2)+'%)';
      else document.getElementById('art').style.transform='rotate('+v+'deg)';
      status.value=piece?(v/10)+'%':v+'°';
      range.setAttribute('aria-valuetext',status.value);
    }else{
      tiles.forEach((tile,i)=>{
        const index=selected.indexOf(i);
        tile.setAttribute('aria-pressed',index>=0);
        tile.dataset.order=index+1;
        tile.textContent=index>=0?' ':'';
      });
      status.value=selected.length+' / 3';
      form.elements.a.value=selected.flatMap(i=>[150+i%3*300,150+Math.floor(i/3)*300]).join(',');
      submit.disabled=selected.length!==3;
      undo.disabled=!selected.length;
    }
  }
  tiles.forEach((tile,i)=>tile.onclick=()=>{
    if(selected.length<3&&!selected.includes(i)) selected.push(i);
    update();
  });
  if(undo) undo.onclick=()=>{selected.pop();update()};
  if(range) range.oninput=update;
  reset.onclick=()=>{if(range)range.value=0;selected.length=0;update();(range||tiles[0]).focus()};
  form.onsubmit=e=>{if(sent)e.preventDefault();sent=true};
  window.addEventListener('pageshow',()=>{sent=false;update()});
  update();
  document.getElementById('controls').hidden=false;
  document.getElementById('fallback').value='alternative';
})();
]=]

function M.controls(p, lang, add)
  local zh = lang == "zh"
  local function tr(c, e) return zh and c or e end
  local click, slide = p.kind == "click", p.kind == "slider"
  local prompt = slide and tr("移动拼图，填入缺口", "Slide the piece into the gap")
    or click and (tr("依次点选 ", "Select in order ") .. p.prompt:gsub(".", "%0 "))
    or tr("转动图片，让屋顶朝上", "Turn the roof upright")
  add('<div id="controls" hidden><div class="prompt" id="prompt">', prompt, '</div>',
    '<div class="note">', tr("限时 2 分钟 · 可用方向键或 Tab 和空格", "2 minutes · Arrow keys or Tab and Space"), '</div>',
    '<div id="board" class="', p.kind, '"><img id="art" alt="" src="data:image/png;base64,', p.image, '">')
  if slide then add('<img id="piece" alt="" src="data:image/png;base64,', p.piece, '">') end
  if click then
    add('<div id="tiles" role="group" aria-labelledby="prompt">')
    for i=1,9 do
      add('<button type="button" aria-label="', tr("位置 ", "Position "), tostring(i), '"></button>')
    end
    add('</div></div><input type="hidden" name="a">')
  else
    add('</div><input type="range" name="a" min="0" max="', slide and "1000" or "359",
      '" value="0" aria-labelledby="prompt">')
  end
  add('<output aria-live="polite"></output><div class="actions"><button class="btn" id="verify" type="submit">',
    tr("验证", "Verify"), '</button>')
  if click then add('<button class="alt" type="button" id="undo">', tr("撤销上一步", "Undo last"), '</button>') end
  add('<button class="alt" type="button" id="reset">', tr("重置", "Reset"), '</button></div></div>',
    '<div class="actions"><button class="alt" name="alt" value="refresh">', tr("换题", "New puzzle"), '</button>',
    '<button class="alt" name="alt" id="fallback" value="unsupported">',
    p.alternative == "image" and tr("改用图片验证码", "Use an image code")
      or tr("改用高难度计算（需 JS）", "Use intensive computation (JS required)"), '</button></div>')
  if p.alternative == "pow_high" then
    local instruction = slide and tr("缺口中心的位置（从左到右，0–100%）", "Gap centre from left to right (0–100%)")
      or click and tr("按顺序输入三个格号（从左到右、从上到下，1–9）", "Enter three tile numbers in order (1–9, row by row)")
      or tr("顺时针转动的角度（0–359）", "Degrees clockwise (0–359)")
    add('<noscript><div class="prompt">', prompt, '</div><img class="manual" alt="" src="data:image/png;base64,',
      p.image, '"><label for="manual">', instruction, '</label>',
      '<input id="manual" name="manual" type="text" inputmode="numeric" maxlength="3" pattern="[0-9]{1,3}">',
      '<button class="btn" type="submit">', tr("验证", "Verify"), '</button></noscript>')
  end
  return script
end

function M.manual(mode, input)
  if not input:match("^%d%d?%d?$") then return nil end
  local value = tonumber(input)
  if mode == "rotate" then return tostring(value) end
  if mode == "slider" then
    -- A 48px piece travels across 240px of the 288px image.
    return tostring(math.floor((value * 2.88 - 24) * 1000 / 240 + 0.5))
  end
  if not input:match("^[1-9][1-9][1-9]$") then return nil end
  local points = {}
  for digit in input:gmatch(".") do
    local cell = tonumber(digit) - 1
    points[#points + 1] = 150 + cell % 3 * 300
    points[#points + 1] = 150 + math.floor(cell / 3) * 300
  end
  return table.concat(points, ",")
end

return M
