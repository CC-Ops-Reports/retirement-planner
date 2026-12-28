#!/usr/bin/env node
/*
 * build.js — encrypts the plaintext masters into password-locked pages
 * for public hosting.
 *
 *   source.html          -> index.html     (the planner)
 *   todo-source.html     -> todo.html      (the to-do & notes page)
 *   maryland-source.html -> maryland.html  (the Maryland house sell-or-rent worksheet)
 *   tax-source.html      -> tax.html       (the yearly tax estimator)
 *
 * Usage:
 *   PLANNER_PW='the password' node build.js
 *
 * Nothing secret lives in this file. Security rests entirely on the
 * password, which is never stored anywhere — you pass it in at build time
 * and your dad types it in the browser. Scheme: PBKDF2-SHA256 (310k
 * iterations) -> AES-256-GCM, all verifiable by the browser's built-in
 * Web Crypto. Once unlocked, the password is kept in the browser's
 * sessionStorage so switching between the Planner and Binder tabs doesn't
 * prompt again — it's forgotten the moment the browser tab is closed.
 */
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ITER = 310000;                 // PBKDF2 rounds (deliberately slow)
const PAGES = [
  { src: 'source.html',          out: 'index.html',    title: "Mom and Dad's Retirement Plan" },
  { src: 'todo-source.html',     out: 'todo.html',     title: "To-Do & Notes" },
  { src: 'maryland-source.html', out: 'maryland.html', title: "Maryland House — Sell or Rent?" },
  { src: 'tax-source.html',      out: 'tax.html',      title: "Tax Estimator" },
];

const password = process.env.PLANNER_PW;
if (!password) {
  console.error('ERROR: set PLANNER_PW env var to the password.');
  process.exit(1);
}

const b64 = b => b.toString('base64');

function lock(plaintext, _title) {
  // Deliberately generic title while locked — no names/details leak in the
  // browser tab or page source. The real title returns once decrypted.
  const title = 'Private';
  const salt = crypto.randomBytes(16);
  const iv   = crypto.randomBytes(12);
  const key  = crypto.pbkdf2Sync(password, salt, ITER, 32, 'sha256');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = Buffer.concat([enc, tag]).toString('base64'); // ciphertext||tag for Web Crypto

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>${title}</title>
<style>
  *{box-sizing:border-box}
  body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
    background:#16405e; color:#1f2933; margin:0; min-height:100vh;
    display:flex; align-items:center; justify-content:center; padding:22px;}
  .lock{background:#fff; border-radius:14px; padding:34px 30px; max-width:380px;
    width:100%; box-shadow:0 12px 40px rgba(0,0,0,.28); text-align:center;}
  .lock h1{margin:0 0 6px; font-size:22px; color:#16405e;}
  .lock p{margin:0 0 20px; color:#5b6770; font-size:14px; line-height:1.5;}
  .lock input{width:100%; padding:13px 14px; font-size:16px; border:1px solid #d7dde2;
    border-radius:9px; margin-bottom:12px;}
  .lock input:focus{outline:2px solid #1f5f8b; border-color:#1f5f8b;}
  .lock button{width:100%; background:#1f5f8b; color:#fff; border:none; padding:14px;
    font-size:16px; font-weight:600; border-radius:9px; cursor:pointer;}
  .lock button:hover{background:#16405e;}
  .lock button:disabled{opacity:.6; cursor:default;}
  .err{color:#b3402c; font-size:14px; font-weight:600; min-height:20px; margin-top:12px;}
  .hint{color:#8a96a0; font-size:12px; margin-top:16px;}
</style>
</head>
<body>
<div class="lock" id="gate">
  <h1>🔒 Private</h1>
  <p>Mom &amp; Dad's Retirement Plan.<br>Enter the password to continue.</p>
  <form id="f" autocomplete="off">
    <input id="pw" type="password" placeholder="Password" autocomplete="current-password" />
    <button id="go" type="submit">Unlock</button>
    <div class="err" id="err"></div>
  </form>
  <div class="hint">Everything stays in your browser. Nothing is sent anywhere.</div>
</div>
<script>
  var SALT = "${b64(salt)}", IV = "${b64(iv)}", ITER = ${ITER};
  var PAYLOAD = "${payload}";
  var KEYNAME = "planner-unlock-pw";
  function b64ToBytes(s){var bin=atob(s),a=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)a[i]=bin.charCodeAt(i);return a;}
  async function tryDecrypt(pass){
    var enc=new TextEncoder();
    var baseKey=await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
    var key=await crypto.subtle.deriveKey(
      {name:'PBKDF2', salt:b64ToBytes(SALT), iterations:ITER, hash:'SHA-256'},
      baseKey, {name:'AES-GCM', length:256}, false, ['decrypt']);
    var plainBuf=await crypto.subtle.decrypt(
      {name:'AES-GCM', iv:b64ToBytes(IV)}, key, b64ToBytes(PAYLOAD));
    return new TextDecoder().decode(plainBuf);
  }
  function reveal(html){ document.open(); document.write(html); document.close(); }
  var f=document.getElementById('f'), pw=document.getElementById('pw'),
      go=document.getElementById('go'), err=document.getElementById('err');
  f.addEventListener('submit', async function(e){
    e.preventDefault();
    err.textContent=''; go.disabled=true; go.textContent='Unlocking…';
    try{
      var html=await tryDecrypt(pw.value);
      try{ sessionStorage.setItem(KEYNAME, pw.value); }catch(_){}
      reveal(html);
    }catch(ex){
      err.textContent='Wrong password — try again.';
      go.disabled=false; go.textContent='Unlock';
      pw.value=''; pw.focus();
    }
  });
  // Same browser session already unlocked the other tab? Unlock silently.
  (async function(){
    var saved=null; try{ saved=sessionStorage.getItem(KEYNAME); }catch(_){}
    if(saved){
      try{ var html=await tryDecrypt(saved); reveal(html); return; }
      catch(_){ try{ sessionStorage.removeItem(KEYNAME); }catch(__){} }
    }
    pw.focus();
  })();
</script>
</body>
</html>
`;
}

for (const p of PAGES) {
  const src = path.join(__dirname, p.src);
  if (!fs.existsSync(src)) { console.error('ERROR: missing ' + p.src); process.exit(1); }
  const html = lock(fs.readFileSync(src), p.title);
  fs.writeFileSync(path.join(__dirname, p.out), html);
  console.log('Built ' + p.out + ' (' + (html.length/1024).toFixed(1) + ' KB, locked).');
}
