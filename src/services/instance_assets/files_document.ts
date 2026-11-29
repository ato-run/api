import { INSTANCE_ASSET_LIMITS } from "../instance_limits";
import { RUN_DATA_GRANT_MAX_INPUT_ASSETS } from "../run_data_grant";

export const INSTANCE_FILES_PATH = "/__ato/files";

/** Trusted platform script. File names and other Asset values use DOM text only. */
export const INSTANCE_FILES_BROWSER_JS = String.raw`(()=>{
'use strict';
class FileUiError extends Error {}
const errorMessage=error=>error instanceof FileUiError?error.message:'File operation failed.';
const base='/__ato/assets',maxBytes=${INSTANCE_ASSET_LIMITS.assetBytes};
const el=id=>document.getElementById(id),rows=el('files'),status=el('status');
const validId=id=>typeof id==='string'&&/^ast_[0-9A-HJKMNP-TV-Z]{26}$/.test(id);
let working=false,loading=false,controller=null,nextCursor=null;
function controls(){
  for(const id of ['file','upload','refresh','filter'])el(id).disabled=working||loading;
  el('more').disabled=working||loading||!nextCursor;
  el('cancel').disabled=!controller;
  for(const button of rows.querySelectorAll('button'))button.disabled=working||loading;
}
const messages={403:'File access is not permitted.',404:'The file or access permission is unavailable.',413:'The file or storage limit has been exceeded.',401:'Sign in and reopen Files.'};
async function request(path,options={}){
  const response=await fetch(base+path,{credentials:'same-origin',cache:'no-store',redirect:'error',...options});
  if(!response.ok)throw new FileUiError(messages[response.status]||'File operation failed.');
  return response.json();
}
function assetPath(id){if(!validId(id))throw new FileUiError('File metadata is unavailable.');return '/'+id;}
function row(asset){
  const path=assetPath(asset.asset_id),item=document.createElement('li');
  const label=document.createElement('span');label.textContent=asset.filename+' ('+asset.byte_size+' bytes)';item.append(label);
  if(asset.status==='available'){
    const link=document.createElement('a');link.textContent='Download';link.href=base+path;link.download=asset.filename;link.rel='noopener';item.append(link);
  }
  const remove=document.createElement('button');remove.type='button';remove.textContent='Delete';
  remove.onclick=async()=>{
    if(working||loading)return;working=true;status.textContent='Deleting';controls();
    try{await request(path,{method:'DELETE'});await load(false);status.textContent='Deleted.';}
    catch(error){status.textContent=errorMessage(error);}finally{working=false;controls();}
  };
  item.append(remove);return item;
}
async function load(append){
  loading=true;controls();
  try{
    const query=new URLSearchParams({status:el('filter').value,limit:'50'});
    if(append&&nextCursor)query.set('cursor',nextCursor);
    const page=await request('?'+query);
    if(!Array.isArray(page.assets)||!(page.next_cursor===null||validId(page.next_cursor)))throw new FileUiError('File metadata is unavailable.');
    const items=page.assets.map(row);
    if(!append)rows.replaceChildren();for(const item of items)rows.append(item);
    nextCursor=page.next_cursor;el('more').hidden=!nextCursor;
    el('empty').hidden=rows.children.length!==0;
  }finally{loading=false;controls();}
}
function reload(){if(working||loading)return;status.textContent='';return load(false).catch(error=>{status.textContent=errorMessage(error);});}
el('refresh').onclick=reload;el('filter').onchange=reload;
el('more').onclick=()=>{if(working||loading)return;load(true).catch(error=>{status.textContent=errorMessage(error);});};
el('cancel').onclick=()=>{if(controller){controller.abort();status.textContent='Cancelling upload';}};
el('upload-form').onsubmit=async event=>{
  event.preventDefault();if(working||loading)return;
  const file=el('file').files[0];if(!file){status.textContent='Choose a file.';return;}
  if(file.size>maxBytes){status.textContent='Choose a file no larger than 50 MiB.';return;}
  working=true;controller=new AbortController();const signal=controller.signal;let pending=null;
  status.textContent='Uploading';controls();
  try{
    const prepared=await request('/uploads',{method:'POST',headers:{'content-type':'application/json'},signal,
      body:JSON.stringify({filename:file.name,content_type:file.type||'application/octet-stream',byte_size:file.size,purpose:'input'})});
    pending=prepared.asset.asset_id;assetPath(pending);
    const upload=prepared.upload,url=new URL(upload.url);
    if(upload.method!=='PUT'||upload.content_length!==file.size||url.protocol!=='https:'||(url.port&&url.port!=='443')||url.username||url.password||url.hash||!url.hostname.endsWith('.r2.cloudflarestorage.com')||
      !upload.headers||Object.keys(upload.headers).some(key=>!['content-type','if-none-match'].includes(key.toLowerCase())))throw new FileUiError('The upload destination is not permitted.');
    if(signal.aborted)throw new DOMException('cancelled','AbortError');
    const response=await fetch(url.toString(),{method:'PUT',headers:upload.headers,body:file,signal,credentials:'omit',redirect:'error',referrerPolicy:'no-referrer'});
    if(!response.ok)throw new FileUiError('Upload failed.');
    await request(assetPath(pending)+'/complete',{method:'POST',signal});
    pending=null;controller=null;el('file').value='';el('filter').value='available';await load(false);
    status.textContent='Uploaded.';
  }catch(error){
    let cleanupFailed=false;
    if(pending){try{await request(assetPath(pending),{method:'DELETE'});}catch{cleanupFailed=true;}}
    status.textContent=signal.aborted?'Upload cancelled. Check Pending uploads for unfinished files.':errorMessage(error)+(cleanupFailed?' Check Pending uploads and delete any unfinished file.':'');
  }finally{controller=null;working=false;controls();}
};
reload();
})();`;

/** Nonce is generated by the API, never accepted from a URL or file metadata. */
export function instanceFilesDocument(nonce: string): string {
  if (!/^[0-9a-f]{32}$/.test(nonce)) throw new Error("invalid platform nonce");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Files</title>
<style nonce="${nonce}">:root{color-scheme:light dark;font:14px system-ui,sans-serif}body{margin:16px}form,.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}button,input,select,a{font:inherit}button,a{padding:6px}ul{padding:0;list-style:none}li{display:flex;gap:10px;align-items:center;padding:10px 0;border-bottom:1px solid #8885}li span{flex:1;min-width:0;overflow-wrap:anywhere}#status{min-height:1.5em}p{line-height:1.5}</style></head><body>
<form id="upload-form"><label>File <input id="file" type="file"></label><button id="upload" type="submit">Upload</button><button id="cancel" type="button" disabled>Cancel upload</button></form>
<p>Each file may be up to 50 MiB. A Run accepts at most ${RUN_DATA_GRANT_MAX_INPUT_ASSETS} available input files. Uploads are fixed when the next Run starts; live file transfer is unavailable. Outputs appear after the Run stops and saving completes.</p>
<div class="toolbar"><label>Show <select id="filter"><option value="available">Available</option><option value="pending">Pending uploads</option></select></label><button id="refresh" type="button">Refresh</button></div>
<p id="status" role="status" aria-live="polite"></p><p id="empty" hidden>No files.</p><ul id="files" aria-label="Files"></ul><button id="more" type="button" hidden>Load more</button>
<script nonce="${nonce}">${INSTANCE_FILES_BROWSER_JS}</script></body></html>`;
}
