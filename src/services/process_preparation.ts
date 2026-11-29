import { portableBundleVerificationReportSchema } from "./capsule_bundle";
import { z } from "zod";

/** Staging presentation adapter for the accepted Apps, outside K/D. */
const WAN_PRESENTATIONS = [
  {
    bundle_sha256:
      "sha256:929aa3dcc1aa89c7210e1b24520c082871d242636b942772168616dff4afefe5",
    root_contract_ref:
      "sha256:e2ccef685f593b9f44772e467b86d6b3ff4daf9dd433ec0217a50c210e0a2fcb",
    derivation_ref:
      "sha256:b186d8d2511c5dd62a703b8165e09b86e62c7611e9ceec79f40935bad38ecd0d",
  },
  // Separate Animation/Replace app. Same health Contract, new Derivation.
  {
    bundle_sha256:
      "sha256:776f16463929ec7d72925537b3f0097cdd34b69c3ef06857950492caebac6aa6",
    root_contract_ref:
      "sha256:e2ccef685f593b9f44772e467b86d6b3ff4daf9dd433ec0217a50c210e0a2fcb",
    derivation_ref:
      "sha256:17288d7b6964e71cbd506f93c97cc7980cc757f175f4e3984663ee393d41de3e",
  },
] as const;

export function hasAnimationPreparation(
  prepared: Record<string, unknown> | null,
) {
  return WAN_PRESENTATIONS.some(
    (presentation) =>
      prepared?.bundle_sha256 === presentation.bundle_sha256 &&
      prepared.root_contract_ref === presentation.root_contract_ref &&
      prepared.derivation_ref === presentation.derivation_ref,
  );
}

/** Presentation outside a Run. None of these reads launches or wakes it. */
export async function preparedImportForOwner(
  db: D1Database,
  instanceId: string,
  ownerId: string,
) {
  const row = await db
    .prepare(
      `SELECT p.bundle_id, p.bundle_sha256, p.root_contract_ref,
    p.selected_derivation_ref AS derivation_ref, p.placement_json, r.idempotency_key,
    p.run_id, p.lease_id, p.attempt_deadline_at, p.verification_status, p.verification_receipt_json,
    l.status AS lease_status, l.expires_at AS lease_expires_at,
    l.stop_requested_at, l.error_json AS lease_error_json, b.validator_report_json
    FROM portable_application_imports p
    JOIN portable_application_import_requests r ON r.import_id = p.id AND r.owner_user_id = p.owner_user_id
    LEFT JOIN runner_leases l ON l.id = p.lease_id AND l.run_id = p.run_id
    LEFT JOIN capsule_bundles b ON b.id = p.bundle_id
    WHERE p.instance_id = ? AND p.owner_user_id = ? AND p.active = 1
      AND r.status = 'ready' LIMIT 1`,
    )
    .bind(instanceId, ownerId)
    .first<Record<string, unknown>>();
  if (!row) return null;
  const {
    placement_json,
    verification_receipt_json,
    lease_error_json,
    validator_report_json,
    ...view
  } = row;
  const report = validator_report_json == null ? null : portableBundleVerificationReportSchema.parse(JSON.parse(String(validator_report_json)));
  const selected = report?.routes.find(route => route.derivation_ref === row.derivation_ref);
  return {
    ...view,
    ...(selected?.realization === "native_oci_container" ? {
      realization: selected.realization, session_surface: selected.session_surface ?? null,
    } : {}),
    placement: JSON.parse(String(placement_json)),
    verification_receipt: verification_receipt_json
      ? JSON.parse(String(verification_receipt_json))
      : null,
    lease_error: lease_error_json ? JSON.parse(String(lease_error_json)) : null,
  };
}

const localPath = z
  .string()
  .max(128)
  .regex(/^\/[a-zA-Z0-9/_-]+$/)
  .refine((p) => !p.startsWith("/__ato/") && !p.includes("//"));
export const preparationDescriptor = z
  .object({
    title: z.string().min(1).max(80),
    action: z.string().min(1).max(80),
    inputs: z
      .array(
        z
          .object({
            label: z.string().min(1).max(80),
            filename: z
              .string()
              .min(1)
              .max(128)
              .regex(/^[a-zA-Z0-9_.-]+$/),
            content_type: z.enum(["image/jpeg", "image/png", "video/mp4"]),
          })
          .strict(),
      )
      .min(1)
      .max(4),
    status_path: localPath,
    generate_path: localPath,
    output_key: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[a-zA-Z0-9_.-]+$/),
    /** Distinguishes the workflow whose status/output this frame shows. */
    mode: z.enum(["animation", "replace"]).optional(),
  })
  .strict()
  .refine(
    (d) => new Set(d.inputs.map((i) => i.filename)).size === d.inputs.length,
  );

/** Read only evidence for the explicitly named Run, scoped by Instance AND owner. */
export async function preparationRunOutputs(
  db: D1Database,
  instanceId: string,
  ownerId: string,
  runId: string,
) {
  const lease = await db
    .prepare(
      `SELECT l.id AS lease_id, l.status FROM runner_leases l
    JOIN data_grants g ON g.lease_id = l.id AND g.run_id = l.run_id
    WHERE l.run_id = ? AND g.instance_id = ? AND g.owner_user_id = ? LIMIT 1`,
    )
    .bind(runId, instanceId, ownerId)
    .first();
  if (!lease) return null;
  const rows = await db
    .prepare(
      `SELECT o.id AS output_id, o.output_key, o.run_id, o.lease_id,
    o.save_status, o.save_error, o.asset_id, o.saved_at, a.status AS asset_status
    FROM run_outputs o LEFT JOIN instance_assets a ON a.id = o.asset_id
      AND a.instance_id = o.instance_id AND a.owner_user_id = o.owner_user_id
    WHERE o.instance_id = ? AND o.owner_user_id = ? AND o.run_id = ? ORDER BY o.generated_at`,
    )
    .bind(instanceId, ownerId, runId)
    .all();
  return { run_id: runId, lease, outputs: rows.results };
}

export function preparationDocument(
  descriptor: z.infer<typeof preparationDescriptor>,
  parentOrigin: string,
  channel: string,
  nonce: string,
) {
  const config = JSON.stringify({ descriptor, parentOrigin, channel }).replace(
    /</g,
    "\\u003c",
  );
  return `<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>App</title>
  <style nonce="${nonce}">
  :root{font:15px/1.5 system-ui,sans-serif;color:#242424;background:#fff;color-scheme:light dark}*{box-sizing:border-box}body{margin:0;padding:24px;max-width:1100px}h1{font-size:24px;margin:0 0 24px}h2{font-size:17px;margin:28px 0 12px}.inputs{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:20px}label{display:block;font-weight:600;margin-bottom:8px}.slot{border:1px solid #8885;border-radius:12px;padding:16px}.preview{display:block;width:100%;height:160px;object-fit:contain;background:#8881;border-radius:8px;margin-top:12px}input{max-width:100%}button{font:inherit;border:0;border-radius:8px;padding:12px 20px;background:#285ce6;color:white;cursor:pointer}button:disabled{opacity:.5;cursor:default}.actions{display:flex;gap:12px;align-items:center;margin:24px 0}.secondary{background:#7772;color:inherit}.status{padding:16px;border:1px solid #8884;border-radius:10px}#phase{font-weight:600;margin:0}#detail{color:#777;margin:8px 0 0}.results{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}.result video,#current{width:100%;max-height:440px;border-radius:10px;background:#171717}.result time{font-size:12px;color:#777}#error{color:#b02030;white-space:pre-wrap}@media(prefers-color-scheme:dark){:root{background:#18191c;color:#eee}#detail,.result time{color:#aaa}#error{color:#ff9090}}
  </style><h1 id="title"></h1><div class="inputs" id="inputs"></div>
  <div class="actions"><button id="generate" disabled></button><button class="secondary" id="cancel" hidden>中止</button></div>
  <div class="status" role="status" aria-live="polite"><p id="phase">準備完了</p><p id="detail"></p><p id="error" role="alert"></p></div>
  <video id="current" controls playsinline hidden aria-label="生成動画"></video>
  <h2>過去の生成結果</h2><div class="results" id="history"></div>
  <script nonce="${nonce}">const CONFIG=${config};${PREPARATION_SCRIPT}</script></html>`;
}

// Runs on the App host: uploads and playback use its existing owner Asset API.
// Launch/Stop cross the checked frame bridge to the trusted PWA control plane.
export const PREPARATION_SCRIPT = String.raw`
const {descriptor:d,parentOrigin,channel}=CONFIG;
const el=id=>document.getElementById(id), button=el('generate'), slots=[];
let connected=false,busy=false,uploading=0,runId=null,generation=0,generated=false,requested=false,timer=null,startedAt=0;
document.title=d.title;el('title').textContent=d.title;button.textContent=d.action;
const send=(type,extra={})=>parent.postMessage({channel,type,...extra},parentOrigin);
const setPhase=(phase,detail='')=>{el('phase').textContent=phase;el('detail').textContent=detail;};
const refreshButton=()=>{button.disabled=!connected||busy||uploading>0||slots.some(s=>!s.asset);};
async function json(path,options={}){const response=await fetch(path,{cache:'no-store',...options});if(!response.ok){const error=new Error('操作に失敗しました ('+response.status+')');error.status=response.status;throw error;}return response.json();}
const sha=async bytes=>'sha256:'+Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
async function assets(){let found=[],cursor=null;do{const result=await json('/__ato/assets?limit=100'+(cursor?'&cursor='+encodeURIComponent(cursor):''));found.push(...result.assets);cursor=result.next_cursor;}while(cursor);return found;}
function assetURL(a){return '/__ato/assets/'+encodeURIComponent(a.asset_id);}
function showSlot(slot,a){slot.asset=a;slot.preview.src=assetURL(a);slot.preview.hidden=false;slot.note.textContent='アップロード済み';}
async function refreshAssets(){const all=await assets();for(const slot of slots){const matches=all.filter(a=>a.filename===slot.input.filename&&a.purpose==='input');if(matches.length===1)showSlot(slot,matches[0]);else{slot.asset=null;slot.note.textContent=matches.length>1?'入力を選び直してください':'';}}const saved=all.filter(a=>a.purpose==='run_output'&&a.content_type==='video/mp4'&&a.filename===d.output_key);el('history').replaceChildren();for(const a of saved){const card=document.createElement('div');card.className='result';const video=document.createElement('video');video.controls=true;video.playsInline=true;video.preload='metadata';video.src=assetURL(a);video.setAttribute('aria-label','過去の生成動画');const time=document.createElement('time');time.textContent=new Date(a.completed_at||a.created_at).toLocaleString('ja-JP');card.append(video,time);el('history').append(card);}refreshButton();}
for(const input of d.inputs){const card=document.createElement('div');card.className='slot';const label=document.createElement('label');label.textContent=input.label;const file=document.createElement('input');file.type='file';file.accept=input.content_type;file.id='input-'+slots.length;label.htmlFor=file.id;const preview=document.createElement(input.content_type.startsWith('image/')?'img':'video');preview.className='preview';preview.hidden=true;if(preview.tagName==='VIDEO'){preview.controls=true;preview.playsInline=true;}const note=document.createElement('p');const slot={input,file,preview,note,asset:null};slots.push(slot);card.append(label,file,preview,note);el('inputs').append(card);
file.onchange=async()=>{const chosen=file.files[0];if(!chosen||busy)return;if(chosen.type!==input.content_type||chosen.size>50*1024*1024){el('error').textContent='指定の形式のファイルを選択してください（50 MB 以下）。';return;}uploading++;refreshButton();send('uploading');file.disabled=true;el('error').textContent='';note.textContent='アップロード中';try{const bytes=await chosen.arrayBuffer(),digest=await sha(bytes);const prepared=await json('/__ato/assets/uploads',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:input.filename,content_type:input.content_type,byte_size:chosen.size,checksum_sha256:digest,purpose:'input'})});const put=await fetch(prepared.upload.url,{method:'PUT',headers:prepared.upload.headers,body:chosen});if(!put.ok)throw new Error('アップロードに失敗しました');const completed=await json('/__ato/assets/'+prepared.asset.asset_id+'/complete',{method:'POST'});const a=completed.asset;const read=await fetch(assetURL(a),{cache:'no-store'});if(!read.ok||await sha(await read.arrayBuffer())!==digest)throw new Error('アップロードした入力を確認できませんでした');const previous=(await assets()).filter(old=>old.filename===input.filename&&old.purpose==='input'&&old.asset_id!==a.asset_id);for(const old of previous){const original=await fetch(assetURL(old),{cache:'no-store'});if(!original.ok)throw new Error('以前の入力を保持できませんでした');const body=await original.arrayBuffer(),oldDigest=await sha(body);const archive=await json('/__ato/assets/uploads',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:'prior-'+old.asset_id+'-'+old.filename,content_type:old.content_type,byte_size:body.byteLength,checksum_sha256:oldDigest,purpose:'input_history'})});const archived=await fetch(archive.upload.url,{method:'PUT',headers:archive.upload.headers,body});if(!archived.ok)throw new Error('以前の入力を保持できませんでした');const stored=await json('/__ato/assets/'+archive.asset.asset_id+'/complete',{method:'POST'});const checked=await fetch(assetURL(stored.asset),{cache:'no-store'});if(!checked.ok||await sha(await checked.arrayBuffer())!==oldDigest)throw new Error('以前の入力を確認できませんでした');await json(assetURL(old),{method:'DELETE'});}showSlot(slot,a);}catch(error){slot.asset=null;el('error').textContent=error.message;note.textContent='アップロード失敗';}finally{uploading--;file.disabled=false;refreshButton();if(!uploading)send('uploaded');}};}
function end(){busy=false;el('cancel').hidden=true;for(const s of slots)s.file.disabled=false;refreshButton();}
function fail(message){clearTimeout(timer);generation++;setPhase('失敗');el('error').textContent=message;end();}
button.onclick=()=>{if(button.disabled)return;busy=true;generated=false;requested=false;runId=null;generation++;startedAt=Date.now();el('error').textContent='';el('current').hidden=true;for(const s of slots)s.file.disabled=true;el('cancel').hidden=true;refreshButton();setPhase('GPUを準備中','準備には数分かかることがあります。');send('launch');};
el('cancel').onclick=()=>{el('cancel').disabled=true;send('stop',{run_id:runId,cancel:true});};
async function runtimeTick(token){if(token!==generation||!busy)return;try{const state=await json(d.status_path,{headers:{'x-ato-expected-run':runId}});if(token!==generation)return;const elapsed=Math.floor((Date.now()-startedAt)/60000);if(state.phase==='failed'){send('stop',{run_id:runId,cancel:true});fail('実行に失敗しました。');return;}if(state.phase==='generated'&&d.mode&&state.mode&&state.mode!==d.mode){send('stop',{run_id:runId,cancel:true});fail('別のワークフローの生成結果を検出しました。');return;}if(state.phase==='generated'){generated=true;setPhase('保存中','生成には成功しました。動画を保存しています。');send('stop',{run_id:runId});return;}if(state.phase==='ready'&&!requested){requested=true;setPhase('準備完了','生成を開始しています。');const response=await fetch(d.generate_path,{method:'POST',headers:{'x-ato-expected-run':runId}});if(!response.ok&&response.status!==409){send('stop',{run_id:runId,cancel:true});fail('動画生成を開始できませんでした。');return;}setPhase('動画を生成中','生成には約9〜12分かかります。');}else if(state.phase==='generating')setPhase('動画を生成中','生成には約9〜12分かかります。経過 '+elapsed+' 分');else setPhase('モデルを読み込み中','モデルとソフトウェアを準備しています。経過 '+elapsed+' 分');timer=setTimeout(()=>runtimeTick(token),3000);}catch(error){if(token===generation){if(error.status===409){fail('実行への接続が終了しました。');return;}setPhase('モデルを読み込み中','準備状況を再確認しています。');timer=setTimeout(()=>runtimeTick(token),5000);}}}
async function saveTick(token){if(token!==generation||!runId)return;try{const result=await json('/__ato/run-outputs?run_id='+encodeURIComponent(runId));if(token!==generation)return;const output=result.outputs.find(o=>o.output_key===d.output_key&&o.run_id===runId&&o.lease_id===result.lease.lease_id);if(output&&output.save_status==='saved'&&output.asset_status==='available'){if(!['failed','stopped','expired','revoked','cancelled'].includes(result.lease.status)){setPhase('保存中','動画の保存が完了しました。実行を終了しています。');timer=setTimeout(()=>saveTick(token),2000);return;}setPhase('完了');el('current').src='/__ato/assets/'+encodeURIComponent(output.asset_id);el('current').hidden=false;await refreshAssets();end();return;}if(output&&output.save_status==='save_failed'){fail('生成には成功しました。\n保存に失敗しました。');return;}if(['failed','stopped','expired','revoked','cancelled'].includes(result.lease.status)&&!output){fail(generated?'生成には成功しました。\n保存結果を確認できませんでした。':'実行が終了しました。');return;}timer=setTimeout(()=>saveTick(token),2000);}catch(error){if(token===generation){el('detail').textContent='保存状況を再確認しています。';timer=setTimeout(()=>saveTick(token),5000);}}}
window.addEventListener('message',event=>{if(event.source!==parent||event.origin!==parentOrigin||event.data?.channel!==channel)return;const m=event.data;if(m.type==='connected'){connected=true;refreshButton();}else if(m.type==='starting'){runId=m.run_id;el('cancel').hidden=!runId;setPhase(m.loading?'モデルを読み込み中':'GPUを準備中','モデルとソフトウェア約39 GBを準備します。初回は約5〜6分かかります。');}else if(m.type==='ready'){if(!busy||m.run_id!==runId)return;setPhase('モデルを読み込み中');runtimeTick(generation);}else if(m.type==='stopped'){el('cancel').disabled=false;if(!busy)return;if(m.cancel){generation++;clearTimeout(timer);setPhase('準備完了','実行を中止しました。');end();}else saveTick(generation);}else if(m.type==='failed')fail(generated?'生成には成功しました。\n保存結果を確認できませんでした。':typeof m.message==='string'&&m.message.length<=500?m.message:'実行に失敗しました。もう一度お試しください。');});
refreshAssets().catch(()=>{el('error').textContent='入力と履歴を読み込めませんでした。';});send('connect');
`;
