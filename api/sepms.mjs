import {randomUUID} from 'node:crypto';
import {MAX_FILE,validateFile,encrypt,decrypt,canRead} from '../lib/security.mjs';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const fail=(msg,status=400)=>Object.assign(new Error(msg),{status});
const enc=encodeURIComponent;
const cookie='__Host-sepms';
const makeCookie=(token,age)=>`${cookie}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;
function config(){let {SUPABASE_URL:url,SUPABASE_PUBLIC_KEY:pub,SUPABASE_SECRET_KEY:secret,SEPMS_MASTER_KEY:master}=process.env;if(!url||!pub||!secret||!master)throw fail('Server configuration incomplete.',503);return {url:url.replace(/\/$/,''),pub,secret,master};}
async function request(c,path,{method='GET',body,token,publicKey=false,binary=false,raw=false,prefer}={}){
 const key=publicKey?c.pub:c.secret;
 const headers={apikey:key};if(token)headers.Authorization=`Bearer ${token}`;else if(key.split('.').length===3)headers.Authorization=`Bearer ${key}`;
 if(body!==undefined)headers['Content-Type']=raw?'application/octet-stream':'application/json';if(prefer)headers.Prefer=prefer;
 let r=await fetch(c.url+path,{method,headers,body:body===undefined?undefined:raw?body:JSON.stringify(body)});
 if(!r.ok){let e=await r.json().catch(()=>({}));const safe=path.startsWith('/auth/')?'Authentication request failed. Check your credentials or email confirmation.':path.includes('/rpc/')?String(e.message||'Action denied.').slice(0,160):'Database or storage request failed.';throw fail(safe,r.status===401?401:r.status===429?429:400);}
 if(binary)return Buffer.from(await r.arrayBuffer());if(r.status===204||prefer==='return=minimal')return null;return r.json();
}
const rows=(c,t,q='')=>request(c,`/rest/v1/${t}?${q}`);
const insert=(c,t,body)=>request(c,`/rest/v1/${t}`,{method:'POST',body,prefer:'return=minimal'});
const rpc=(c,u,operation,payload)=>request(c,'/rest/v1/rpc/sepms_workflow',{method:'POST',body:{actor:u.id,operation,payload}});
const audit=(c,u,action_type,description='')=>insert(c,'action_logs',{user_id:u.id,action_type,description});
async function profile(c,id){return (await rows(c,'users',`id=eq.${enc(id)}&limit=1`))[0];}
function active(u){if(!u||u.status!=='active'||u.registration!=='approved')throw fail('Account is pending, rejected or blocked. Contact your administrator.',403);return u;}
const checkId=(id)=>{if(typeof id!=='string'||!uuid.test(id))throw fail('Invalid identifier.');return id;};
function passwordValue(v){if(typeof v!=='string'||v.length<1||v.length>128)throw fail('Invalid password.');return v;}
function text(v,max,required=false){if(typeof v!=='string'||v.length>max||(required&&!v.trim()))throw fail('Invalid or missing field.');return v.trim();}
async function current(c,req){const token=(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith(cookie+'='))?.slice(cookie.length+1);if(!token)throw fail('Please sign in.',401);let a=await request(c,'/auth/v1/user',{token,publicKey:true});return {u:active(await profile(c,a.id)),token};}
async function paper(c,id){checkId(id);return (await rows(c,'papers',`id=eq.${id}&limit=1`))[0];}
function scope(u){if(u.role==='Lecturer')return `lecturer_id=eq.${u.id}`;if(u.role==='Moderator')return `moderator_id=eq.${u.id}`;if(u.role==='HOD')return `college=eq.${u.college}&status=in.(Pending%20HOD%20Review,Approved,Rejected%20by%20HOD)`;return 'status=eq.Approved';}
export default async function handler(req,res){
 res.setHeader('Cache-Control','no-store');res.setHeader('Vary','Cookie');
 try{
  if(!['POST','GET'].includes(req.method))throw fail('Method not allowed.',405);
  const c=config();let b=req.body||{};if(typeof b==='string')b=JSON.parse(b);
  if(req.method==='POST'){
   // Mutations require an exact same-origin browser request, in addition to SameSite cookies.
   if(req.headers.origin!==`https://${req.headers.host}`)throw fail('Invalid request origin.',403);
   if(!String(req.headers['content-type']||'').startsWith('application/json'))throw fail('JSON required.',415);
  }
  const op=req.method==='GET'?req.query?.op:b.op;
  if(req.method==='POST'&&op==='register'){
   const full_name=text(b.full_name,150,true),email=text(b.email,190,true),password=passwordValue(b.password);
   if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<12||password!==b.confirm||!['Lecturer','Moderator','HOD'].includes(b.role)||!['CCI','COE','COBA'].includes(b.college))throw fail('Check your email, role, college and matching password (12+ characters).');
   await request(c,'/auth/v1/signup',{method:'POST',publicKey:true,body:{email,password,data:{full_name,role:b.role,college:b.college}}});return res.json({message:'Registration submitted. Confirm your email if required, then wait for Admin approval.'});
  }
  if(req.method==='POST'&&op==='login'){
   const a=await request(c,'/auth/v1/token?grant_type=password',{method:'POST',publicKey:true,body:{email:text(b.email,190,true),password:passwordValue(b.password)}});
   const u=active(await profile(c,a.user.id));await audit(c,u,'Login');res.setHeader('Set-Cookie',makeCookie(a.access_token,Math.min(a.expires_in||3600,3600)));return res.json({user:u});
  }
  if(req.method==='POST'&&op==='logout'){
   res.setHeader('Set-Cookie',makeCookie('',0));try{let {u,token}=await current(c,req);await audit(c,u,'Logout');await request(c,'/auth/v1/logout?scope=local',{method:'POST',token,publicKey:true});}catch{}return res.json({ok:true});
  }
  const {u}=await current(c,req);
  if(req.method==='GET'&&op==='dashboard'){
   const [papers,subjects,users,logs]=await Promise.all([
    rows(c,'papers',`${scope(u)}&order=updated_at.desc&limit=500`),
    u.role==='Admin'?rows(c,'subjects','order=subject_code&limit=500'):u.role==='Lecturer'?rows(c,'subjects',`college=eq.${u.college}&status=eq.active&order=subject_code&limit=500`):[],
    u.role==='Admin'?rows(c,'users','order=created_at.desc&limit=500'):[],
    u.role==='Admin'?rows(c,'action_logs','order=created_at.desc&limit=250'):[]
   ]);
   return res.json({user:u,papers,subjects,users,logs});
  }
  if(req.method==='GET'&&op==='detail'){
   let p=await paper(c,req.query.id);if(!p||!canRead(u,p))throw fail('Paper unavailable.',404);
   const [actions,files]=await Promise.all([
    rows(c,'paper_actions',`paper_id=eq.${p.id}&order=id.asc&limit=1000`),
    rows(c,'paper_files',`paper_id=eq.${p.id}&select=version,original_name,file_size,uploaded_at&order=version.desc`)
   ]);
   return res.json({paper:p,actions,files});
  }
  if(req.method!=='POST')throw fail('Unknown request.',404);
  if(op==='submit'||op==='resubmit'){
   if(u.role!=='Lecturer')throw fail('Access denied.',403);
   const p=op==='resubmit'?await paper(c,b.paper_id):null;if(op==='resubmit'&&(!p||p.lecturer_id!==u.id||!p.status.startsWith('Rejected')||p.version!==b.version))throw fail('Paper unavailable or stale version.',403);
   const pid=p?p.id:randomUUID(),fid=randomUUID();const original_name=text(b.original_name,200,true);
   if(typeof b.file!=='string'||b.file.length>Math.ceil(MAX_FILE/3)*4||!/^[A-Za-z0-9+/]+={0,2}$/.test(b.file))throw fail('Invalid or oversized file.');
   const bytes=Buffer.from(b.file,'base64');let mime_type;try{mime_type=validateFile(original_name,bytes);}catch(e){throw fail(e.message);}
   const encrypted=encrypt(bytes,c.master,`${pid}:${fid}`);const path=`/storage/v1/object/exam-papers/${fid}.enc`;
   const payload={paper_id:pid,subject_id:p?p.subject_id:checkId(b.subject_id),version:p?.version,description:text(b.description||'',2000),file_id:fid,original_name,mime_type,file_size:bytes.length};
   await request(c,path,{method:'POST',body:encrypted,raw:true});
   try{await rpc(c,u,op,payload);}catch(e){/* Avoid deleting a possibly committed file after an ambiguous network failure. Admin should reconcile orphan ciphertext. */throw e;}
   return res.json({ok:true,paper_id:pid});
  }
  if(op==='view'){
   const p=await paper(c,b.paper_id);if(!p||!canRead(u,p)||p.version!==b.version)throw fail('Paper unavailable or stale version.',403);
   const f=(await rows(c,'paper_files',`paper_id=eq.${p.id}&version=eq.${p.version}&limit=1`))[0];if(!f)throw fail('File unavailable.',404);
   const blob=await request(c,`/storage/v1/object/authenticated/exam-papers/${enc(f.stored_name)}`,{binary:true});
   let bytes;try{bytes=decrypt(blob,c.master,`${p.id}:${f.id}`);}catch{throw fail('File integrity check failed.',409);}
   await rpc(c,u,'view',{paper_id:p.id,version:p.version});
   return res.json({file:bytes.toString('base64'),mime:f.mime_type,name:f.original_name});
  }
  if(['approve','reject','print'].includes(op))return res.json(await rpc(c,u,op,{paper_id:checkId(b.paper_id),version:b.version,feedback:text(b.feedback||'',2000)}));
  if(['approve_user','reject_user','block_user','unblock_user'].includes(op))return res.json(await rpc(c,u,op,{user_id:checkId(b.user_id)}));
  if(op==='add_subject')return res.json(await rpc(c,u,op,{subject_code:text(b.subject_code,30,true).toUpperCase(),subject_name:text(b.subject_name,150,true),college:text(b.college,4,true),moderator_id:checkId(b.moderator_id)}));
  if(op==='disable_subject')return res.json(await rpc(c,u,op,{subject_id:checkId(b.subject_id)}));
  throw fail('Unknown action.',404);
 }catch(e){if(!e.status)console.error('SEPMS request failed:',e.name);return res.status(e.status||500).json({error:e.status?e.message:'Unexpected server error. Contact your administrator.'});}
}
