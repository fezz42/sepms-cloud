import test from 'node:test';import assert from 'node:assert/strict';import handler from '../api/sepms.mjs';
Object.assign(process.env,{SUPABASE_URL:'https://mock.invalid',SUPABASE_PUBLIC_KEY:'public',SUPABASE_SECRET_KEY:'secret',SEPMS_MASTER_KEY:'01'.repeat(32)});
const uid='a0000000-0000-4000-8000-000000000001',pid='a0000000-0000-4000-8000-000000000002',other='a0000000-0000-4000-8000-000000000003';
function req({op='dashboard',method='GET',id,body={},token=true,origin='https://sepms.example'}={}){return {method,query:{op,id},headers:{host:'sepms.example',origin,'content-type':'application/json',cookie:token?'__Host-sepms=jwt':''},body:{op,...body}};}
async function invoke(r){const response={code:200,headers:{},setHeader(k,v){this.headers[k]=v;},status(n){this.code=n;return this;},json(v){this.data=v;return this;}};await handler(r,response);return response;}
const profile={id:uid,role:'Lecturer',college:'CCI',status:'active',registration:'approved'};
function mock(u=profile){let calls=[];global.fetch=async(url,opts)=>{calls.push([url,opts]);let data=url.endsWith('/auth/v1/user')?{id:uid}:url.includes('/users?')?[u]:url.includes('/papers?')?[{id:pid,lecturer_id:other,moderator_id:other,college:'CCI',status:'Approved',version:1}]:[];return new Response(JSON.stringify(data),{status:200});};return calls;}
test('API denies missing cookie, cross-origin writes, blocked account and another lecturer paper',async()=>{let calls=mock();assert.equal((await invoke(req({token:false}))).code,401);assert.equal(calls.length,0);assert.equal((await invoke(req({method:'POST',op:'submit',origin:'https://evil.example'}))).code,403);assert.equal(calls.length,0);mock({...profile,status:'blocked'});assert.equal((await invoke(req())).code,403);calls=mock();assert.equal((await invoke(req({op:'detail',id:pid}))).code,404);assert.equal(calls.some(([u])=>u.includes('paper_actions')),false);assert.equal((await invoke(req({method:'POST',op:'view',body:{paper_id:pid,version:1}}))).code,403);assert.equal(calls.some(([u])=>u.includes('/storage/')),false);});
test('dashboard query is ownership scoped and no admin logs fetched for lecturer',async()=>{let calls=mock();let r=await invoke(req());assert.equal(r.code,200);assert.ok(calls.some(([u])=>u.includes('lecturer_id=eq.'+uid)));assert.ok(!calls.some(([u])=>u.includes('action_logs')));assert.deepEqual(r.data.logs,[]);});
test('admin dashboard starts all four independent reads before any finishes',async()=>{
 const admin={...profile,role:'Admin',college:null};const pending=[];
 global.fetch=async(url)=>{
  if(url.endsWith('/auth/v1/user'))return new Response(JSON.stringify({id:uid}));
  if(url.includes('/users?id='))return new Response(JSON.stringify([admin]));
  return new Promise(resolve=>pending.push({url,resolve}));
 };
 const result=invoke(req());
 for(let i=0;i<20&&pending.length<4;i++)await new Promise(resolve=>setImmediate(resolve));
 const names=pending.map(x=>x.url.split('/rest/v1/')[1].split('?')[0]).sort();
 // Release queued reads even if the assertion fails, to avoid leaving pending work.
 for(const x of pending)x.resolve(new Response('[]'));
 assert.deepEqual(names,['action_logs','papers','subjects','users']);
 const r=await result;assert.equal(r.code,200);assert.deepEqual(r.data.logs,[]);
});
