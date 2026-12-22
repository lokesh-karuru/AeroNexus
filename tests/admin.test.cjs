const test=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {createAccess}=require('../admin/access.cjs');
const {createAdminHandler}=require('../admin/handler.cjs');
const env={SUPABASE_URL:'https://example.supabase.co',SUPABASE_PUBLISHABLE_KEY:'public',SUPABASE_SERVICE_ROLE_KEY:'private'};
function accessFixture({role='user',suspended=false,aal='aal1',valid=true,databaseError=false}={}) {
 const factory=()=>({auth:{getUser:async()=>({data:{user:valid?{id:'u'}:null},error:valid?null:Error()}),mfa:{getAuthenticatorAssuranceLevel:async()=>({data:{currentLevel:aal,nextLevel:aal}})}},from:()=>({select:()=>({eq:()=>({single:async()=>({data:{role,suspended},error:databaseError?Error():null})})})})});
 return createAccess(env,factory);
}
test('RBAC denies normal users regardless of MFA',async()=>{assert.equal(await accessFixture({aal:'aal2'}).identify('token',true),null)});
test('MFA is required for admin requests',async()=>{assert.equal(await accessFixture({role:'admin'}).identify('token',true),null)});
test('admin with verified MFA is allowed',async()=>{assert.equal((await accessFixture({role:'admin',aal:'aal2'}).identify('token',true)).account.role,'admin')});
test('suspension, invalid identity, missing config and database failures fail closed',async()=>{for(const options of [{suspended:true},{valid:false},{databaseError:true}])assert.equal(await accessFixture(options).identify('token'),null);assert.equal(await createAccess({}).identify('token',true),null)});
test('eligibility permits admin enrollment without granting dashboard access',async()=>{assert.ok(await accessFixture({role:'admin'}).identify('token',true,false));assert.equal(await accessFixture({role:'admin'}).identify('token',true,true),null)});
test('HTTP admin route permissions and CSRF',async t=>{
 const calls=[];const handler=createAdminHandler({identify:async(token,admin,mfa)=>{calls.push({token,admin,mfa});if(token==='normal'&&!admin)return {user:{id:'u'},account:{role:'user'}};if(token==='admin2')return {user:{id:'a'},account:{role:'admin'}};return null;},service:{from:()=>({insert:async()=>({error:null})})}});
 const server=http.createServer(async(req,res)=>{try{if(!await handler(req,res,new URL(req.url,'http://local').pathname)){res.writeHead(404);res.end('Not found')}}catch{res.writeHead(500);res.end()}});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));t.after(()=>server.close());const base='http://127.0.0.1:'+server.address().port;
 for(const route of ['/admin/dashboard','/admin/api/overview','/admin/api/account','/admin/dashboard.html']){const response=await fetch(base+route,{headers:{Authorization:'Bearer normal'}});assert.equal(response.status,404);assert.equal(await response.text(),'Not found');}
 assert.equal((await fetch(base+'/admin/login',{headers:{Cookie:'aero_user=normal'}})).status,404);
 assert.equal((await fetch(base+'/admin/login')).status,200);
 assert.equal((await fetch(base+'/admin/dashboard',{headers:{Cookie:'aero_admin=admin2'}})).status,404);
 assert.equal((await fetch(base+'/admin/session',{method:'POST',headers:{Authorization:'Bearer admin2','Content-Type':'application/json',Origin:'https://wrong.example'},body:'{}'})).status,404);
 const response=await fetch(base+'/admin/session',{method:'POST',headers:{Authorization:'Bearer admin2','Content-Type':'application/json',Origin:base},body:'{}'});assert.equal(response.status,200);assert.match(response.headers.get('set-cookie'),/HttpOnly; SameSite=Strict/);
 const cookie=response.headers.get('set-cookie').split(';')[0];
 assert.equal((await fetch(base+'/admin/dashboard',{headers:{Cookie:cookie}})).status,200);
 await fetch(base+'/admin/logout',{method:'POST',headers:{Cookie:cookie,'Content-Type':'application/json',Origin:base},body:'{}'});
 assert.equal((await fetch(base+'/admin/dashboard',{headers:{Cookie:cookie}})).status,404);
 assert.ok(calls.some(c=>c.token==='admin2'&&c.admin&&c.mfa));
});
test('normal website has no admin component or navigation',()=>{const html=require('node:fs').readFileSync('operations.html','utf8');assert.doesNotMatch(html,/AdminManagementPage|Admin Management|\/admin\//)});
