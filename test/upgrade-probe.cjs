const path=require('node:path'),fs=require('node:fs'),assert=require('node:assert/strict'),crypto=require('node:crypto')
const root=path.join(__dirname,'node_modules/cloaksecret')
const load=file=>require(path.join(root,file))
const dataDir=path.join(__dirname,'fixture')
const config=path.join(__dirname,'consumers.json')
const version=load('package.json').version
assert.equal(version,process.argv[2])
const vendor=require(process.env.FAKE_VENDOR).createFakeVendor({})
async function run(){
 await new Promise(ok=>vendor.server.listen(0,'127.0.0.1',ok))
 const svc=await load('src/service/server').startService({dataDir,port:0,demo:true,demoDoublesDir:path.resolve("test-doubles"),quiet:true,vaultMode:'inline',autoPlantDecoys:false,deployStampPath:path.join(dataDir,'stamp.json'),upstreamOverrides:{openai:'http://127.0.0.1:'+vendor.server.address().port}})
 try{
 const {store,registry}=svc.ctx
 const hash=v=>crypto.createHash('sha256').update(v).digest('hex')
 if(process.argv[3]==='seed'){
 const value='demo-'+crypto.randomUUID()
 const {id,reference}=load('src/cloak-core/vault').storeDetectedSecret({registry,store,value,provider:'openai'})
 const bindings=['a','b'].map(c=>{const bid='binding_'+c.repeat(32);return {bid,ref:registry.ensureBinding(id,bid)}})
 fs.writeFileSync(config,JSON.stringify({id,reference,bindings,digest:hash('Bearer '+value)}),{flag:'wx'})
 }
 const {id,reference,bindings,digest}=JSON.parse(fs.readFileSync(config))
 assert.equal(registry.get(id).reference,reference)
 assert.notEqual(bindings[0].ref,bindings[1].ref)
 const call=token=>fetch('http://127.0.0.1:'+svc.port+'/proxy/v1/chat/completions',{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json'},body:JSON.stringify({model:'fixture',messages:[]})})
 for(const {ref,bid} of bindings){
 assert.ok(ref.startsWith('CLOAK_REF_OPENAI_'))
 const rec=registry.getByReference(ref)
 assert.equal(rec.id,id); assert.equal(rec.bindingId,bid)
 const res=await call(ref);assert.equal(res.status,200);assert.equal((await res.json()).vendor,'fake')
 assert.ok(hash(vendor.hits.at(-1).authorization)===digest)
 }
 const unknown=bindings[0].ref.replace('CLOAK_REF_','CREDLOOP-')
 if(version.includes('.26-'))assert.ok(load('src/cloak-core/reference').isReference(unknown))
 const denied=await call(unknown);await denied.text();assert.equal(denied.status,401)
 assert.equal(vendor.hits.length,2)
 console.log(version,'PASS unchanged IDs, both bindings 200, exact synthetic key, unregistered prefix swap 401')
 }finally{await svc.close()}
}
run().catch(e=>{console.error(e.name,e.code,e.stack.split('\n').filter(x=>x.includes(' at ')).slice(0,3));process.exitCode=1}).finally(()=>vendor.server.close())
