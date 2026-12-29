const mode=process.env.MODE, L=process.env.WIQA_DIR+'/lib/';
const express=require('express'),{DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync(process.env.DB),app=express();app.use(express.json());
if(mode==='als'){const a=new (require('node:async_hooks').AsyncLocalStorage)();app.use((q,s,n)=>a.run({},()=>n()))} // nothing of wiqa in it
else if(mode!=='none'){const wiqa=require(process.env.WIQA_DIR);const quiet={warn(){},error(){},info(){}};
 const mw=wiqa.express({mode:'block',logger:quiet});const eng=mw.engine;
 const sh=require(L+'adapters/shared'),ctx=require(L+'context'),bd=require(L+'adapters/body');
 const facts=q=>{const s=sh.splitUrl(q.originalUrl);return{path:s.path,queryPairs:s.queryPairs,query:q.query,body:q.body,headers:q.headers,method:q.method,peer:q.socket.remoteAddress,encrypted:false,uploads:[]}};
 const st={inputs:null,ref:'',path:'/',ip:'1',https:false,finish(){}};
 if(mode==='guard')app.use((q,s,n)=>{sh.guardResponse(s,eng,st);n()});
 if(mode==='ends')app.use((q,s,n)=>{s.once('finish',()=>{});s.once('close',()=>{});n()});
 if(mode==='begin')app.use((q,s,n)=>{const v=eng.begin(facts(q));n()});
 if(mode==='keep')app.use((q,s,n)=>{const v=eng.begin(facts(q));bd.keepContext(q,v.inputs,ctx.run,()=>{});n()});
 if(mode==='run')app.use((q,s,n)=>{const v=eng.begin(facts(q));ctx.run(v.inputs,()=>n())});
 const both=(extra)=>app.use((q,s,n)=>{const v=eng.begin(facts(q));extra(q,s,v);ctx.run(v.inputs,()=>n())});
 if(mode==='run+guard')both((q,s,v)=>sh.guardResponse(s,eng,v));
 if(mode==='run+keep')both((q,s,v)=>bd.keepContext(q,v.inputs,ctx.run,()=>{}));
 if(mode==='run+ends')both((q,s,v)=>{s.once('finish',()=>v.finish(200));s.once('close',()=>{})});
 if(mode==='run+upload')both((q,s,v)=>bd.watchUpload(q,s,v.inputs,()=>{}));
 if(mode==='full'||mode==='frame')app.use(mw);}
app.post('/order',(req,res)=>{const b=req.body,out=[];for(let i=0;i<5;i++)out.push(db.prepare('SELECT * FROM p WHERE name = ? OR id = ?').all(b.name,b.items[i%2].id).length);res.json({out})});
app.listen(process.argv[2],'127.0.0.1');
