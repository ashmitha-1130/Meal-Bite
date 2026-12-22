const express=require('express'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),fs=require('fs'),crypto=require('crypto');
const SECRET=process.env.JWT_SECRET||crypto.randomBytes(32).toString('hex'),FILE='data.json';
const id=()=>crypto.randomBytes(4).toString('hex'),now=()=>new Date().toISOString(),H=36e5;
let db=fs.existsSync(FILE)?JSON.parse(fs.readFileSync(FILE)):seed();
const save=()=>fs.writeFileSync(FILE,JSON.stringify(db));
function seed(){
 const pw=bcrypt.hashSync('demo1234',10);
 const u=(i,role,name,extra={})=>({id:i,role,name,email:i+'@demo.in',pw,city:'Mumbai',...extra});
 const at=h=>new Date(Date.now()+h*H).toISOString();
 const l=(i,food,qty,unit)=>({id:i,donorId:'donor',food,qty,unit,category:'Cooked meals',diet:'Veg',preparedAt:at(-1),bestBefore:at(48),deadline:at(36),storage:'Refrigerated',packaging:'Sealed containers',allergens:'Dairy',address:'Demo: Bandra West, Mumbai',lat:19.0596,lng:72.8295,declared:true,status:'AVAILABLE',history:[]});
 return{users:[u('donor','donor','Green Leaf Restaurant (demo)',{cert:{number:'DEMO-NOT-A-LICENCE',status:'Verified',expiry:'2030-01-01'}}),u('ngo','ngo','Hope Foundation (demo)'),u('ngo2','ngo','Helping Hands (demo)'),u('admin','admin','Admin')],listings:[l('a1','Vegetarian meal packets',30,'packets'),l('a2','Cooked rice and vegetables',15,'kg')],notes:[]};
}
const notify=(userId,text)=>db.notes.unshift({userId,text,at:now()});
function screen(l){
 if(Date.parse(l.bestBefore)<=Date.now())return{level:'Expired / Not Eligible',why:['Best-before time has passed.']};
 const risk=[],review=[];
 if(Date.parse(l.deadline)>Date.parse(l.bestBefore))risk.push('Pickup deadline is later than the best-before time.');
 if(!l.storage)review.push('Storage information is missing.');
 if(/cooked|dairy|meat/i.test(l.category)&&!/refrig|frozen|hot/i.test(l.storage))review.push('This category needs temperature-controlled storage details.');
 if(!l.packaging)review.push('Packaging information is missing.');
 if(!l.allergens)review.push('Allergen information is missing.');
 return{level:risk.length?'Potential Safety Risk':review.length?'Needs Review':'Screening Passed',why:[...risk,...review]};
}
const certOk=c=>c&&c.status==='Verified'&&(!c.expiry||Date.parse(c.expiry)>Date.now());
const pub=({pw,cert,...u})=>({...u,cert:cert&&{number:cert.number,status:cert.status,expiry:cert.expiry,reason:cert.reason}});
function setStatus(l,s,by){l.history.push({from:l.status,to:s,by,at:now()});l.status=s}
const app=express();app.use(express.json({limit:'4mb'}));app.use(express.static('public'));
const fail=(res,msg,code=400)=>res.status(code).json({error:msg});
const token=u=>({token:jwt.sign({id:u.id},SECRET,{expiresIn:'8h'})});
app.post('/api/register',(req,res)=>{const{role,name,email,password,city,address,phone,regNo}=req.body;
 if(!['donor','ngo'].includes(role)||!name||!/^\S+@\S+$/.test(email)||!(password?.length>=8))return fail(res,'Enter name, a valid email and a password of 8+ characters.');
 if(db.users.some(u=>u.email===email))return fail(res,'That email is already registered.');
 const u={id:id(),role,name,email,city,address,phone,regNo,pw:bcrypt.hashSync(password,10)};db.users.push(u);save();res.json(token(u))});
app.post('/api/login',(req,res)=>{const u=db.users.find(u=>u.email===req.body.email);
 u&&bcrypt.compareSync(String(req.body.password),u.pw)?res.json(token(u)):fail(res,'Wrong email or password.',401)});
const auth=(...roles)=>(req,res,next)=>{try{const{id}=jwt.verify((req.headers.authorization||'').slice(7),SECRET);req.user=db.users.find(u=>u.id===id)}catch{}
 if(!req.user)return fail(res,'Please log in.',401);
 if(roles.length&&!roles.includes(req.user.role))return fail(res,'Not allowed for your role.',403);next()};
app.get('/api/public',(req,res)=>{const L=db.listings,done=L.filter(l=>l.status==='COLLECTED'),ds=db.users.filter(u=>u.role==='donor');
 res.json({stats:{kg:done.filter(l=>l.unit==='kg').reduce((a,l)=>a+ +l.qty,0),collections:done.length,ngos:db.users.filter(u=>u.role==='ngo').length,donors:ds.filter(u=>certOk(u.cert)).length,meals:done.filter(l=>l.unit==='meals'||l.unit==='portions').reduce((a,l)=>a+ +l.qty,0)},
 listings:L.filter(l=>l.status==='AVAILABLE'&&Date.parse(l.deadline)>Date.now()&&Date.parse(l.bestBefore)>Date.now()).map(({id,food,category,qty,unit,preparedAt,bestBefore,address,donorId})=>{const d=db.users.find(u=>u.id===donorId);return{id,food,category,qty,unit,preparedAt,bestBefore,address,donor:d.name,verified:certOk(d.cert),safety:screen(L.find(l=>l.id===id)).level}})})});
app.get('/api/state',auth(),(req,res)=>{const me=req.user,admin=me.role==='admin';
 const listings=db.listings.filter(l=>admin||l.donorId===me.id||(me.role==='ngo'&&(l.ngoId===me.id||l.status==='AVAILABLE'))).map(l=>{
  const d=db.users.find(u=>u.id===l.donorId),safety=screen(l);
  return{...l,safety,status:l.status==='AVAILABLE'&&(safety.level.startsWith('Expired')||Date.parse(l.deadline)<Date.now())?'EXPIRED':l.status,donor:d.name,verified:certOk(d.cert),ngo:db.users.find(u=>u.id===l.ngoId)?.name,ngoPhone:db.users.find(u=>u.id===l.ngoId)?.phone}});
 res.json({me:pub(me),listings,users:admin?db.users.map(pub):[],notes:db.notes.filter(n=>n.userId===me.id).slice(0,5)})});
app.post('/api/certificate',auth('donor'),(req,res)=>{const{number,expiry,file}=req.body;
 if(!number||!expiry||!/^data:(application\/pdf|image\/png|image\/jpeg);base64,/.test(file))return fail(res,'Add the licence number, expiry date and a PDF, JPG or PNG.');
 req.user.cert={number,expiry,file,status:'Pending'};save();res.json({})});
app.get('/api/certificate/:id',auth('admin'),(req,res)=>res.json({file:db.users.find(u=>u.id===req.params.id)?.cert?.file}));
app.post('/api/verify/:id',auth('admin'),(req,res)=>{const u=db.users.find(u=>u.id===req.params.id);if(!u?.cert)return fail(res,'No certificate.',404);
 const ok=req.body.ok===true;Object.assign(u.cert,{status:ok?'Verified':'Rejected',reason:req.body.reason});notify(u.id,'Certificate '+u.cert.status.toLowerCase());save();res.json({})});
app.post('/api/listings',auth('donor'),(req,res)=>{const b=req.body;
 if(!certOk(req.user.cert))return fail(res,'A verified, unexpired FSSAI certificate is required.',403);
 if(!b.food||!(+b.qty>0)||!b.address||!b.preparedAt||!b.bestBefore||!b.deadline||b.lat===''||b.lng===''||!isFinite(b.lat)||!isFinite(b.lng))return fail(res,'Complete all required fields.');
 if(!b.declared)return fail(res,'Confirm the food safety declaration.');
 if(!(Date.parse(b.preparedAt)<=Date.now()))return fail(res,'Preparation time cannot be in the future.');
 if(!(Date.parse(b.bestBefore)>Date.now())||!(Date.parse(b.deadline)>Date.now()))return fail(res,'Best-before and pickup deadline must be in the future.');
 const pick=Object.fromEntries('food qty unit category diet preparedAt bestBefore deadline storage packaging allergens address lat lng declared'.split(' ').map(k=>[k,b[k]]));
 db.listings.unshift({...pick,id:id(),donorId:req.user.id,status:'AVAILABLE',history:[]});
 notify(req.user.id,'Published: '+b.food);db.users.filter(u=>u.role==='ngo').forEach(u=>notify(u.id,'New donation: '+b.food));save();res.json({})});
app.post('/api/claim/:id',auth('ngo'),(req,res)=>{const l=db.listings.find(l=>l.id===req.params.id);
 // No await between check and write, so concurrent claims cannot both pass (single process).
 if(!l||l.status!=='AVAILABLE'||Date.parse(l.deadline)<Date.now()||Date.parse(l.bestBefore)<Date.now())return fail(res,'This donation is no longer available.',409);
 if(screen(l).level==='Potential Safety Risk')return fail(res,'Held for safety review.',409);
 setStatus(l,'CLAIMED',req.user.id);Object.assign(l,{ngoId:req.user.id,claimedAt:now(),stage:0});notify(l.donorId,req.user.name+' claimed '+l.food);save();res.json({})});
app.post('/api/advance/:id',auth('ngo'),(req,res)=>{const l=db.listings.find(l=>l.id===req.params.id&&l.ngoId===req.user.id);
 if(!l||!(l.stage<5))return fail(res,'Nothing to update.');
 if(req.body.from!==l.stage)return fail(res,'Status already changed. Refresh.',409);
 l.stage++;if(l.stage===4)setStatus(l,'COLLECTED',req.user.id);
 notify(l.donorId,l.food+': '+['','preparing for pickup','NGO on the way','NGO reached pickup','food collected','collection completed'][l.stage]);save();res.json({})});
save();app.listen(process.env.PORT||3000,()=>console.log('MealBite on http://localhost:'+(process.env.PORT||3000)));
