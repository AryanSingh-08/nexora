import 'dotenv/config';import express from 'express';import helmet from 'helmet';import cors from 'cors';
import rateLimit from 'express-rate-limit';import pg from 'pg';import jwt from 'jsonwebtoken';import crypto from 'crypto';
import nodemailer from 'nodemailer';import Razorpay from 'razorpay';import {google} from 'googleapis';
const E=process.env,db=new pg.Pool({connectionString:E.DATABASE_URL}),app=express();
const rz=new Razorpay({key_id:E.RAZORPAY_KEY_ID,key_secret:E.RAZORPAY_KEY_SECRET});
const mail=E.SMTP_URL?nodemailer.createTransport(E.SMTP_URL):null;
const PRICE={glow:{m:149,q:399,y:1199},aura:{m:299,q:799,y:2399}},MONTHS={m:1,q:3,y:12}; // prices live ONLY on the server
app.use(helmet());app.use(cors({origin:E.FRONTEND_URL}));
app.get('/api/health',async(q,s)=>{try{await db.query('select 1');s.json({ok:true,db:'connected'})}catch(e){s.status(500).json({ok:false,db:'down'})}});
// webhook needs the raw body for signature check, so it is registered before express.json()
app.post('/api/webhook/razorpay',express.raw({type:'*/*'}),async(req,res)=>{
  const sig=crypto.createHmac('sha256',E.RAZORPAY_WEBHOOK_SECRET).update(req.body).digest('hex');
  if(sig!==req.get('x-razorpay-signature'))return res.sendStatus(400);
  const ev=JSON.parse(req.body);
  if(ev.event==='payment.captured'||ev.event==='order.paid'){
    const oid=ev.payload.payment.entity.order_id;
    const {rows:[o]}=await db.query("update orders set status='paid' where id=$1 and status<>'paid' returning *",[oid]);
    if(o)await db.query("insert into subs(user_id,plan,ends_at) values($1,$2,now()+($3||' months')::interval) on conflict(user_id) do update set plan=$2,ends_at=greatest(subs.ends_at,now())+($3||' months')::interval",[o.user_id,o.plan,MONTHS[o.period]]);
  }res.sendStatus(200)});
app.use(express.json({limit:'50kb'}));app.use(rateLimit({windowMs:60000,limit:60}));
const otpLimit=rateLimit({windowMs:600000,limit:5});
const sign=u=>jwt.sign({id:u.id},E.JWT_SECRET,{expiresIn:'30d'});
const auth=(req,res,next)=>{try{req.uid=jwt.verify((req.get('authorization')||'').slice(7),E.JWT_SECRET).id;next()}catch{res.sendStatus(401)}};
const sub=async(uid)=>(await db.query('select plan from subs where user_id=$1 and ends_at>now()',[uid])).rows[0]?.plan;
const need=min=>async(req,res,next)=>{const p=await sub(req.uid),rank={glow:1,aura:2};(rank[p]>=rank[min])?next():res.status(402).json({error:'upgrade_required',need:min})};
// ---- OTP verification for email + phone ----
async function sendOtp(target,kind){const code=String(crypto.randomInt(100000,999999));
  await db.query('insert into otps(target,code_hash,expires_at) values($1,$2,now()+interval \'10 minutes\')',[target,crypto.createHash('sha256').update(code).digest('hex')]);
  if(kind==='email'&&mail)await mail.sendMail({to:target,subject:'Your NEXORA code',text:`Your code is ${code}. It expires in 10 minutes.`});
  else console.log('TODO: send SMS via MSG91/Twilio to',target,code)} // plug your SMS provider here (DLT-registered template for India)
app.post('/api/otp/send',otpLimit,async(req,res)=>{const {target,kind}=req.body;
  const ok=kind==='email'?/^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(target):/^[6-9]\d{9}$/.test(target);
  if(!ok)return res.status(400).json({error:'invalid'});await sendOtp(target,kind);res.json({sent:true})});
app.post('/api/otp/verify',otpLimit,async(req,res)=>{const {target,code,kind,name}=req.body;
  const {rows:[o]}=await db.query('select * from otps where target=$1 and expires_at>now() order by id desc limit 1',[target]);
  if(!o||o.tries>=5)return res.status(400).json({error:'expired'});await db.query('update otps set tries=tries+1 where id=$1',[o.id]);
  if(o.code_hash!==crypto.createHash('sha256').update(String(code)).digest('hex'))return res.status(400).json({error:'wrong_code'});
  const col=kind==='email'?'email':'phone';
  const {rows:[u]}=await db.query(`insert into users(name,${col},${col}_ok) values($1,$2,true) on conflict(${col}) do update set ${col}_ok=true returning *`,[name||'',target]);
  res.json({token:sign(u),user:{id:u.id,name:u.name}})});
// ---- real UPI ID check through Razorpay (asks the bank whether the VPA exists) ----
app.post('/api/upi/validate',auth,async(req,res)=>{try{const r=await rz.payments.validateVpa({vpa:req.body.vpa});res.json({valid:r.success,name:r.customer_name})}catch{res.json({valid:false})}});
// ---- payments: card, UPI, QR, netbanking, wallets all come from one Razorpay Checkout ----
app.post('/api/orders',auth,async(req,res)=>{const {plan,period}=req.body,amt=PRICE[plan]?.[period];if(!amt)return res.sendStatus(400);
  const o=await rz.orders.create({amount:amt*100,currency:'INR',receipt:'nx_'+Date.now()});
  await db.query('insert into orders(id,user_id,plan,period,amount) values($1,$2,$3,$4,$5)',[o.id,req.uid,plan,period,amt]);
  res.json({orderId:o.id,amount:o.amount,key:E.RAZORPAY_KEY_ID})}); // frontend opens Razorpay Checkout with this
app.get('/api/me',auth,async(req,res)=>res.json({plan:await sub(req.uid)||'free'}));
// ---- Google Calendar / Drive (Glow) ----
const oauth=()=>new google.auth.OAuth2(E.GOOGLE_CLIENT_ID,E.GOOGLE_CLIENT_SECRET,E.GOOGLE_REDIRECT);
app.get('/auth/google',auth,need('glow'),(req,res)=>res.redirect(oauth().generateAuthUrl({access_type:'offline',prompt:'consent',state:jwt.sign({id:req.uid},E.JWT_SECRET,{expiresIn:'10m'}),scope:['https://www.googleapis.com/auth/calendar.events','https://www.googleapis.com/auth/drive.file']})));
app.get('/auth/google/callback',async(req,res)=>{const {id}=jwt.verify(req.query.state,E.JWT_SECRET),{tokens}=await oauth().getToken(req.query.code);
  await db.query('insert into google_tokens values($1,$2) on conflict(user_id) do update set refresh_token=$2',[id,tokens.refresh_token]); // encrypt at rest in production
  res.redirect(E.FRONTEND_URL+'?connected=google')});
app.post('/api/calendar/add',auth,need('glow'),async(req,res)=>{const {rows:[t]}=await db.query('select refresh_token from google_tokens where user_id=$1',[req.uid]);
  if(!t)return res.status(400).json({error:'not_connected'});const c=oauth();c.setCredentials({refresh_token:t.refresh_token});
  const {title,date}=req.body;await google.calendar({version:'v3',auth:c}).events.insert({calendarId:'primary',requestBody:{summary:title,start:{date},end:{date}}});res.json({ok:true})});
// ---- AI planner (Aura, capped at 20 calls per day) ----
app.post('/api/plan',auth,need('aura'),async(req,res)=>{const {rows:[u]}=await db.query("insert into ai_usage values($1,current_date,1) on conflict(user_id,day) do update set n=ai_usage.n+1 returning n",[req.uid]);
  if(u.n>20)return res.status(429).json({error:'daily_limit'});const {type,goal,date}=req.body;
  const r=await fetch('https://api.openai.com/v1/chat/completions',{method:'POST',headers:{'content-type':'application/json',authorization:'Bearer '+E.OPENAI_API_KEY},
    body:JSON.stringify({model:'gpt-4o-mini',max_tokens:500,response_format:{type:'json_object'},messages:[{role:'system',content:'Return JSON {"tasks":[{"t":string,"due":"YYYY-MM-DD"}]} with at most 10 short tasks.'},{role:'user',content:`Plan a ${String(type).slice(0,20)}: ${String(goal).slice(0,200)}. Deadline: ${date||'none'}. Today: ${new Date().toISOString().slice(0,10)}`}]})});
  res.json(JSON.parse((await r.json()).choices[0].message.content))});
app.listen(process.env.PORT||8080);
