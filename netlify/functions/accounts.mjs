import {getStore} from '@netlify/blobs';
/* Quarter Tap Games shared login. One account works in every game on this domain.
   Games never see passwords: they ask this service "who is this token?" (/api/check)
   with a secret service key that only the games' servers know. */

const store=()=>getStore({name:'qtg-accounts',consistency:'strong'});
const SITE=process.env.ACCOUNTS_URL||'https://accounts.quartertapgames.com';
const FROM=process.env.MAIL_FROM||'Quarter Tap Games <accounts@quartertapgames.com>';
const RETURN_OK=[/^https:\/\/(www\.)?pixelmoonshot\.com\//,/^http:\/\/localhost:8788\//];
const EMAIL_RE=/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const SESSION_MS=30*86400000;
const keyOf=n=>String(n||'').trim().toLowerCase();
const now=()=>new Date().toISOString();
const token=()=>{const a=new Uint8Array(24);crypto.getRandomValues(a);return [...a].map(x=>x.toString(16).padStart(2,'0')).join('')};
async function hash(pw,salt){const b=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(salt+':'+pw));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')}
class Err extends Error{constructor(s,m){super(m);this.status=s}}
const fail=(s,m)=>{throw new Err(s,m)};
const json=(s,o)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});

async function load(){const d=(await store().get('db',{type:'json'}))||{};d.users=d.users||[];d.pending=d.pending||{};d.sessions=d.sessions||{};d.seq=d.seq||0;return d}
const save=d=>store().setJSON('db',d);
const pubUser=u=>({id:u.id,username:u.username,hasEmail:!!u.email,email:u.email||null});
function sessionUser(d,tok){const s=tok&&d.sessions[tok];if(!s)return null;if(Date.now()-Date.parse(s.created)>SESSION_MS){delete d.sessions[tok];return null}return d.users.find(u=>u.id===s.userId)||null}
function newSession(d,u){const t=token();d.sessions[t]={userId:u.id,created:now()};return t}
const dropP=(d,p)=>{for(const k of Object.keys(d.pending))if(d.pending[k]===p)delete d.pending[k]};
async function sendMail(to,subject,html){
 const key=process.env.SENDIO_API_KEY;if(!key)fail(503,'Email sending is not set up yet. Try again later.');
 let r;try{r=await fetch('https://api.send.io/emails',{method:'POST',headers:{'Authorization':'Bearer '+key,'Content-Type':'application/json'},body:JSON.stringify({from:FROM,to:[to],subject,html})})}catch(e){fail(502,'We couldn’t send the email. Try again in a minute.')}
 if(!r.ok)fail(502,'We couldn’t send the email. Try again in a minute.');
}
const linkMail=(tok,what)=>'<p>'+what+'</p><p><a href="'+SITE+'/?verify='+tok+'">Confirm my email</a></p><p>This link works for 24 hours.</p>';

async function signup(d,b){
 const name=String(b.username||'').trim(),pw=String(b.password||''),email=keyOf(b.email);
 if(!/^[A-Za-z0-9_-]{3,20}$/.test(name))fail(400,'Username must be 3–20 letters, numbers, _ or -.');
 if(pw.length<6)fail(400,'Password needs at least 6 characters.');if(pw.length>128)fail(400,'That password is too long.');
 if(String(b.password2||'')!==pw)fail(400,'The two passwords don’t match.');
 if(!EMAIL_RE.test(email)||email.length>120)fail(400,'Enter a valid email address.');
 const key=keyOf(name);if(d.users.some(u=>keyOf(u.username)===key))fail(409,'That username is taken.');
 if(d.users.some(u=>u.email===email))return{pending:true,email};
 const prev=d.pending[email];if(prev&&Date.now()-Date.parse(prev.createdAt)<60000)fail(429,'Check your inbox. You can ask for another email in a minute.');
 const salt=token().slice(0,16),tok=token();
 await sendMail(email,'Confirm your Quarter Tap Games account',linkMail(tok,'Welcome! Confirm your email to finish creating your account.'));
 d.pending[email]={username:name,usernameKey:key,email,salt,passwordHash:await hash(pw,salt),tokenHash:await hash(tok,salt),createdAt:now(),expiresAt:new Date(Date.now()+86400000).toISOString()};
 return{pending:true,email};
}
async function verify(d,b){
 const tok=String(b.token||'');if(!tok)fail(400,'This link is missing its code.');
 let p=null;for(const x of Object.values(d.pending))if(await hash(tok,x.salt)===x.tokenHash){p=x;break}
 if(!p)fail(400,'This link is invalid or was already used.');
 dropP(d,p);
 if(Date.parse(p.expiresAt)<Date.now())fail(400,'This link has expired. Ask for a new one.');
 if(p.userId){ // adding an email to an existing account
  const u=d.users.find(x=>x.id===p.userId);if(!u)fail(400,'This account no longer exists.');
  if(u.email)fail(409,'This account already has an email.');
  if(d.users.some(x=>x.email===p.email))fail(409,'That email is already used by another account.');
  u.email=p.email;return{user:pubUser(u)};
 }
 if(d.users.some(u=>keyOf(u.username)===p.usernameKey))fail(409,'That username was taken while you were verifying. Pick another.');
 if(d.users.some(u=>u.email===p.email))fail(409,'That email already has an account.');
 d.seq+=1;const u={id:d.seq,username:p.username,usernameKey:p.usernameKey,email:p.email,salt:p.salt,passwordHash:p.passwordHash,createdAt:now()};
 d.users.push(u);return{token:newSession(d,u),user:pubUser(u)};
}
async function login(d,b){
 const u=d.users.find(x=>keyOf(x.username)===keyOf(b.username));
 if(!u||await hash(String(b.password||''),u.salt)!==u.passwordHash)fail(401,'Wrong username or password.');
 return{token:newSession(d,u),user:pubUser(u)};
}
async function addEmail(d,b){
 const u=sessionUser(d,String(b.token||''));if(!u)fail(401,'Log in first.');
 if(u.email)fail(409,'This account already has an email.');
 const email=keyOf(b.email);if(!EMAIL_RE.test(email)||email.length>120)fail(400,'Enter a valid email address.');
 if(d.users.some(x=>x.email===email))fail(409,'That email is already used by another account.');
 const key='acct:'+u.id;const prev=d.pending[key];
 if(prev&&Date.now()-Date.parse(prev.createdAt)<60000)fail(429,'Check your inbox. You can ask for another email in a minute.');
 const salt=token().slice(0,16),tok=token();
 await sendMail(email,'Confirm your Quarter Tap Games email',linkMail(tok,'Confirm this email for your account. It is used only to reset a forgotten password.'));
 d.pending[key]={userId:u.id,email,salt,tokenHash:await hash(tok,salt),createdAt:now(),expiresAt:new Date(Date.now()+86400000).toISOString()};
 return{pending:true,email};
}
// Games ask: who owns this token? Only games holding SERVICE_KEY can call this.
function check(d,req,b){
 const k=process.env.SERVICE_KEY;if(!k||req.headers.get('x-service-key')!==k)fail(403,'Not allowed.');
 const u=sessionUser(d,String(b.token||''));if(!u)fail(401,'Not logged in.');
 return{user:pubUser(u)};
}
// Games move their existing accounts here once. Keeps the same salt and hash, so passwords still work.
function importUser(d,req,b){
 const k=process.env.SERVICE_KEY;if(!k||req.headers.get('x-service-key')!==k)fail(403,'Not allowed.');
 const key=keyOf(b.username);const have=d.users.find(u=>keyOf(u.username)===key);
 if(have)return{id:have.id,existing:true};
 if(!b.salt||!b.passwordHash)fail(400,'Missing password data.');
 const email=b.email&&EMAIL_RE.test(keyOf(b.email))&&!d.users.some(u=>u.email===keyOf(b.email))?keyOf(b.email):null;
 d.seq+=1;const u={id:d.seq,username:String(b.username),usernameKey:key,email,salt:String(b.salt),passwordHash:String(b.passwordHash),createdAt:now(),source:String(b.source||'import')};
 d.users.push(u);return{id:u.id,existing:false};
}

export default async (req)=>{
 try{
  if(req.method!=='POST')return json(405,{error:'Use POST.'});
  const op=new URL(req.url).pathname.split('/').filter(Boolean).pop();
  let b={};try{b=await req.json()}catch(e){}
  const d=await load();let out;
  if(op==='signup')out=await signup(d,b);
  else if(op==='verify')out=await verify(d,b);
  else if(op==='login')out=await login(d,b);
  else if(op==='logout'){delete d.sessions[String(b.token||'')];out={ok:true}}
  else if(op==='me'){const u=sessionUser(d,String(b.token||''));if(!u)fail(401,'Not logged in.');out={user:pubUser(u)}}
  else if(op==='add-email')out=await addEmail(d,b);
  else if(op==='check')out=check(d,req,b);
  else if(op==='import')out=importUser(d,req,b);
  else fail(404,'Not found.');
  if(['signup','verify','login','logout','add-email','import'].includes(op))await save(d);
  return json(200,out);
 }catch(e){
  if(e instanceof Err)return json(e.status,{error:e.message});
  console.error(e);return json(500,{error:'Something went wrong. Try again.'});
 }
};
