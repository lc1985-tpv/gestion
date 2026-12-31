// Gestión desde fuera del bar: las pantallas de gestion.html leen de SharePoint (Microsoft Graph) en vez del TPV.
// Todo lo que llega se comprueba con la llave de este aparato (emparejado con el QR del TPV) y los cambios de carta
// se firman con ella. La llave no sale nunca del aparato; la entrada es con la cuenta de Microsoft 365 del dueño.
(()=>{
'use strict';
const SCOPE='https://graph.microsoft.com/Sites.Selected openid offline_access';
const TARIFAS=[['base','Normal'],['terraza','Terraza'],['eventos','Eventos']];
const S=sessionStorage,L=localStorage,enc=new TextEncoder();
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const b64url=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')),c=>c.charCodeAt(0));
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const local=u=>{try{const x=new URL(u);return x.protocol==='http:'&&x.hostname==='127.0.0.1';}catch{return false;}};
class Entrar extends Error{}
const fallo=(status,msg)=>Object.assign(Error(msg),{status});

// JSON canónico, igual que buzon_demo._canonical (sort_keys, sin espacios, sin escapar acentos).
const canon=v=>Array.isArray(v)?'['+v.map(canon).join(',')+']'
  :v&&typeof v==='object'?'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}'
  :JSON.stringify(v);

function aparato(){try{const d=JSON.parse(L.getItem('lc.aparato'));return d&&typeof d.dispositivo==='string'?d:null;}catch{return null;}}
// La llave vive en IndexedDB como CryptoKey no exportable: se puede firmar con ella, pero no copiarla.
function almacen(modo,fn){
  return new Promise((ok,ko)=>{const r=indexedDB.open('lc1985',1);
    r.onupgradeneeded=()=>r.result.createObjectStore('llaves');r.onerror=()=>ko(r.error);
    r.onsuccess=()=>{const t=r.result.transaction('llaves',modo),q=fn(t.objectStore('llaves'));
      t.oncomplete=()=>{r.result.close();ok(q.result);};t.onerror=()=>ko(t.error);};});
}
let llave=null;
async function firmar(obj){
  if(!llave)llave=aparato()&&await almacen('readonly',st=>st.get('aparato'));
  if(!(llave instanceof CryptoKey)){llave=null;throw fallo(403,'Este aparato no está emparejado con el TPV. Vuelve a emparejarlo en el bar.');}
  const body=Object.fromEntries(Object.entries(obj).filter(([k])=>k!=='firma'));
  return hex(await crypto.subtle.sign('HMAC',llave,enc.encode(canon(body))));
}
async function olvidar(){
  for(const k of ['lc.aparato','lc.enviados','lc.revision','lc.borrador','lc.sello'])L.removeItem(k);
  llave=null;await almacen('readwrite',st=>st.delete('aparato'));
}

// ---- Configuración de esta instalación (config.json junto a la app) ----
let cfg,LOGIN,GRAPH,VUELTA;
async function configurar(){
  const r=await fetch('config.json',{cache:'no-store'});
  if(!r.ok)throw Error('Falta config.json: la app aún no está conectada con el Microsoft 365 del bar.');
  cfg=await r.json();
  LOGIN=cfg.login||'https://login.microsoftonline.com';GRAPH=cfg.graph||'https://graph.microsoft.com/v1.0';
  for(const [u,real] of [[LOGIN,'https://login.microsoftonline.com'],[GRAPH,'https://graph.microsoft.com/v1.0']])
    if(u!==real&&!local(u))throw Error('Dirección de Microsoft 365 no admitida en config.json.');
  VUELTA=location.origin+location.pathname;
}

// ---- Emparejar: el QR del TPV abre la app con #emparejar=<llave>; se guarda y se borra de la dirección ----
async function emparejar(){
  if(!location.hash.startsWith('#emparejar='))return false;
  const raw=location.hash.slice(11);
  history.replaceState(null,'',location.pathname+location.search);
  let d;
  try{d=JSON.parse(new TextDecoder().decode(unb64(raw)));
    if(d.v!==1||!/^d-[0-9a-f]{12}$/.test(d.dispositivo)||unb64(d.llave).length!==32)throw 0;}
  catch{throw Error('El código del QR no es válido. Vuelve a emparejar desde el TPV.');}
  const antes=aparato();
  if(antes&&antes.dispositivo===d.dispositivo)return false;
  if(!confirm((antes?`Este aparato ya está emparejado con el TPV (${antes.dispositivo}). ¿Cambiarlo por ${d.dispositivo}?`:'¿Emparejar este aparato con el TPV del bar?')
    +'\n\nHazlo solo si acabas de escanear tú el QR en la pantalla del TPV.'))return false;
  await guardarLlave(d);
  return true;
}
async function guardarLlave(d){
  await olvidar();
  const key=await crypto.subtle.importKey('raw',unb64(d.llave),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  await almacen('readwrite',st=>st.put(key,'aparato'));
  L.setItem('lc.aparato',JSON.stringify({dispositivo:d.dispositivo}));llave=key;
  if(navigator.storage&&navigator.storage.persist)navigator.storage.persist().catch(()=>{});
}
// Un ordenador sin cámara: se escribe el código que enseña el TPV. La llave viene de SharePoint cifrada con él.
const limpio=t=>t.toUpperCase().replace(/O/g,'0').replace(/[IL]/g,'1').replace(/[^0-9A-Z]/g,'');
async function descifrar(codigo,e){
  const base=await crypto.subtle.importKey('raw',enc.encode(codigo),'PBKDF2',false,['deriveKey']);
  const clave=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:unb64(e.sal),iterations:600000},base,{name:'AES-GCM',length:256},false,['decrypt']);
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(e.iv)},clave,unb64(e.datos))));
}
async function canjear(){
  const codigo=S.getItem('lc.codigo');
  let probado='';
  for(let n=0;n<12;n++){  // el TPV puede tardar en subirlo: hasta dos minutos
    if(n)await new Promise(r=>setTimeout(r,(cfg.intervalo||10)*1000));
    portada('Buscando el TPV… Puede tardar un par de minutos.');
    const e=await graph('GET','estado/emparejar.json');
    if(!e||!e.datos||e.datos===probado)continue;
    probado=e.datos;
    let d;try{d=await descifrar(codigo,e);}catch{continue;}  // otro código, o el anterior
    S.removeItem('lc.codigo');
    if(!(new Date(d.caduca)>new Date()))throw Error('El código ha caducado. Pide otro en el TPV.');
    if(d.v!==1||!/^d-[0-9a-f]{12}$/.test(d.dispositivo)||unb64(d.llave).length!==32)throw Error('El código no es válido. Pide otro en el TPV.');
    return guardarLlave(d);
  }
  S.removeItem('lc.codigo');
  throw Error('No encuentro ese código. Mira que esté bien escrito y que el TPV esté encendido y con internet, o pide otro.');
}
addEventListener('hashchange',()=>{if(location.hash.startsWith('#emparejar='))location.reload();});

// ---- Entrar con Microsoft (código de autorización + PKCE, sin librerías) ----
async function entrar(){
  const verifier=b64url(crypto.getRandomValues(new Uint8Array(32))),state=b64url(crypto.getRandomValues(new Uint8Array(16)));
  S.setItem('lc.pkce',JSON.stringify({verifier,state}));
  location.assign(`${LOGIN}/${encodeURIComponent(cfg.tenant)}/oauth2/v2.0/authorize?`+new URLSearchParams({
    client_id:cfg.cliente,response_type:'code',redirect_uri:VUELTA,scope:SCOPE,state,response_mode:'query',
    code_challenge:b64url(await crypto.subtle.digest('SHA-256',enc.encode(verifier))),code_challenge_method:'S256'}));
}
async function vuelta(){
  const q=new URLSearchParams(location.search);
  if(!q.has('code')&&!q.has('error'))return;
  const p=JSON.parse(S.getItem('lc.pkce')||'null');S.removeItem('lc.pkce');
  history.replaceState(null,'',location.pathname+location.hash);
  if(!p||q.get('state')!==p.state)throw Error('La entrada no coincide. Vuelve a pulsar «Entrar con Microsoft».');
  if(q.has('error'))throw Error('Microsoft no dejó entrar. Comprueba la cuenta y vuelve a intentarlo.');
  const r=await fetch(`${LOGIN}/${encodeURIComponent(cfg.tenant)}/oauth2/v2.0/token`,{method:'POST',
    headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:cfg.cliente,
      grant_type:'authorization_code',code:q.get('code'),redirect_uri:VUELTA,code_verifier:p.verifier,scope:SCOPE})});
  const j=await r.json().catch(()=>({}));
  if(!r.ok||!j.access_token)throw Error('Microsoft no dejó entrar. Vuelve a intentarlo.');
  S.setItem('lc.token',JSON.stringify({at:j.access_token,exp:Date.now()+j.expires_in*1000}));
}
function token(){try{const t=JSON.parse(S.getItem('lc.token'));return t&&t.exp>Date.now()+60000?t.at:null;}catch{return null;}}

// ---- SharePoint ----
const nativo=window.fetch.bind(window);
const item=p=>`${GRAPH}/sites/${encodeURIComponent(cfg.sitio)}/drive/root:/${(cfg.carpeta+'/'+p).split('/').map(encodeURIComponent).join('/')}`;
const sinRed=()=>fallo(503,'Sin conexión con Microsoft 365. Comprueba internet y vuelve a intentarlo.');
function revisar(r){
  if(r.status===401){S.removeItem('lc.token');throw new Entrar();}
  if(r.status===429||r.status>=500)throw fallo(503,'SharePoint está ocupado. Vuelve a intentarlo en un momento.');
  if(!r.ok)throw fallo(r.status,`SharePoint respondió con un error (${r.status}).`);
}
async function graph(method,p,body){
  const at=token();if(!at)throw new Entrar();
  let r;
  // Leer: metadatos y luego su dirección de descarga, sin el token (así lo pide Graph a las apps de página).
  try{r=await nativo(method==='GET'?item(p):item(p)+':/content',{method,body,
    headers:{Authorization:'Bearer '+at,...(body?{'Content-Type':'application/json'}:{})}});}
  catch{throw sinRed();}
  if(method==='GET'&&r.status===404)return null;
  revisar(r);
  if(method!=='GET')return true;
  const url=(await r.json().catch(()=>({})))['@microsoft.graph.downloadUrl'];
  let ok=false;try{const u=new URL(url);ok=local(GRAPH)?local(url):u.protocol==='https:'&&u.hostname.endsWith('.sharepoint.com');}catch{}
  if(!ok)throw fallo(502,'SharePoint devolvió una descarga no válida.');
  try{r=await nativo(url);}catch{throw sinRed();}
  if(r.status===404)return null;
  if(!r.ok)throw fallo(r.status,`SharePoint respondió con un error (${r.status}).`);
  return r.json().catch(()=>({}));
}
// Datos firmados por el TPV para este aparato; lo demás no se enseña.
async function leer(p){
  const env=await graph('GET',p);
  if(env===null)return null;
  const d=aparato(),firma=env&&env.firmas&&env.firmas[d.dispositivo];
  if(typeof firma!=='string')
    throw fallo(425,'El TPV aún no ha preparado estos datos para este aparato. Si lo acabas de emparejar, espera un par de minutos.');
  if(firma!==await firmar({ruta:p,contenido:env.contenido}))
    throw fallo(409,'Estos datos no vienen firmados por el TPV para este aparato, así que no se muestran.');
  return env.contenido;
}

// ---- Las llamadas de gestion.html al TPV se contestan con lo publicado en SharePoint ----
const DIA=/^\d{4}-\d{2}-\d{2}$/;
async function dia(d){
  if(!DIA.test(d||''))throw fallo(400,'Fecha no válida.');
  const x=await leer(`datos/dias/${d}.json`);
  if(!x)throw fallo(404,'El TPV no ha publicado esta jornada (quizá no se abrió caja ese día).');
  return x;
}
// Cualquier rango: el TPV publica cada día y cada mes con su detalle, y aquí se suma igual que gestion_informes_demo.py.
async function meses(a,b){
  if(!DIA.test(a||'')||!DIA.test(b||'')||a>b)throw fallo(400,'Elige una fecha de inicio anterior a la final.');
  const cuales=[];
  for(let y=+a.slice(0,4),m=+a.slice(5,7);;m===12?(y++,m=1):m++){
    const k=`${y}-${String(m).padStart(2,'0')}`;if(k>b.slice(0,7))break;cuales.push(k);
    if(cuales.length>24)throw fallo(400,'Elige como mucho dos años.');
  }
  const got=(await Promise.all(cuales.map(m=>leer(`datos/meses/${m}.json`)))).filter(Boolean);
  if(!got.length)throw fallo(404,'El TPV no ha publicado nada en esas fechas.');
  if(got.some(m=>!m.dias))throw fallo(409,'El TPV necesita la versión 2026-12-31.48 o posterior para ver esto.');
  return got;
}
const jornadas=(ms,a,b)=>ms.flatMap(m=>Object.entries(m.dias)).filter(([d])=>a<=d&&d<=b).sort(([x],[y])=>x<y?-1:1);
function juntar(listas,clave,campos,orden){
  const by=new Map();
  for(const x of listas.flat()){const y=by.get(x[clave]);
    if(!y)by.set(x[clave],{...x});else for(const c of campos)y[c]+=x[c];}
  return [...by.values()].sort(orden||((x,y)=>y.importe_centimos-x.importe_centimos));
}
function sumarVentas(a,b,ms){
  const vs=jornadas(ms,a,b).map(([,v])=>v),dias=vs.flatMap(v=>v.dias),sum=k=>dias.reduce((s,d)=>s+d[k],0);
  const fila=k=>vs.reduce((s,v)=>v[k].map((x,i)=>x+(s[i]||0)),k==='por_hora'?Array(24).fill(0):Array(7).fill(0)),medios={};
  for(const v of vs)for(const [m,c] of Object.entries(v.medios))medios[m]=(medios[m]||0)+c;
  const total=sum('ventas_centimos'),n=sum('tickets');
  return {desde:a,hasta:b,total:{ventas_centimos:total,tickets:n,ticket_medio_centimos:n?Math.floor(total/n):0,jornadas:dias.length},
    dias,por_hora:fila('por_hora'),por_dia_semana:fila('por_dia_semana'),medios,
    tarifas:juntar(vs.map(v=>v.tarifas),'tarifa',['importe_centimos']),
    familias:juntar(vs.map(v=>v.familias),'familia',['importe_centimos']),
    articulos:juntar(vs.map(v=>v.articulos),'producto',['unidades','importe_centimos'])};
}
function sumarContabilidad(a,b,ms){
  const en=x=>a<=x.fecha&&x.fecha<=b,libro=ms.flatMap(m=>m.contabilidad.libro).filter(en),K=['base_centimos','cuota_centimos','total_centimos'];
  const partes=libro.filter(d=>!d.sustituido_por).flatMap(d=>d.desglose.map(p=>({...p,mes:d.fecha.slice(0,7),
    trimestre:`${d.fecha.slice(0,4)}-T${Math.ceil(+d.fecha.slice(5,7)/3)}`})));  // lo sustituido ya va dentro de su F3
  const tipos=ps=>juntar(ps.map(p=>[{tipo_puntos_base:p.tipo_puntos_base,...Object.fromEntries(K.map(k=>[k,p[k]]))}]),'tipo_puntos_base',K,(x,y)=>x.tipo_puntos_base-y.tipo_puntos_base);
  const por=clave=>[...new Set(partes.map(p=>p[clave]))].sort().map(v=>{const t=tipos(partes.filter(p=>p[clave]===v));
    return {[clave]:v,...Object.fromEntries(K.map(k=>[k,t.reduce((s,x)=>s+x[k],0)])),por_tipo:t};});
  return {desde:a,hasta:b,libro,iva:tipos(partes),meses:por('mes'),trimestres:por('trimestre'),cierres:ms.flatMap(m=>m.contabilidad.cierres).filter(en)};
}
async function sumarTickets(a,b){
  const ds=jornadas(await meses(a,b),a,b).map(([d])=>d);
  if(ds.length>31)throw fallo(400,'Los tickets se ven como mucho de un mes en un mes.');
  const orden=t=>[t.cobrado_en||'',t.cuenta],todos=(await Promise.all(ds.map(dia))).flatMap(x=>x.tickets.tickets);
  return {desde:a,hasta:b,tickets:todos.sort((x,y)=>{const [p,q]=[orden(x),orden(y)];return p[0]===q[0]?q[1]-p[1]:p[0]<q[0]?1:-1;})};
}
// Un periodo del que el TPV deja hecho el Excel: un día, 7 días, o un mes entero (o lo que va de él).
function periodo(a,b){
  if(DIA.test(a||'')&&a===b)return a;
  if(DIA.test(a||'')&&DIA.test(b||'')&&(new Date(b)-new Date(a))/864e5===6)return '7dias';
  const ultimo=a&&new Date(Date.UTC(+a.slice(0,4),+a.slice(5,7),0)).toISOString().slice(0,10);
  if(DIA.test(a||'')&&a.endsWith('-01')&&a.slice(0,7)===(b||'').slice(0,7)
     &&(b===ultimo||b>=new Date().toISOString().slice(0,10)))return a.slice(0,7);
  throw fallo(400,'El Excel está hecho para un día, los últimos 7 días o un mes entero. Para otras fechas usa «Descargar» en cada lista.');
}
async function api(u,init){
  const kind=u.pathname.split('/').pop(),q=u.searchParams,a=q.get('desde'),b=q.get('hasta');
  if(kind==='resumen')return (await dia(q.get('fecha'))).resumen;
  if(kind==='tickets'){
    const t=a===b?(await dia(a)).tickets:await sumarTickets(a,b);
    return q.get('incidencias')?{...t,tickets:t.tickets.filter(x=>x.estado==='pendiente')}:t;
  }
  if(kind==='ventas'||kind==='contabilidad'){
    if(a===b)return (await dia(a))[kind];
    return (kind==='ventas'?sumarVentas:sumarContabilidad)(a,b,await meses(a,b));
  }
  if(kind==='ticket'){
    const t=(await dia(q.get('jornada'))).tickets.tickets.find(x=>x.cuenta===Number(q.get('cuenta')));
    if(!t||!t.detalle)throw fallo(404,'El TPV aún no ha publicado este ticket.');
    return t;
  }
  if(kind==='articulo'){
    const producto=q.get('producto'),dias=jornadas(await meses(a,b),a,b).flatMap(([fecha,v])=>v.articulos.filter(x=>x.producto===producto)
      .map(x=>({fecha,unidades:x.unidades,importe_centimos:x.importe_centimos})));
    return {desde:a,hasta:b,producto,dias};
  }
  if(kind==='factura'&&init&&init.method==='POST')return pedirFactura(JSON.parse(init.body));
  if(kind==='clientes'){
    if(init&&init.method==='POST')return cambiarCliente(JSON.parse(init.body));
    const c=await leer('datos/clientes.json');
    if(!c)throw fallo(404,'El TPV aún no ha publicado los clientes. Necesita la versión 2026-12-30.41 o posterior.');
    return c;
  }
  throw fallo(404,'Esto solo se puede ver en el bar.');
}
window.fetch=async(input,init)=>{
  const u=new URL(typeof input==='string'?input:input.url,location.href);
  if(!u.pathname.startsWith('/api/prototipo/gestion/'))return nativo(input,init);
  let status=200,body;
  try{body=await api(u,init);}
  catch(e){if(e instanceof Entrar){portada();e=fallo(401,'Hay que volver a entrar con Microsoft.');}
    status=e.status||500;body={error:e.message};}
  return new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json'}});
};

// ---- Clientes: cada alta, cambio o borrado va firmado al TPV, que es quien lo comprueba y lo guarda ----
function nifValido(n){  // como f00/record.py: para avisar al momento y no un minuto después
  const L='TRWAGMYFPDXBNJZSQVHLCKE',C='JABCDEFGHI';
  if(/^[0-9XYZ]\d{7}[A-Z]$/.test(n))return n[8]===L[Number(n.slice(0,8).replace(/^[XYZ]/,x=>'XYZ'.indexOf(x)))%23];
  if(!/^[ABCDEFGHJNPQRSUVW]\d{7}[0-9A-J]$/.test(n))return false;
  const s=[...n.slice(1,8)].reduce((t,d,i)=>t+(i%2?+d:Math.floor(2*d/10)+2*d%10),0),k=(10-s%10)%10;
  return ('PQRSNW'.includes(n[0])?C[k]:'ABEH'.includes(n[0])?String(k):k+C[k]).includes(n[8]);
}
function revisarCliente(b,nif){
  if(!nifValido(nif))throw fallo(422,'El NIF no es válido. Revisa números y letra.');
  if(!b.nombre.trim()||b.domicilio.trim().length<5)throw fallo(422,'Escribe el nombre o razón social y el domicilio del cliente.');
  if(b.correo.trim()&&!/^[^\s@,;]+@[^\s@,;]+\.[a-z]{2,24}$/i.test(b.correo.trim()))
    throw fallo(422,'El correo no es válido. Escribe uno solo, como nombre@empresa.es.');
}
async function pedirFactura(b){  // la hace el TPV, con su número y su hora
  const nif=b.nif.toUpperCase().replace(/[- ]/g,'');
  revisarCliente(b,nif);
  if(enviados().some(x=>!x.estado&&x.factura===b.ticket))throw fallo(409,'Ya la has enviado. El TPV la hará en cuanto esté encendido.');
  await mandar([{tipo:'factura',...b,nif}],0,{factura:b.ticket,texto:`Factura del ticket ${b.ticket} a ${b.nombre.trim()}`});
  estados().catch(e=>{if(e instanceof Entrar)portada();});
  return {aviso:'Enviado al TPV. La hace en un minuto si está encendido; si no, al encenderse. El número saldrá encima de la lista de tickets.'};
}
async function cambiarCliente(b){
  const nif=b.nif.toUpperCase().replace(/[- ]/g,''),borrar=b.accion==='borrar';
  if(!borrar)revisarCliente(b,nif);
  await mandar([{tipo:'cliente',...b,nif}],0,{cliente:true,texto:borrar?`Borrar ${nif}`:b.nombre.trim()});
  estados().catch(e=>{if(e instanceof Entrar)portada();});
  return {aviso:'Enviado al TPV. Lo guarda en un minuto si está encendido; si no, al encenderse.'};
}

// ---- Descargas: el Excel de contabilidad y el PDF de una factura, ya hechos y firmados por el TPV ----
const TIPOS={excel:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',factura:'application/pdf'};
async function bajar(b){
  const excel=b.dataset.bajar==='excel',cual=excel?periodo($('desde').value,$('hasta').value):b.dataset.numero;
  const x=await leer(excel?`datos/excel/${cual}.json`:`datos/facturas/${cual}.json`);
  if(!x)throw fallo(404,excel?'El TPV aún no ha publicado el Excel de este periodo.':'El TPV aún no ha publicado esta factura.');
  if(cual==='7dias'&&(x.desde!==$('desde').value||x.hasta!==$('hasta').value))
    throw fallo(404,`El último Excel de 7 días llega hasta el ${x.hasta.split('-').reverse().join('/')}. Se pondrá al día al encender el TPV.`);
  const url=URL.createObjectURL(new Blob([Uint8Array.from(atob(excel?x.xlsx:x.pdf),c=>c.charCodeAt(0))],{type:TIPOS[b.dataset.bajar]}));
  const a=Object.assign(document.createElement('a'),{href:url,download:excel?`lc1985-contabilidad-${cual}.xlsx`:`Factura ${cual}.pdf`});
  document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
}
document.addEventListener('click',async e=>{
  const b=e.target.closest('button[data-bajar]');if(!b)return;
  b.disabled=true;
  try{await bajar(b);}catch(err){err instanceof Entrar?portada():alert(err.message);}
  finally{b.disabled=false;}
});

// ---- Portada: sin emparejar, o falta entrar ----
function portada(aviso){
  let box=$('remota-portada');
  if(!box){box=document.createElement('div');box.id='remota-portada';document.body.append(box);}
  box.innerHTML=!aparato()
    ?`<div class="card" id="remota-sin-emparejar"><h1>Gestión del bar</h1><p>Este aparato no está emparejado.</p>
      <p class="note">En el TPV: logo → Configuración → Emparejar. En un móvil, escanea el QR con la cámara. En un ordenador, escribe aquí el código:</p>
      <form id="remota-codigo"><input aria-label="Código del TPV" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="20" placeholder="XXXX-XXXX-XXXX"> <button type="submit">Emparejar</button></form>
      ${aviso?`<p class="alert">${esc(aviso)}</p>`:''}</div>`
    :`<div class="card"><h1>Gestión del bar</h1>${aviso?`<p class="alert">${esc(aviso)}</p>`:''}
      <p>Entra con la cuenta de Microsoft 365 del bar.</p><p><button type="button" id="remota-entrar">Entrar con Microsoft</button></p>
      <p class="note"><button type="button" class="link" id="remota-olvidar">Olvidar este aparato</button></p></div>`;
  const form=$('remota-codigo');
  if(form)form.onsubmit=async e=>{
    e.preventDefault();
    const codigo=limpio(form.querySelector('input').value);
    if(codigo.length!==12)return portada('El código tiene 12 letras y números, como K7PM-4XQD-9TRB.');
    S.setItem('lc.codigo',codigo);
    try{if(!token())return await entrar();await canjear();location.reload();}
    catch(err){if(err instanceof Entrar)return entrar().catch(x=>portada(x.message));portada(err.message);}
  };
  const go=$('remota-entrar');if(go)go.onclick=()=>entrar().catch(e=>portada(e.message));
  const off=$('remota-olvidar');
  if(off)off.onclick=async()=>{if(confirm('¿Olvidar este aparato? Para volver a entrar habrá que emparejarlo en el TPV.')){
    S.removeItem('lc.token');await olvidar();portada();}};
}

// ---- Carta: cambiar precio, retirar, reactivar y dar de alta; los cambios muestran su estado ----
const euros=c=>(c/100).toFixed(2).replace('.',',');
function centimos(texto){
  const t=String(texto).trim();
  if(!/^\d{1,6}([.,]\d{1,2})?$/.test(t))return null;
  const [e,c='']=t.replace(',','.').split('.');return Number(e)*100+Number(c.padEnd(2,'0'));
}
const nombre=t=>t.replace(/ \(Formato Unico\)$/,'').toLowerCase().replace(/^./,c=>c.toUpperCase());
const enviados=()=>{try{return JSON.parse(L.getItem('lc.enviados'))||[];}catch{return [];}};
// Por enviar: cambios preparados en este aparato (también con el TPV apagado); se envían juntos, hasta 20.
const borrador=()=>{try{return JSON.parse(L.getItem('lc.borrador'))||[];}catch{return [];}};
function preparar(clave,cambio,texto){
  const items=borrador().filter(x=>x.clave!==clave);  // el mismo artículo otra vez sustituye al anterior
  if(items.length>=20)throw fallo(409,'Como mucho 20 cambios por envío. Envía estos y sigue después.');
  L.setItem('lc.borrador',JSON.stringify([...items,{clave,cambio,texto}]));pintarBorrador();
}
function pintarBorrador(){
  const list=$('remota-borrador');if(!list)return;
  const items=borrador();
  list.innerHTML=items.map(x=>`<li>${esc(x.texto)} <button type="button" class="quitar" data-quitar="${esc(x.clave)}">Quitar</button></li>`).join('');
  $('remota-vacio').hidden=!!items.length;
  $('remota-enviar').hidden=!items.length;$('remota-enviar').textContent=`Enviar al TPV (${items.length})`;
}
async function enviarBorrador(){
  const items=borrador();if(!items.length)return;
  await enviar(items.map(x=>x.cambio),items.map(x=>x.texto).join(' · '));
  L.removeItem('lc.borrador');pintarBorrador();
  await estados();
}
let carta=null,espera=null,vista='inicio';

function guardarEnviados(items){  // mezcla con lo guardado: otra pestaña o un envío a la vez no se pierden
  const byId=new Map(enviados().map(x=>[x.id,x]));
  for(const x of items)byId.set(x.id,{...byId.get(x.id),...x});
  L.setItem('lc.enviados',JSON.stringify([...byId.values()].sort((a,b)=>b.creado.localeCompare(a.creado)).slice(0,30)));
}
async function enviar(cambios,texto){
  if(enviados().some(x=>!x.estado&&lista(x)==='carta'))
    throw fallo(409,'Espera a que el TPV conteste el cambio anterior (abajo sale como «Enviado»). Si el TPV está apagado, lo hará al encenderse.');
  await mandar(cambios,carta.revision_catalogo,{texto});
}
async function mandar(cambios,revision,datos){
  const d=aparato();
  const id='g-'+Date.now().toString(36)+'-'+hex(crypto.getRandomValues(new Uint8Array(6)));
  const body={id,dispositivo:d.dispositivo,creado:new Date().toISOString(),revision_catalogo:revision,cambios};
  body.firma=await firmar(body);
  await graph('PUT',`cambios/${id}.json`,JSON.stringify(body));
  guardarEnviados([{id,...datos,creado:body.creado}]);
}
const lista=x=>x.factura?'tickets':x.cliente?'clientes':'carta';  // en qué pantalla se ve cada envío
const LISTAS={carta:'remota-cambios',clientes:'remota-clientes',tickets:'remota-facturas'};
const fila=x=>{
  if(!x.estado)return `<li class="enviado"><span class="state open">Enviado</span> ${esc(x.texto)} <small class="note">esperando al TPV</small></li>`;
  const hora=x.hora?new Date(x.hora).toLocaleString('es-ES',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'';
  return x.estado==='aplicado'?`<li class="aplicado"><span class="state ok">Aplicado</span> ${esc(x.texto)} <small class="note">${esc([x.motivo,hora].filter(Boolean).join(' · '))}</small></li>`
    :`<li class="rechazado"><span class="state bad">Rechazado</span> ${esc(x.texto)} <small class="note">${esc(x.motivo||'')}</small></li>`;
};
async function estados(){
  clearTimeout(espera);
  const v=vista,list=$(LISTAS[v]);if(!list)return;
  const items=enviados().filter(x=>lista(x)===v);let pendiente=false,revision=0,aplicado=false;
  const pintar=()=>{list.innerHTML=items.filter((x,i)=>v==='carta'||i<5||!x.estado).map(fila).join('')||(v!=='carta'?'':'<li class="note">Aún no has enviado cambios desde este aparato.</li>');};
  pintar();
  await Promise.all(items.filter(x=>!x.estado).map(async x=>{  // lo ya contestado no se vuelve a pedir
    let e=null;try{e=await leer(`estado/${x.id}.json`);}catch(err){if(err instanceof Entrar)throw err;}
    if(!e||e.id!==x.id){pendiente=true;return;}
    Object.assign(x,{estado:e.estado,motivo:e.motivo||'',hora:e.hora||''});
    if(e.estado==='aplicado'){aplicado=true;revision=Math.max(revision,e.revision_catalogo||0);}
  }));
  guardarEnviados(items);
  pintar();
  if(vista!==v)return;
  if(v==='tickets'&&aplicado)window.report();
  if(v==='clientes'&&aplicado){await window.recargarClientes();if(!pendiente)$('clout').textContent='';}
  if(v==='carta'&&revision>carta.revision_catalogo){  // recarga solo cuando la carta publicada ya es la nueva
    const nueva=await leer('datos/carta.json').catch(()=>null);
    if(nueva&&nueva.revision_catalogo>=revision&&vista==='carta')return mostrarCarta(nueva);
    pendiente=true;
  }
  if(pendiente&&vista===v)espera=setTimeout(()=>estados().catch(e=>{
    if(e instanceof Entrar)portada();else{const aviso=$(v==='clientes'?'clout':'carta-aviso');if(aviso)aviso.textContent=e.message;}}),(cfg.intervalo||30)*1000);
}
async function mostrarCarta(ya){
  const box=$('v-carta');
  if(!ya)box.innerHTML='<p class="note">Cargando la carta…</p>';
  let c;
  try{c=ya||await leer('datos/carta.json');}
  catch(e){if(e instanceof Entrar)return portada();box.innerHTML=`<p class="alert">${esc(e.message)}</p>`;return;}
  if(!c){box.innerHTML='<p class="alert">El TPV aún no ha publicado la carta.</p>';return;}
  if(c.revision_catalogo<(+L.getItem('lc.revision')||0)){
    box.innerHTML='<p class="alert">La carta que hay en SharePoint es más antigua que la que ya viste en este aparato, así que no se muestra. Avisa a quien lleve el Microsoft 365 del bar.</p>';return;}
  L.setItem('lc.revision',String(c.revision_catalogo));carta=c;
  const prods=Object.entries(carta.productos).sort((a,b)=>a[1].nombre.localeCompare(b[1].nombre,'es'));
  box.innerHTML=`<header><div><h1>Carta</h1><p class="sub">Versión ${esc(carta.revision_catalogo)}. Los cambios se aplican en cuanto el TPV esté encendido y con internet; lo ya pedido conserva su precio.</p></div></header>
  <section><h2>Por enviar</h2><p class="note" id="remota-vacio">Prepara los cambios abajo (precio, retirar o artículo nuevo) y envíalos todos juntos.</p>
    <ul id="remota-borrador" class="remota-lista"></ul>
    <p><button type="button" id="remota-enviar" hidden>Enviar al TPV</button></p>
    <p class="note">El TPV los aplica todos juntos: si alguno no vale, no aplica ninguno y te dice por qué.</p></section>
  <section><h2>Cambios enviados</h2><ul id="remota-cambios" class="remota-lista"></ul></section>
  <section><h2>Añadir artículo</h2><form id="alta" class="remota-alta">
    <label>Nombre y formato <input id="alta-nombre" placeholder="CAFÉ (Taza)" autocomplete="off" required maxlength="80"></label>
    <label class="familia">Familia <select id="alta-familia"><option value="">Elige una familia</option>${carta.familias.map(f=>`<option>${esc(f)}</option>`).join('')}</select></label>
    ${TARIFAS.map(([k,t])=>`<label>${t} € <input id="alta-${k}" inputmode="decimal" placeholder="0,00" size="6"></label>`).join('')}
    <label class="check"><input type="checkbox" id="alta-cocina"> Va a cocina</label>
    <button type="submit" id="alta-enviar">Preparar alta</button><p id="alta-aviso" class="note" role="status"></p></form></section>
  <section><h2>Artículos</h2><p class="note"><input class="searchbox" id="cq" placeholder="Buscar artículo" aria-label="Buscar artículo"> Precios en euros, IVA incluido.</p>
    <div class="scroll"><table class="remota-carta"><thead><tr><th>Artículo</th>${TARIFAS.map(([,t])=>`<th>${t}</th>`).join('')}<th></th></tr></thead>
    <tbody>${prods.map(([id,p])=>`<tr data-producto="${esc(id)}"${p.activo?'':' class="retirado"'}><td>${esc(nombre(p.nombre))}${p.activo?'':' <span class="state">Retirado</span>'}</td>
      ${TARIFAS.map(([k,t])=>`<td><input data-tarifa="${k}" inputmode="decimal" size="6" aria-label="${t}" value="${euros(p.precios[k])}"${p.activo?'':' disabled'}></td>`).join('')}
      <td class="acciones">${p.activo?'<button type="button" data-accion="precio">Preparar</button> <button type="button" data-accion="retirar">Retirar</button>'
        :'<button type="button" data-accion="reactivar">Reactivar</button>'}</td></tr>`).join('')}</tbody></table></div><p id="carta-aviso" class="note" role="status"></p></section>`;
  $('cq').oninput=()=>{const f=$('cq').value.toLowerCase();
    for(const r of box.querySelectorAll('tbody tr'))r.hidden=!!f&&!r.textContent.toLowerCase().includes(f);};
  const aviso=(id,t)=>{$(id).textContent=t;};
  box.querySelector('tbody').onclick=async e=>{
    const b=e.target.closest('button[data-accion]');if(!b)return;
    const row=b.closest('tr'),id=row.dataset.producto,p=carta.productos[id],accion=b.dataset.accion;
    let cambio,texto;
    if(accion==='precio'){
      const precios={};
      for(const [k,t] of TARIFAS){const c=centimos(row.querySelector(`[data-tarifa="${k}"]`).value);
        if(c===null)return aviso('carta-aviso',`Revisa el precio ${t.toLowerCase()} de ${nombre(p.nombre)}: escríbelo como 2,50.`);
        if(c!==p.precios[k])precios[k]=c;}
      if(!Object.keys(precios).length)return aviso('carta-aviso','No has cambiado ningún precio.');
      cambio={tipo:'precio',producto:id,precios};
      texto=`${nombre(p.nombre)}: `+Object.entries(precios).map(([k,c])=>`${TARIFAS.find(x=>x[0]===k)[1].toLowerCase()} ${euros(c)} €`).join(', ');
    }else{
      if(accion==='retirar'&&!confirm(`¿Retirar ${nombre(p.nombre)} de la carta? No se borra: se podrá reactivar.`))return;
      cambio={tipo:accion,producto:id};texto=`${accion==='retirar'?'Retirar':'Reactivar'} ${nombre(p.nombre)}`;
    }
    try{preparar(id,cambio,texto);aviso('carta-aviso','Preparado. Pulsa «Enviar al TPV» cuando termines.');}
    catch(err){aviso('carta-aviso',err.message);}
  };
  $('remota-borrador').onclick=e=>{const b=e.target.closest('button[data-quitar]');if(!b)return;
    L.setItem('lc.borrador',JSON.stringify(borrador().filter(x=>x.clave!==b.dataset.quitar)));pintarBorrador();};
  $('remota-enviar').onclick=async()=>{
    $('remota-enviar').disabled=true;
    try{await enviarBorrador();aviso('carta-aviso','Enviado.');}
    catch(err){err instanceof Entrar?portada():aviso('carta-aviso',err.message);}
    finally{$('remota-enviar').disabled=false;}
  };
  $('alta').onsubmit=async e=>{
    e.preventDefault();
    const n=$('alta-nombre').value.trim(),precios={};
    if(!/^.+ \(.+\)$/.test(n))return aviso('alta-aviso','Escribe el nombre como «Artículo (Formato)», por ejemplo «CAFÉ (Taza)».');
    for(const [k,t] of TARIFAS){const c=centimos($('alta-'+k).value||'0');
      if(c===null)return aviso('alta-aviso',`Revisa el precio ${t.toLowerCase()}: escríbelo como 2,50.`);precios[k]=c;}
    if(!Object.values(precios).some(Boolean))return aviso('alta-aviso','Pon precio al menos en una tarifa.');
    if(!$('alta-familia').value)return aviso('alta-aviso','Elige la familia del artículo.');
    try{preparar('alta:'+n.toLowerCase(),{tipo:'alta',nombre:n,familia:$('alta-familia').value,precios,cocina:$('alta-cocina').checked},'Alta de '+nombre(n));
      e.target.reset();aviso('alta-aviso','Preparado. Pulsa «Enviar al TPV» cuando termines.');}
    catch(err){aviso('alta-aviso',err.message);}
  };
  pintarBorrador();
  await estados().catch(e=>{if(e instanceof Entrar)portada();});
}

function vistaRemota(v){
  vista=v;$('v-carta').hidden=v!=='carta';
  if(v==='carta'){$('v-informe').hidden=true;mostrarCarta();}else clearTimeout(espera);
  $('remota-facturas').hidden=v!=='tickets';
  if(v==='clientes'||v==='tickets')estados().catch(e=>{if(e instanceof Entrar)portada();});
}
async function sello(){  // a qué hora publicó el TPV lo que se ve (en el móvil el pie del menú no se ve)
  try{const a=await leer('datos/actualizado.json');
    if(!a)throw fallo(425,'');
    S.removeItem('lc.esperas');
    const hora=x=>new Date(x).toLocaleString('es-ES',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}),visto=L.getItem('lc.sello');
    const viejo=visto&&new Date(a.hora)<new Date(visto);  // firmado, pero alguien ha vuelto a poner uno anterior
    if(!viejo)L.setItem('lc.sello',a.hora);
    const t='Datos del TPV de las '+hora(a.hora)+'.'+(viejo?` Son más antiguos que los que ya viste (${hora(visto)}): no te fíes de ellos.`:'');
    document.querySelector('.rail .foot').textContent=t;
    let p=$('remota-sello');
    if(!p){p=Object.assign(document.createElement('p'),{id:'remota-sello',className:'note'});$('alert').before(p);}
    p.textContent=t;p.className=viejo?'alert':'note';}
  catch(e){  // recién emparejado: el TPV tarda hasta un minuto en firmar para este aparato; se vuelve a mirar solo
    const n=Number(S.getItem('lc.esperas')||0);
    if(e.status===425&&n<12){S.setItem('lc.esperas',n+1);setTimeout(()=>{if(vista!=='carta')location.reload();},(cfg.intervalo||15)*1000);}}
}

const css=document.createElement('style');
css.textContent=`#remota-portada{position:fixed;inset:0;background:var(--paper);display:grid;place-items:center;z-index:50;padding:16px}
#remota-portada .card{max-width:420px;background:#fff;border:1px solid var(--hair);border-radius:8px;padding:24px}
#remota-portada button,#v-carta button{font:inherit;border:1px solid var(--wine);background:var(--wine);color:#fff;border-radius:6px;padding:8px 14px;cursor:pointer;min-height:40px}
#remota-portada button.link{background:none;border:0;color:var(--soft);text-decoration:underline;padding:0;min-height:0}
#remota-codigo{display:flex;flex-wrap:wrap;gap:8px}#remota-codigo input{font:700 18px ui-monospace,Consolas,monospace;padding:8px 10px;width:13em;max-width:100%;border:1px solid var(--hair);border-radius:6px;text-transform:uppercase}
#v-carta button[data-accion="retirar"],#v-carta button.quitar{background:#fff;color:var(--wine)}
#v-carta button.quitar{min-height:32px;padding:4px 10px;margin-left:6px}
#v-carta input,#v-carta select{font:inherit;border:1px solid var(--hair);border-radius:6px;padding:6px 8px;max-width:100%}
.remota-alta{display:flex;flex-wrap:wrap;gap:10px 14px;align-items:end}.remota-alta label{display:grid;gap:4px;font-size:14px;min-width:0}
.remota-alta label.familia{flex:1 1 220px;max-width:360px}.remota-alta select{width:100%}
#remota-sello{margin:6px 0 0}
.remota-alta label.check{display:flex;align-items:center;gap:6px}.remota-alta p{flex-basis:100%;margin:0}
.remota-lista{list-style:none;padding:0;margin:0;display:grid;gap:6px}
#remota-clientes,#remota-facturas:not([hidden]){margin-top:12px}
#v-clientes button{font:inherit;border:1px solid var(--wine);background:#fff;color:var(--wine);border-radius:6px;padding:8px 14px;min-height:40px;cursor:pointer}
#v-clientes button[type="submit"]{background:var(--wine);color:#fff}#cllist td button{margin:2px 0}button.bajar{font:inherit;font-size:13px;border:1px solid var(--wine);background:#fff;color:var(--wine);border-radius:6px;padding:4px 10px;cursor:pointer}
button[data-bajar]:disabled{opacity:.5}
.remota-carta td.acciones{white-space:nowrap}.remota-carta tr.retirado td{color:var(--soft)}
#v-carta .scroll{overflow-x:auto;max-width:100%}`;
document.head.append(css);

// ---- Arranque: emparejar si viene del QR, volver de Microsoft, y abrir la Gestión ----
const nunca=()=>new Promise(()=>{});
const listo=(async()=>{
  try{
    await configurar();
    await emparejar();
    if(!aparato()&&S.getItem('lc.codigo')){  // vuelve de Microsoft con el código ya escrito
      await vuelta();
      if(token())await canjear();
    }
    if(!aparato()){history.replaceState(null,'',location.pathname);portada();return nunca();}
    await vuelta();
    if(!token()){portada();return nunca();}
    sello();
  }catch(e){portada(e.message);return nunca();}
})();

window.remota={listo,vista:vistaRemota,firmar,enviar:async(c,t)=>{await enviar(c,t);await estados();}};
})();
