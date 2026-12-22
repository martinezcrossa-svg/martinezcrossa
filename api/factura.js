import https from 'https';
import { constants } from 'crypto';

function fixPem(pem) {
  return pem.replace(/\\n/g, '\n').trim();
}

// Conexión con ARCA.
// Estricto (ARCA_TLS_ESTRICTO=1): verifica que el servidor sea ARCA de verdad y solo baja
// el nivel de seguridad lo mínimo (SECLEVEL=1) porque ARCA usa claves viejas.
// Si no está en 1, se conecta como siempre (sin verificar), para no cortar la facturación.
function tlsOpts(modo) {
  const estricto = modo ? modo === 'estricto' : process.env.ARCA_TLS_ESTRICTO === '1';
  if (estricto) {
    return { rejectUnauthorized: true, secureOptions: constants.SSL_OP_LEGACY_SERVER_CONNECT, ciphers: 'DEFAULT:@SECLEVEL=1' };
  }
  return {
    rejectUnauthorized: false,
    secureOptions: constants.SSL_OP_LEGACY_SERVER_CONNECT | constants.SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION,
    ciphers: 'DEFAULT:@SECLEVEL=0'
  };
}

// Prueba de conexión (sin permiso de ARCA): pide el WSDL de un servicio
function probarHost(url, modo) {
  return new Promise(resolve => {
    const u = new URL(url);
    const req = https.request({ hostname: u.hostname, path: u.pathname + u.search, method: 'GET', ...tlsOpts(modo) }, res => {
      res.resume(); res.on('end', () => resolve({ ok: res.statusCode < 500, status: res.statusCode }));
    });
    req.on('error', e => resolve({ ok: false, error: e.code || e.message }));
    req.setTimeout(15000, () => { req.destroy(); resolve({ ok: false, error: 'Timeout' }); });
    req.end();
  });
}

function soapReq(url, action, body) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const opts = {
      hostname: u.hostname, path: u.pathname, method: 'POST',
      ...tlsOpts(),
      headers: {
        'Content-Type': 'text/xml; charset=UTF-8',
        'SOAPAction': action,
        'Content-Length': Buffer.byteLength(body, 'utf8')
      }
    };
    const req = https.request(opts, res => {
      let d = '';
      res.on('data', c => d += c);
      res.on('end', () => resolve(d));
    });
    req.on('error', reject);
    req.setTimeout(20000, () => { req.destroy(); reject(new Error('Timeout')); });
    req.write(body, 'utf8');
    req.end();
  });
}

// Permiso de ARCA (ticket de acceso): dura unas 12 horas. ARCA puede rechazar pedir otro
// mientras el anterior sigue vigente (alreadyAuthenticated), así que se guarda y se reusa.
// Se guarda en la memoria de la función: si Vercel la "duerme", al despertar pide uno nuevo.
const _taCache = {};
async function getTicket(certPem, keyPem, service) {
  const c = _taCache[service];
  if (c && c.vence - Date.now() > 10 * 60 * 1000) return { token: c.token, sign: c.sign };
  const t = await pedirTicket(certPem, keyPem, service);
  _taCache[service] = t;
  return { token: t.token, sign: t.sign };
}

async function pedirTicket(certPem, keyPem, service) {
  const forge = (await import('node-forge')).default;
  const now = new Date();
  const pad = n => String(n).padStart(2,'0');
  const fmt = d => `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}-03:00`;
  const ar = new Date(now.getTime() - 3*60*60*1000);
  const from = fmt(new Date(ar.getTime() - 60000));
  const to = fmt(new Date(ar.getTime() + 36000000));
  const uid = Math.floor(Math.random() * 2000000000);
  const tra = `<?xml version="1.0" encoding="UTF-8"?><loginTicketRequest version="1.0"><header><uniqueId>${uid}</uniqueId><generationTime>${from}</generationTime><expirationTime>${to}</expirationTime></header><service>${service}</service></loginTicketRequest>`;
  const cert = forge.pki.certificateFromPem(certPem);
  const key = forge.pki.privateKeyFromPem(keyPem);
  const p7 = forge.pkcs7.createSignedData();
  p7.content = forge.util.createBuffer(tra, 'utf8');
  p7.addCertificate(cert);
  p7.addSigner({ key, certificate: cert, digestAlgorithm: forge.pki.oids.sha256, authenticatedAttributes: [] });
  p7.sign({ detached: false });
  const der = forge.asn1.toDer(p7.toAsn1()).getBytes();
  const cms = Buffer.from(der, 'binary').toString('base64');
  const soap = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsaa="http://wsaa.view.sua.dvadac.desein.afip.gov"><soapenv:Header/><soapenv:Body><wsaa:loginCms><wsaa:in0>${cms}</wsaa:in0></wsaa:loginCms></soapenv:Body></soapenv:Envelope>`;
  const resp = await soapReq('https://wsaa.afip.gov.ar/ws/services/LoginCms', '"loginCms"', soap);
  // Decode HTML entities in response (ARCA returns escaped XML inside loginCmsReturn)
  const decoded = resp.replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&amp;/g,'&').replace(/&quot;/g,'"');
  const tok = decoded.match(/<token>([\s\S]*?)<\/token>/);
  const sig = decoded.match(/<sign>([\s\S]*?)<\/sign>/);
  if (!tok || !sig) {
    if (/alreadyAuthenticated|ya posee un TA/i.test(decoded)) {
      throw new Error('ARCA dice que ya hay un permiso vigente que el sistema no tiene guardado (pasa si Vercel reinició la función). Se libera solo en unas horas; si urge, emití desde la web de ARCA.');
    }
    throw new Error('WSAA error: ' + resp.substring(0,400));
  }
  const ex = decoded.match(/<expirationTime>([\s\S]*?)<\/expirationTime>/);
  const vence = ex ? Date.parse(ex[1].trim()) : NaN;
  return { token: tok[1].trim(), sign: sig[1].trim(), vence: isNaN(vence) ? Date.now() + 11 * 3600 * 1000 : vence };
}

async function getUltimoNro(auth, cuit, ptoVta, tipo) {
  const soap = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/"><soapenv:Body><ar:FECompUltimoAutorizado><ar:Auth><ar:Token>${auth.token}</ar:Token><ar:Sign>${auth.sign}</ar:Sign><ar:Cuit>${cuit}</ar:Cuit></ar:Auth><ar:PtoVta>${ptoVta}</ar:PtoVta><ar:CbteTipo>${tipo}</ar:CbteTipo></ar:FECompUltimoAutorizado></soapenv:Body></soapenv:Envelope>`;
  const resp = await soapReq('https://servicios1.afip.gov.ar/wsfev1/service.asmx', '"http://ar.gov.afip.dif.FEV1/FECompUltimoAutorizado"', soap);
  const m = resp.match(/<CbteNro>(\d+)<\/CbteNro>/);
  return m ? parseInt(m[1]) : 0;
}

async function solicitarCAE(auth, cuit, f) {
  const soap = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/"><soapenv:Body><ar:FECAESolicitar><ar:Auth><ar:Token>${auth.token}</ar:Token><ar:Sign>${auth.sign}</ar:Sign><ar:Cuit>${cuit}</ar:Cuit></ar:Auth><ar:FeCAEReq><ar:FeCabReq><ar:CantReg>1</ar:CantReg><ar:PtoVta>${f.ptoVta}</ar:PtoVta><ar:CbteTipo>${f.tipo}</ar:CbteTipo></ar:FeCabReq><ar:FeDetReq><ar:FECAEDetRequest><ar:Concepto>1</ar:Concepto><ar:DocTipo>${f.docTipo}</ar:DocTipo><ar:DocNro>${f.docNro}</ar:DocNro><ar:CbteDesde>${f.nro}</ar:CbteDesde><ar:CbteHasta>${f.nro}</ar:CbteHasta><ar:CbteFch>${f.fecha}</ar:CbteFch><ar:ImpTotal>${f.total.toFixed(2)}</ar:ImpTotal><ar:ImpTotConc>0.00</ar:ImpTotConc><ar:ImpNeto>${f.neto.toFixed(2)}</ar:ImpNeto><ar:ImpOpEx>0.00</ar:ImpOpEx><ar:ImpIVA>${f.iva.toFixed(2)}</ar:ImpIVA><ar:ImpTrib>0.00</ar:ImpTrib><ar:MonId>PES</ar:MonId><ar:MonCotiz>1</ar:MonCotiz><ar:Iva><ar:AlicIva><ar:Id>5</ar:Id><ar:BaseImp>${f.neto.toFixed(2)}</ar:BaseImp><ar:Importe>${f.iva.toFixed(2)}</ar:Importe></ar:AlicIva></ar:Iva></ar:FECAEDetRequest></ar:FeDetReq></ar:FeCAEReq></ar:FECAESolicitar></soapenv:Body></soapenv:Envelope>`;
  const resp = await soapReq('https://servicios1.afip.gov.ar/wsfev1/service.asmx', '"http://ar.gov.afip.dif.FEV1/FECAESolicitar"', soap);
  const caeM = resp.match(/<CAE>([\s\S]*?)<\/CAE>/);
  const fchM = resp.match(/<CAEFchVto>([\s\S]*?)<\/CAEFchVto>/);
  const resM = resp.match(/<Resultado>([\s\S]*?)<\/Resultado>/);
  const errM = resp.match(/<Msg>([\s\S]*?)<\/Msg>/g);
  if (caeM && resM && resM[1].trim() === 'A') return { cae: caeM[1].trim(), vencimiento: fchM ? fchM[1].trim() : '' };
  const msgs = errM ? errM.map(m => m.replace(/<\/?Msg>/g,'')).join(' | ') : resp.substring(0,400);
  throw new Error('CAE rechazado: ' + msgs);
}

async function solicitarCAENC(auth, cuit, f) {
  const soap = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:ar="http://ar.gov.afip.dif.FEV1/"><soapenv:Body><ar:FECAESolicitar><ar:Auth><ar:Token>${auth.token}</ar:Token><ar:Sign>${auth.sign}</ar:Sign><ar:Cuit>${cuit}</ar:Cuit></ar:Auth><ar:FeCAEReq><ar:FeCabReq><ar:CantReg>1</ar:CantReg><ar:PtoVta>${f.ptoVta}</ar:PtoVta><ar:CbteTipo>${f.tipo}</ar:CbteTipo></ar:FeCabReq><ar:FeDetReq><ar:FECAEDetRequest><ar:Concepto>1</ar:Concepto><ar:DocTipo>${f.docTipo}</ar:DocTipo><ar:DocNro>${f.docNro}</ar:DocNro><ar:CbteDesde>${f.nro}</ar:CbteDesde><ar:CbteHasta>${f.nro}</ar:CbteHasta><ar:CbteFch>${f.fecha}</ar:CbteFch><ar:ImpTotal>${f.total.toFixed(2)}</ar:ImpTotal><ar:ImpTotConc>0.00</ar:ImpTotConc><ar:ImpNeto>${f.neto.toFixed(2)}</ar:ImpNeto><ar:ImpOpEx>0.00</ar:ImpOpEx><ar:ImpIVA>${f.iva.toFixed(2)}</ar:ImpIVA><ar:ImpTrib>0.00</ar:ImpTrib><ar:MonId>PES</ar:MonId><ar:MonCotiz>1</ar:MonCotiz><ar:Iva><ar:AlicIva><ar:Id>5</ar:Id><ar:BaseImp>${f.neto.toFixed(2)}</ar:BaseImp><ar:Importe>${f.iva.toFixed(2)}</ar:Importe></ar:AlicIva></ar:Iva><ar:CbtesAsoc><ar:CbteAsoc><ar:Tipo>${f.cbteAsocTipo}</ar:Tipo><ar:PtoVta>${f.ptoVta}</ar:PtoVta><ar:Nro>${f.cbteAsocNro}</ar:Nro><ar:Cuit>${cuit}</ar:Cuit><ar:CbteFch>${f.cbteAsocFecha}</ar:CbteFch></ar:CbteAsoc></ar:CbtesAsoc></ar:FECAEDetRequest></ar:FeDetReq></ar:FeCAEReq></ar:FECAESolicitar></soapenv:Body></soapenv:Envelope>`;
  const resp = await soapReq('https://servicios1.afip.gov.ar/wsfev1/service.asmx', '"http://ar.gov.afip.dif.FEV1/FECAESolicitar"', soap);
  const caeM = resp.match(/<CAE>([\s\S]*?)<\/CAE>/);
  const fchM = resp.match(/<CAEFchVto>([\s\S]*?)<\/CAEFchVto>/);
  const resM = resp.match(/<Resultado>([\s\S]*?)<\/Resultado>/);
  const errM = resp.match(/<Msg>([\s\S]*?)<\/Msg>/g);
  if (caeM && resM && resM[1].trim() === 'A') return { cae: caeM[1].trim(), vencimiento: fchM ? fchM[1].trim() : '' };
  const msgs = errM ? errM.map(m => m.replace(/<\/?Msg>/g,'')).join(' | ') : resp.substring(0,400);
  throw new Error('NC rechazada: ' + msgs);
}

async function consultarPadron(cert, key, cuitRepr, cuitConsulta) {
  const auth = await getTicket(cert, key, 'ws_sr_padron_a13');
  const soap = `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:a13="http://a13.soap.ws.server.puc.sr/"><soapenv:Header/><soapenv:Body><a13:getPersona><token>${auth.token}</token><sign>${auth.sign}</sign><cuitRepresentada>${cuitRepr}</cuitRepresentada><idPersona>${cuitConsulta}</idPersona></a13:getPersona></soapenv:Body></soapenv:Envelope>`;
  const resp = await soapReq('https://aws.afip.gov.ar/sr-padron/webservices/personaServiceA13', '"http://a13.soap.ws.server.puc.sr/PersonaServiceA13/getPersonaRequest"', soap);
  const razonMatch = resp.match(/<razonSocial>([\s\S]*?)<\/razonSocial>/);
  const nombreMatch = resp.match(/<nombre>([\s\S]*?)<\/nombre>/);
  const apellidoMatch = resp.match(/<apellido>([\s\S]*?)<\/apellido>/);
  const estadoMatch = resp.match(/<estadoClave>([\s\S]*?)<\/estadoClave>/);
  const tipoMatch = resp.match(/<tipoPersona>([\s\S]*?)<\/tipoPersona>/);
  if (!razonMatch && !nombreMatch) throw new Error('CUIT no encontrado en el padron de ARCA');
  const nombre = razonMatch ? razonMatch[1].trim() : ((apellidoMatch?apellidoMatch[1].trim():'') + ' ' + (nombreMatch?nombreMatch[1].trim():'')).trim();
  // Extract fiscal address
  const domFiscalMatch = resp.match(/<tipoDomicilio>FISCAL<\/tipoDomicilio>[\s\S]*?<direccion>(.*?)<\/direccion>[\s\S]*?<localidad>(.*?)<\/localidad>/);
  const domDir = domFiscalMatch ? domFiscalMatch[1].trim() : '';
  const domLoc = domFiscalMatch ? domFiscalMatch[2].trim() : '';
  const domicilio = domDir ? (domDir + (domLoc ? ', ' + domLoc : '')) : '';
  return {
    razonSocial: nombre,
    tipoPersona: tipoMatch ? tipoMatch[1].trim() : '',
    estadoClave: estadoMatch ? estadoMatch[1].trim() : 'ACTIVO',
    domicilio,
  };
}

// ---------- Seguridad ----------
// Solo atiende a alguien con sesión iniciada en el sistema (login de Supabase)
// y cuyo mail esté en ALLOWED_EMAILS. El sistema manda su sesión en cada pedido.
const SUPA_URL = process.env.SUPABASE_URL || 'https://wakuwhjbtwkmrjyslzgr.supabase.co';
const SUPA_KEY = process.env.SUPABASE_ANON_KEY || 'sb_publishable_deIsBpytobwLx-NuMMl0PA_TrOzYUby';

async function usuarioValido(req) {
  const permitidos = String(process.env.ALLOWED_EMAILS || '').toLowerCase().split(',').map(x => x.trim()).filter(Boolean);
  if (!permitidos.length) return { ok: false, error: 'Falta cargar ALLOWED_EMAILS en Vercel' };
  const h = req.headers['authorization'] || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (!token) return { ok: false, error: 'No autorizado' };
  try {
    const r = await fetch(SUPA_URL + '/auth/v1/user', { headers: { apikey: SUPA_KEY, Authorization: 'Bearer ' + token } });
    if (!r.ok) return { ok: false, error: 'No autorizado' };
    const u = await r.json();
    const mail = String(u && u.email || '').toLowerCase();
    if (!permitidos.includes(mail)) return { ok: false, error: 'No autorizado' };
    return { ok: true, email: mail };
  } catch (e) {
    return { ok: false, error: 'No se pudo verificar la sesión' };
  }
}

function origenPermitido(req) {
  const lista = String(process.env.ALLOWED_ORIGINS || '').split(',').map(x => x.trim().replace(/\/$/, '')).filter(Boolean);
  const origen = req.headers['origin'];
  if (!origen) return true;              // pedido sin origen (mismo sitio en algunos navegadores)
  const host = req.headers['host'];
  if (host && origen === 'https://' + host) return true;   // el propio sistema
  return lista.includes(origen);
}

function vtoCertificado(certPem, forge) {
  try { return forge.pki.certificateFromPem(certPem).validity.notAfter.toISOString().slice(0, 10); } catch (e) { return null; }
}

export default async function handler(req, res) {
  // Ya no se acepta cualquier sitio: solo el propio sistema (o los de ALLOWED_ORIGINS)
  if (!origenPermitido(req)) return res.status(403).json({ error: 'Origen no permitido' });
  const origen = req.headers['origin'];
  if (origen) { res.setHeader('Access-Control-Allow-Origin', origen); res.setHeader('Vary', 'Origin'); }
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(200).end();
  if (req.method !== 'POST') return res.status(405).json({ error: 'Method not allowed' });

  const quien = await usuarioValido(req);
  if (!quien.ok) return res.status(401).json({ error: quien.error });

  const cert = fixPem(process.env.ARCA_CERT || '');
  const key = fixPem(process.env.ARCA_KEY || '');
  const cuit = process.env.ARCA_CUIT;
  const ptoVta = parseInt(process.env.ARCA_PUNTO_VENTA);

  if (!cert || !key) return res.status(500).json({ error: 'Certificados no configurados' });

  try {
    const { accion, factura } = req.body || {};
    if (accion === 'test') {
      const forge = (await import('node-forge')).default;
      const out = { ok: true, cuit, ptoVta, certOk: cert.includes('BEGIN CERTIFICATE'), keyOk: key.includes('BEGIN'), certVence: vtoCertificado(cert, forge), tlsEstricto: process.env.ARCA_TLS_ESTRICTO === '1' };
      if (req.body && req.body.probarTLS) {
        const hosts = { wsaa: 'https://wsaa.afip.gov.ar/ws/services/LoginCms?wsdl', wsfe: 'https://servicios1.afip.gov.ar/wsfev1/service.asmx?WSDL' };
        out.tls = {};
        for (const k of Object.keys(hosts)) out.tls[k] = { estricto: await probarHost(hosts[k], 'estricto'), comoHoy: await probarHost(hosts[k], 'legacy') };
      }
      return res.status(200).json(out);
    }
    if (accion === 'emitirNC') {
      const auth = await getTicket(cert, key, 'wsfe');
      const ultimoNro = await getUltimoNro(auth, cuit, ptoVta, factura.tipoComprobante);
      const nro = ultimoNro + 1;
      const resultado = await solicitarCAENC(auth, cuit, { ptoVta, tipo: factura.tipoComprobante, nro, fecha: factura.fecha, total: factura.total, neto: factura.neto, iva: factura.iva, docTipo: factura.docTipo || 99, docNro: factura.docNro || 0, cbteAsocTipo: factura.cbteAsocTipo, cbteAsocNro: factura.cbteAsocNro, cbteAsocFecha: factura.cbteAsocFecha });
      return res.status(200).json({ ok: true, nroComprobante: nro, ...resultado });
    }
    if (accion === 'emitir') {
      const auth = await getTicket(cert, key, 'wsfe');
      const ultimoNro = await getUltimoNro(auth, cuit, ptoVta, factura.tipoComprobante);
      const nro = ultimoNro + 1;
      const resultado = await solicitarCAE(auth, cuit, { ptoVta, tipo: factura.tipoComprobante, nro, fecha: factura.fecha, total: factura.total, neto: factura.neto, iva: factura.iva, docTipo: factura.docTipo || 99, docNro: factura.docNro || 0 });
      return res.status(200).json({ ok: true, nroComprobante: nro, ...resultado });
    }
    if (accion === 'padron') {
      const cuitConsulta = String(req.body.cuit || '').replace(/[^0-9]/g, '');
      if (!cuitConsulta || cuitConsulta.length < 10) return res.status(400).json({ error: 'CUIT invalido' });
      const resultado = await consultarPadron(cert, key, cuit, cuitConsulta);
      return res.status(200).json({ ok: true, ...resultado });
    }

    return res.status(400).json({ error: 'Accion no reconocida' });
  } catch(e) {
    console.error('Error:', e.message);
    return res.status(500).json({ error: e.message });
  }
}
