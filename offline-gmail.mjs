// PRUEBAS SIMULADAS de Gmail API (OAuth) y de la IA de plantillas: "Google" y "OpenAI" son falsos y el almacenamiento está en memoria.
// Verifican la lógica propia (autorización, cifrado, MIME, estados, seguridad). NO prueban a Google real: para eso, `npm run test:live-gmail`.
import assert from 'node:assert/strict';
Object.assign(process.env, { JB_STORE: 'memory', APP_TOKEN: 'tok-prueba', APP_URL: 'https://jb.example.com', GOOGLE_CLIENT_ID: 'cid-prueba.apps.googleusercontent.com', GOOGLE_CLIENT_SECRET: 'GOCSPX-SECRETO-FALSO', OPENAI_API_KEY: 'sk-proj-FALSA-PRUEBAS' });
delete process.env.EMAIL_PROVIDER; delete process.env.GMAIL_SENDER;
const { useStore, memStore, store } = await import('../netlify/lib/store.mjs');
const G = await import('../netlify/lib/gmail.mjs'), E = await import('../netlify/lib/email.mjs'), A = await import('../netlify/lib/automations.mjs'), Dt = await import('../netlify/lib/data.mjs');
const web = (await import('../netlify/lib/web.mjs')).default, ai = await import('../netlify/lib/openai.mjs'), svc = await import('../netlify/lib/service.mjs');
const fresh = () => useStore(memStore());
const resp = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
const mkFetch = fn => { const calls = []; const f = async (u, o = {}) => { calls.push({ u: String(u), o, body: typeof o.body === 'string' && o.body.startsWith('{') ? JSON.parse(o.body) : o.body }); return fn ? fn(calls.length, String(u), o) : resp(200, {}); }; f.calls = calls; return f; };
const idToken = email => 'x.' + Buffer.from(JSON.stringify({ email, email_verified: true })).toString('base64url') + '.y';
const TOK = (o = {}) => ({ access_token: 'ya29.ACCESO', expires_in: 3600, refresh_token: '1//REFRESCO-SECRETO', scope: 'openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/gmail.send', id_token: idToken('jseguros230@gmail.com'), ...o });
const qs = o => new URLSearchParams({ state: G.makeState(), code: 'codigo-1', ...o });
const autorizar = async () => { const f = mkFetch(() => resp(200, TOK())); const r = await G.callback(qs(), f); assert.equal(r.ok, true); return f; };
const decode = raw => { const m = Buffer.from(raw, 'base64url').toString('utf8'), [head, ...rest] = m.split('\r\n\r\n'), hd = {}; head.split('\r\n').forEach(l => { const i = l.indexOf(': '); hd[l.slice(0, i).toLowerCase()] = l.slice(i + 2); });
  const bd = /boundary="([^"]+)"/.exec(hd['content-type'])[1], parts = rest.join('\r\n\r\n').split('--' + bd).slice(1, -1).map(p => { const [ph, pb] = p.replace(/^\r\n/, '').split('\r\n\r\n'); return { type: /Content-Type: ([^;]+)/.exec(ph)[1], body: Buffer.from(pb.replace(/\s+/g, ''), 'base64').toString('utf8') }; }); return { hd, parts, m }; };
const decW = s => s.replace(/=\?UTF-8\?B\?([^?]+)\?=/g, (_, b) => Buffer.from(b, 'base64').toString('utf8'));
const MAIL = { to: 'ana@x.mx', subject: 'Recordatorio de tu renovación', html: '<p>Hola Ana ñ é</p>', text: 'Hola Ana ñ é', tipo: 'manual', categoria: 'manual', idemKey: 'k' + Math.random() };
let ok = 0, bad = 0;
const t = async (name, fn) => { fresh(); G.desconectar; try { await fn(); ok++; console.log('  ✔', name); } catch (e) { bad++; console.log('  ✘', name, '\n     ', e.message.split('\n')[0]); } };
console.log('PRUEBAS SIMULADAS de Gmail API y plantillas con IA (Google y OpenAI falsos). No prueban a Google ni a OpenAI reales.\n');

console.log('Autorización (OAuth)');
await t('Por defecto el proveedor es Gmail y el remitente es jseguros230@gmail.com; avisa por nombre lo que falta', () => {
  let st = E.emailStatus(); assert.equal(st.proveedor, 'gmail'); assert.equal(st.from, 'jseguros230@gmail.com'); assert.equal(st.configurado, true);
  const k = process.env.GOOGLE_CLIENT_SECRET; delete process.env.GOOGLE_CLIENT_SECRET; st = E.emailStatus(); process.env.GOOGLE_CLIENT_SECRET = k; assert.deepEqual(st.faltan, ['GOOGLE_CLIENT_SECRET']); assert.equal(st.configurado, false);
});
await t('URL de Google: permiso mínimo (envío + identidad), acceso offline, URI de regreso correcto y state firmado', () => {
  const u = new URL(G.authUrl()), q = u.searchParams; assert.equal(u.origin + u.pathname, 'https://accounts.google.com/o/oauth2/v2/auth'); assert.equal(q.get('client_id'), 'cid-prueba.apps.googleusercontent.com'); assert.equal(q.get('redirect_uri'), 'https://jb.example.com/api/email/gmail/callback');
  assert.equal(q.get('scope'), 'openid email https://www.googleapis.com/auth/gmail.send'); assert.equal(q.get('access_type'), 'offline'); assert.equal(q.get('login_hint'), 'jseguros230@gmail.com'); assert.ok(G.verifyState(q.get('state'))); assert.ok(!u.href.includes('SECRETO'));
  assert.ok(!/readonly|modify|compose|mail\.google\.com/.test(q.get('scope')), 'sin permisos de lectura ni de modificación');
  delete process.env.APP_URL; assert.throws(() => G.authUrl(), e => e.kind === 'no_configurado' && /APP_URL/.test(e.message)); process.env.APP_URL = 'https://jb.example.com';
});
await t('El state caduca a los 10 minutos y no se puede alterar', () => { const s = G.makeState(1000); assert.ok(G.verifyState(s, 1000 + 599000)); assert.equal(G.verifyState(s, 1000 + 601000), false); assert.equal(G.verifyState(s.slice(0, -2) + 'xx'), false); assert.equal(G.verifyState('a.b.c'), false); });
await t('Autorizar con la cuenta correcta: guarda el permiso CIFRADO (no se ve en el almacenamiento) y envía el código con el secreto solo al servidor de Google', async () => {
  const f = mkFetch(() => resp(200, TOK())); const r = await G.callback(qs(), f); assert.deepEqual(r, { ok: true, email: 'jseguros230@gmail.com' });
  const q = f.calls[0]; assert.equal(q.u, 'https://oauth2.googleapis.com/token'); const b = new URLSearchParams(q.o.body.toString()); assert.equal(b.get('grant_type'), 'authorization_code'); assert.equal(b.get('redirect_uri'), 'https://jb.example.com/api/email/gmail/callback'); assert.equal(b.get('client_secret'), 'GOCSPX-SECRETO-FALSO');
  const raw = JSON.stringify(await store().getJSON('email/gmail/tokens')); assert.ok(!raw.includes('REFRESCO') && !raw.includes('gmail.send') && !raw.includes('jseguros230')); assert.equal(await G.autorizado(), true); assert.ok(!JSON.stringify(r).includes('REFRESCO'));
});
await t('Si cambia APP_TOKEN, el permiso guardado deja de ser legible y se pide reautorizar (no se usa a ciegas)', async () => { await autorizar(); process.env.APP_TOKEN = 'otro'; const a = await G.autorizado(); process.env.APP_TOKEN = 'tok-prueba'; assert.equal(a, false); assert.equal(await G.autorizado(), true); });
await t('Rechaza (y no guarda nada): cuenta distinta, sin permiso de envío, sin permiso permanente, state vencido, acceso denegado y error de Google', async () => {
  const casos = [[TOK({ id_token: idToken('otra@gmail.com') }), /otra@gmail\.com.*jseguros230@gmail\.com/], [TOK({ scope: 'openid email' }), /permiso de envío/], [TOK({ refresh_token: undefined }), /permiso permanente/]];
  for (const [tk, rx] of casos) { const r = await G.callback(qs(), mkFetch(() => resp(200, tk))); assert.equal(r.ok, false); assert.match(r.mensaje, rx); assert.equal(await G.autorizado(), false); }
  assert.match((await G.callback(qs({ state: 'x.y.z' }), mkFetch())).mensaje, /venció|no es válido/); assert.match((await G.callback(new URLSearchParams({ error: 'access_denied' }), mkFetch())).mensaje, /No concediste/);
  const g = await G.callback(qs(), mkFetch(() => resp(400, { error: 'redirect_uri_mismatch' }))); assert.match(g.mensaje, /redirect_uri_mismatch.*https:\/\/jb\.example\.com\/api\/email\/gmail\/callback/); assert.ok(!JSON.stringify(g).includes('SECRETO'));
});
await t('Desconectar: revoca el permiso en Google y borra lo guardado', async () => { await autorizar(); const f = mkFetch(); await G.desconectar(f); assert.match(f.calls[0].u, /oauth2\.googleapis\.com\/revoke\?token=/); assert.equal(await G.autorizado(), false); });

console.log('\nEnvío');
await t('El mensaje MIME es válido: remitente, destinatario, asunto con acentos, texto y HTML en UTF-8, responder-a y baja en un clic', () => {
  const m = G.construirMime({ from: 'jseguros230@gmail.com', fromName: 'JB SEGUROS Ñandú', to: 'ana@x.mx', subject: 'Renovación: ¡tu póliza vence pronto! ñ', text: 'Texto con ñ', html: '<p>HTML con ñ é</p>', replyTo: 'asesor@x.mx', unsubUrl: 'https://jb.example.com/api/unsub?t=abc' });
  const d = decode(Buffer.from(m).toString('base64url')); assert.equal(decW(d.hd.from), 'JB SEGUROS Ñandú <jseguros230@gmail.com>'); assert.equal(d.hd.to, '<ana@x.mx>'); assert.equal(decW(d.hd.subject), 'Renovación: ¡tu póliza vence pronto! ñ'); assert.equal(d.hd['reply-to'], '<asesor@x.mx>');
  assert.match(d.hd['list-unsubscribe'], /api\/unsub/); assert.equal(d.hd['list-unsubscribe-post'], 'List-Unsubscribe=One-Click'); assert.deepEqual(d.parts.map(p => p.type), ['text/plain', 'text/html']); assert.equal(d.parts[0].body, 'Texto con ñ'); assert.equal(d.parts[1].body, '<p>HTML con ñ é</p>');
  assert.ok(!/\r\n[^\r\n]{200,}/.test(m.split('\r\n\r\n')[1]), 'cuerpos en base64 con líneas cortas'); assert.ok(!/Bcc:/i.test(m));
});
await t('Enviar: renueva el permiso una sola vez (queda en caché), usa el token de acceso y manda el mensaje en base64url', async () => {
  await autorizar(); const f = mkFetch((n, u) => u.includes('oauth2') ? resp(200, { access_token: 'ya29.NUEVO', expires_in: 3600 }) : resp(200, { id: 'msg_1', threadId: 'th_1' }));
  const a = await G.enviar({ to: 'ana@x.mx', subject: 'S', text: 't', html: '<p>h</p>', fromName: 'JB SEGUROS' }, f), b = await G.enviar({ to: 'beto@x.mx', subject: 'S2', text: 't', html: '<p>h</p>', fromName: 'JB SEGUROS' }, f);
  assert.deepEqual([a.status, a.id, b.id], [200, 'msg_1', 'msg_1']); assert.equal(f.calls.filter(c => c.u.includes('oauth2')).length, 1, 'un solo refresh'); const s = f.calls.find(c => c.u.includes('/messages/send'));
  assert.equal(s.o.headers.Authorization, 'Bearer ya29.NUEVO'); assert.equal(decode(s.body.raw).hd.from, '"JB SEGUROS" <jseguros230@gmail.com>');
  const r = new URLSearchParams(f.calls[0].o.body.toString()); assert.equal(r.get('grant_type'), 'refresh_token'); assert.equal(r.get('refresh_token'), '1//REFRESCO-SECRETO');
});
await t('Sin autorizar NO se envía ni se registra nada, y lo dice', async () => {
  const f = mkFetch(); const r = await E.sendEmail({ ...MAIL }, { fetch: f }); assert.equal(r.estado, 'no_autorizado'); assert.match(r.error, /autorizar la cuenta de Gmail.*jseguros230@gmail\.com/); assert.equal(f.calls.length, 0); assert.equal((await E.logList({ desde: '2000-01-01', hasta: new Date().toISOString().slice(0, 10) })).length, 0);
  assert.deepEqual(await E.listo(), { ok: false, motivo: r.error });
});
await t('Con Gmail: «aceptado» (id del mensaje) queda en el historial; los fallos se clasifican sin repetir lo incierto', async () => {
  await autorizar(); const g = (st, body) => mkFetch((n, u) => u.includes('oauth2') ? resp(200, { access_token: 'ya29.X', expires_in: 3600 }) : resp(st, body));
  const a = await E.sendEmail({ ...MAIL, idemKey: 'a1' }, { fetch: g(200, { id: 'msg_9' }) }); assert.equal(a.estado, 'aceptado'); assert.equal(a.proveedorId, 'msg_9'); assert.equal((await E.logGet(a.logId)).proveedorId, 'msg_9');
  const casos = [[403, { error: { message: 'Daily Limit Exceeded' } }, 'fallido', /cuota diaria/], [401, { error: { message: 'Invalid Credentials' } }, 'fallido', /vuelve a autorizar/], [429, {}, 'reintentar', /429/], [500, {}, 'desconocido', /no sabemos si el correo salió/], [400, { error: { message: 'Invalid To header' } }, 'fallido', /Invalid To header/]];
  for (const [i, [st, body, estado, rx]] of casos.entries()) { const r = await E.sendEmail({ ...MAIL, idemKey: 'c' + i }, { fetch: g(st, body) }); assert.equal(r.estado, estado, String(st)); assert.match((await E.logGet(r.logId)).error, rx); }
  assert.equal((await E.sendEmail({ ...MAIL, idemKey: 'a1' }, { fetch: g(200, { id: 'x' }) })).estado, 'duplicado');
  const d = await E.sendEmail({ ...MAIL, idemKey: 'neterr' }, { fetch: async u => { if (String(u).includes('oauth2')) return resp(200, { access_token: 'z', expires_in: 3600 }); throw new Error('ECONNRESET'); } }); assert.equal(d.estado, 'desconocido');
});
await t('Prueba de conexión: variables faltantes, sin autorizar, autorizado, permiso vencido (con aviso del modo Pruebas) y cuenta distinta', async () => {
  const k = process.env.GOOGLE_CLIENT_ID; delete process.env.GOOGLE_CLIENT_ID; assert.equal((await E.testConnection(mkFetch())).estado, 'no_configurado'); process.env.GOOGLE_CLIENT_ID = k; assert.equal((await E.testConnection(mkFetch())).estado, 'no_autorizado');
  await autorizar(); const okF = mkFetch(() => resp(200, { access_token: 'ya29.A', expires_in: 3600 })); const r = await E.testConnection(okF); assert.equal(r.ok, true); assert.match(r.mensaje, /Autorizado como jseguros230@gmail\.com/);
  const bad = await E.testConnection(mkFetch(() => resp(400, { error: 'invalid_grant' }))); assert.equal(bad.estado, 'reautorizar'); assert.match(bad.mensaje, /7 días.*Producción/);
  process.env.GMAIL_SENDER = 'otra@gmail.com'; const c = await E.testConnection(mkFetch()); delete process.env.GMAIL_SENDER; assert.equal(c.estado, 'cuenta_distinta');
});
await t('Automatizaciones con Gmail: sin autorizar explican qué falta; autorizadas envían por Gmail (no por Resend) y registran el resultado', async () => {
  const data = { c: [{ id: 'c1', nombre: 'Ana', apellido: 'López', email: 'ana@x.mx', tipo: 'Cliente', status: 'Cliente activo', nac: '1985-10-09' }], p: [], pay: [], ap: [], act: [] }; await Dt.syncPush({ data }); await A.saveAuto({ cumpleanos: { activo: true, destinatarios: 'clientes' } });
  const now = new Date('2026-10-09T16:00:00Z'), f = mkFetch((n, u) => u.includes('oauth2') ? resp(200, { access_token: 'ya29.A', expires_in: 3600 }) : resp(200, { id: 'msg_c1' })), dp = { fetch: f, sleep: () => {}, now: () => now };
  assert.match((await A.ejecutar({ now, deps: dp })).motivo, /autorizar la cuenta de Gmail/); assert.equal(f.calls.length, 0); await autorizar(); const r = await A.ejecutar({ now, deps: dp }); assert.equal(r.enviados, 1);
  assert.ok(f.calls.every(c => /googleapis\.com/.test(c.u)), 'ninguna llamada a Resend'); const [l] = await E.logList({ desde: '2026-10-01', hasta: '2026-10-31' }); assert.equal(l.estado, 'aceptado'); assert.equal(l.proveedorId, 'msg_c1');
});

console.log('\nHTTP');
const R = (method, path, o = {}) => web(new Request('http://x' + path, { method, headers: o.h || {}, body: o.body === undefined ? undefined : JSON.stringify(o.body) })), AUTH = { authorization: 'Bearer tok-prueba' };
await t('La autorización exige el token; el regreso de Google es público pero valida el state y no filtra secretos; estado y desconexión', async () => {
  assert.equal((await R('POST', '/api/email/gmail/auth')).status, 401); assert.equal((await R('POST', '/api/email/gmail/disconnect')).status, 401);
  const a = await (await R('POST', '/api/email/gmail/auth', { h: AUTH, body: {} })).json(); assert.ok(a.url.startsWith('https://accounts.google.com/')); assert.ok(!a.url.includes('SECRETO'));
  const bad = await R('GET', '/api/email/gmail/callback?state=falso&code=x'); assert.equal(bad.status, 200); assert.match(await bad.text(), /venció o no es válido/);
  const st = await (await R('GET', '/api/email/status', { h: AUTH })).json(); assert.equal(st.proveedor, 'gmail'); assert.equal(st.autorizado, false); assert.equal(st.from, 'jseguros230@gmail.com'); assert.ok(!JSON.stringify(st).includes('SECRETO'));
  await autorizar(); assert.equal((await (await R('GET', '/api/email/status', { h: AUTH })).json()).autorizado, true); assert.equal((await R('POST', '/api/email/gmail/disconnect', { h: AUTH, body: {} })).status, 200); assert.equal(await G.autorizado(), false);
});

console.log('\nPlantillas con IA y errores técnicos de OpenAI');
const calls = []; const fakeAI = (create) => { calls.length = 0; ai.useClient({ responses: { create: async b => { calls.push(b); return create(b, calls.length); } }, models: { retrieve: async m => ({ id: m }) } }); };
const DATA = { c: [{ id: 'c1', nombre: 'Ana', apellido: 'López', email: 'ana@x.mx', tel: '4441112222', tipo: 'Cliente', status: 'Cliente activo', rfc: 'LOAA800101XXX', nac: '1985-05-05' }], p: [{ id: 'p1', cid: 'c1', num: 'GNP-1', tipo: 'Auto', co: 'GNP', fin: '2027-01-01' }], pay: [], ap: [], act: [] };
await t('IA de plantillas: pide JSON (asunto, contenido), reglas del canal, variables permitidas, y no envía nada', async () => {
  fakeAI(async () => ({ output_text: JSON.stringify({ asunto: 'Seguimos a tus órdenes', contenido: 'Hola {{nombre}}, ¿pudiste revisar la información{{#producto_interes}} de {{producto_interes}}{{/producto_interes}}?' }) }));
  const r = await svc.handle('/api/plantillas/ia', { accion: 'nueva', canal: 'correo', tono: 'cordial', objetivo: 'dar seguimiento a un prospecto', categoria: 'Primer contacto', destinatario: 'prospecto' }), b = calls[0];
  assert.equal(r.borrador, true); assert.equal(r.asunto, 'Seguimos a tus órdenes'); assert.match(r.contenido, /\{\{nombre\}\}/); assert.equal(b.text.format.name, 'plantilla'); assert.equal(b.store, false);
  assert.match(b.instructions, /SIN importes/); assert.match(b.instructions, /NO prometas precios/); assert.match(b.instructions, /nombre_completo.*producto_interes/); assert.match(b.instructions, /nunca envías/); assert.equal(calls.length, 1);
});
await t('IA de plantillas: WhatsApp sin asunto; elimina variables inventadas; un asunto con importes se descarta', async () => {
  fakeAI(async () => ({ output_text: JSON.stringify({ asunto: 'Pago de $2,000', contenido: 'Hola {{nombre}} {{inventada}} {{#numero_poliza}}póliza {{numero_poliza}}{{/numero_poliza}}{{/rfc}}' }) }));
  const w = await svc.handle('/api/plantillas/ia', { accion: 'mejorar', canal: 'whatsapp', plantilla: { nombre: 'x', contenido: 'Hola {{nombre}}' } }); assert.equal(w.asunto, ''); assert.deepEqual(w.desconocidas.sort(), ['inventada', 'rfc']); assert.ok(!/inventada|rfc/.test(w.contenido)); assert.match(calls[0].instructions, /máximo 600 caracteres/);
  const c = await svc.handle('/api/plantillas/ia', { accion: 'asunto', canal: 'correo', plantilla: { contenido: 'Hola' } }); assert.equal(c.asunto, '');
});
await t('IA de plantillas: «personalizar» usa datos reales del contacto (sin RFC ni fecha de nacimiento) y no deja variables', async () => {
  fakeAI(async () => ({ output_text: JSON.stringify({ asunto: '', contenido: 'Hola Ana, tu póliza de Auto vence pronto. {{nombre}}' }) }));
  const r = await svc.handle('/api/plantillas/ia', { accion: 'personalizar', canal: 'whatsapp', clienteId: 'c1', plantilla: { contenido: 'Hola {{nombre}}' }, data: DATA }); const sent = JSON.stringify(calls[0].input);
  assert.match(sent, /GNP-1/); assert.ok(!/LOAA800101|1985-05-05|"rfc"|"nac"/.test(sent)); assert.ok(!/\{\{/.test(r.contenido)); assert.match(calls[0].instructions, /FINAL ya personalizado/);
  await assert.rejects(() => svc.handle('/api/plantillas/ia', { accion: 'personalizar', clienteId: 'zzz', plantilla: { contenido: 'x' }, data: DATA }), e => e.http === 404);
});
await t('IA de plantillas: valida entradas (objetivo y contenido obligatorios) sin llamar a OpenAI', async () => {
  fakeAI(async () => { throw new Error('no debía llamarse'); });
  await assert.rejects(() => svc.handle('/api/plantillas/ia', { accion: 'nueva' }), e => e.http === 400 && /objetivo/.test(e.message)); await assert.rejects(() => svc.handle('/api/plantillas/ia', { accion: 'acortar', plantilla: {} }), e => e.http === 400); assert.equal(calls.length, 0);
});
await t('Los errores técnicos de OpenAI se registran (tipo, estado, código, modelo) sin claves y se muestran en el diagnóstico', async () => {
  fakeAI(async () => { throw Object.assign(new Error('You exceeded your current quota. key sk-proj-ABCDEF123456'), { status: 429, code: 'insufficient_quota' }); });
  await assert.rejects(() => svc.handle('/api/plantillas/ia', { accion: 'nueva', objetivo: 'x' }), e => e.kind === 'sin_credito');
  const e0 = (await ai.erroresRecientes())[0]; assert.equal(e0.tipo, 'sin_credito'); assert.equal(e0.estado, 429); assert.equal(e0.codigo, 'insufficient_quota'); assert.equal(e0.modelo, 'gpt-4o-mini'); assert.ok(!JSON.stringify(e0).includes('ABCDEF'));
  fakeAI(async () => ({ output_text: 'OK' })); const h = await (await R('GET', '/api/health?deep=1', { h: AUTH })).json(); assert.equal(h.errores[0].tipo, 'sin_credito'); assert.ok(!JSON.stringify(h).includes('sk-proj-ABCDEF'));
});
await t('Rutas nuevas protegidas: la IA de plantillas exige token', async () => { assert.equal((await R('POST', '/api/plantillas/ia', { body: {} })).status, 401); assert.equal((await R('POST', '/api/plantillas/ia', { h: AUTH, body: {} })).status, 400); });
await t('Sincronización: incluye plantillas y documentos cuando existen y siguen siendo opcionales', async () => {
  await Dt.syncPush({ data: { ...DATA, plantillas: [{ id: 'p_1', nombre: 'x' }], docs: [{ id: 'd' }] } }); const s = await Dt.syncPull(); assert.equal(s.data.plantillas.length, 1); assert.equal(s.data.docs.length, 1); await Dt.syncPush({ data: DATA, force: true }); assert.equal((await Dt.syncPull()).data.plantillas, undefined);
});
console.log(`\nSIMULADAS (Gmail e IA de plantillas): ${ok} pasaron, ${bad} fallaron.`); process.exit(bad ? 1 : 0);
