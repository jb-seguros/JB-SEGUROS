// PRUEBA REAL con Gmail API. Envía UN correo de prueba desde la cuenta autorizada a una dirección tuya. NO envía a clientes.
// Pasos: 1) en tu computadora: `npm install && npm start`  2) abre http://localhost:8787, pega tu APP_TOKEN (Configuración › Inteligencia Artificial),
// 3) Configuración › Correo › «Autorizar con Google» (en Google Cloud agrega http://localhost:8787/api/email/gmail/callback como URI de redirección y pon APP_URL=http://localhost:8787)
// 4) `npm run test:live-gmail`. Requiere en .env: GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, APP_URL, APP_TOKEN, TEST_EMAIL_TO (tu dirección). Si falta algo: NO simula nada (código 2).
const falta = ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'APP_URL', 'APP_TOKEN', 'TEST_EMAIL_TO'].filter(k => !process.env[k]);
if (falta.length) { console.log('NO EJECUTADO: faltan', falta.join(', '), '— no se envió ni se probó nada.'); process.exit(2); }
process.env.DATA_DIR ||= new URL('../data', import.meta.url).pathname; process.env.EMAIL_PROVIDER = 'gmail';
const E = await import('../netlify/lib/email.mjs'); let ok = 0, bad = 0; const check = (n, c, x = '') => { c ? ok++ : bad++; console.log(c ? '  ✔' : '  ✘', n, x); };
console.log('PRUEBA REAL de Gmail →', process.env.TEST_EMAIL_TO, '\n');
const l = await E.listo(); check('Cuenta autorizada: ' + (l.ok ? 'sí' : l.motivo), l.ok); if (!l.ok) process.exit(1);
const c = await E.testConnection(); check('Google renueva el permiso: ' + c.mensaje, c.ok);
const m = await E.componer({ plantilla: 'cumpleanos', vars: { nombre: 'Prueba' }, to: process.env.TEST_EMAIL_TO });
const r = await E.sendEmail({ to: process.env.TEST_EMAIL_TO, subject: '[PRUEBA] ' + m.asunto, html: m.html, text: m.text, tipo: 'prueba', categoria: 'servicio', origen: 'prueba', prueba: true, idemKey: 'live-gmail:' + Date.now() });
check('Gmail aceptó el correo (estado «aceptado» + id del mensaje)', r.estado === 'aceptado' && !!r.proveedorId, r.error || r.proveedorId);
console.log('\nRevisa la bandeja de', process.env.TEST_EMAIL_TO, '(y spam): Gmail solo confirma que ACEPTÓ el mensaje; no informa entrega ni rebote.');
console.log(`\nREAL (Gmail): ${ok} pasaron, ${bad} fallaron.`); process.exit(bad ? 1 : 0);
