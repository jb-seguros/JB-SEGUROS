// ENVÍO POR GMAIL API (OAuth 2.0) desde la cuenta autorizada (por defecto jseguros230@gmail.com).
// - NUNCA se pide ni se guarda la contraseña de Gmail. Permiso mínimo: gmail.send (+ openid/email solo para verificar QUÉ cuenta autorizó).
// - El refresh token se guarda CIFRADO (AES-256-GCM) en el almacenamiento del servidor; las credenciales de Google viven solo en variables del servidor.
// - Gmail solo confirma "aceptado" (no hay entrega/rebote con este permiso): los rebotes llegan a la bandeja de la cuenta.
import { createHash, createHmac, createCipheriv, createDecipheriv, randomBytes, timingSafeEqual } from 'node:crypto';
import { store } from './store.mjs';

const env = () => process.env;
export const sender = () => (env().GMAIL_SENDER || 'jseguros230@gmail.com').trim().toLowerCase();
const appUrl = () => (env().APP_URL || '').replace(/\/$/, '');
export const redirectUri = () => appUrl() + '/api/email/gmail/callback';
export const faltan = () => ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET', 'APP_URL'].filter(k => !env()[k]);
const SCOPE = 'openid email https://www.googleapis.com/auth/gmail.send';
const key = tag => createHash('sha256').update(`${tag}:${env().APP_TOKEN || ''}`).digest();
const E = (m, http = 400, kind = 'solicitud') => Object.assign(new Error(m), { http, kind });

/* ---------- tokens cifrados ---------- */
const seal = o => { const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key('gmail-tokens'), iv), d = Buffer.concat([c.update(JSON.stringify(o), 'utf8'), c.final()]); return { v: 1, iv: iv.toString('base64'), tag: c.getAuthTag().toString('base64'), data: d.toString('base64') }; };
const unseal = s => { try { const d = createDecipheriv('aes-256-gcm', key('gmail-tokens'), Buffer.from(s.iv, 'base64')); d.setAuthTag(Buffer.from(s.tag, 'base64')); return JSON.parse(Buffer.concat([d.update(Buffer.from(s.data, 'base64')), d.final()]).toString('utf8')); } catch { return null; } };
export const leerTokens = async () => { const s = await store().getJSON('email/gmail/tokens'); return s ? unseal(s) : null; }; // null si no hay o si cambió APP_TOKEN (hay que reautorizar)
export const autorizado = async () => !!(await leerTokens())?.refresh_token;
let cache = null;

/* ---------- autorización ---------- */
export const makeState = (now = Date.now()) => { const p = `${now + 600000}.${randomBytes(8).toString('hex')}`; return `${p}.${createHmac('sha256', key('gmail-state')).update(p).digest('base64url')}`; };
export const verifyState = (s, now = Date.now()) => { const [exp, n, sig] = String(s || '').split('.'); if (!exp || !n || !sig) return false; const a = Buffer.from(sig), b = Buffer.from(createHmac('sha256', key('gmail-state')).update(`${exp}.${n}`).digest('base64url')); return a.length === b.length && timingSafeEqual(a, b) && +exp > now; };
export function authUrl() {
  const f = faltan(); if (f.length) throw E(`Faltan variables en el servidor: ${f.join(', ')}.`, 400, 'no_configurado');
  return 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({ client_id: env().GOOGLE_CLIENT_ID, redirect_uri: redirectUri(), response_type: 'code', scope: SCOPE, access_type: 'offline', prompt: 'consent', login_hint: sender(), state: makeState() });
}
const tokenReq = (fetchFn, p) => fetchFn('https://oauth2.googleapis.com/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: env().GOOGLE_CLIENT_ID, client_secret: env().GOOGLE_CLIENT_SECRET, ...p }) });
export async function callback(q, fetchFn = fetch) {
  if (q.get('error')) return { ok: false, mensaje: q.get('error') === 'access_denied' ? 'No concediste el permiso. Vuelve a intentarlo y acepta el envío de correos.' : 'Google devolvió un error: ' + String(q.get('error')).slice(0, 60) };
  if (!verifyState(q.get('state'))) return { ok: false, mensaje: 'El enlace de autorización venció o no es válido. Genera uno nuevo desde el CRM (Configuración › Correo).' };
  const f = faltan(); if (f.length) return { ok: false, mensaje: `Faltan variables en el servidor: ${f.join(', ')}.` };
  let r, j; try { r = await tokenReq(fetchFn, { code: q.get('code') || '', redirect_uri: redirectUri(), grant_type: 'authorization_code' }); j = await r.json(); } catch { return { ok: false, mensaje: 'No se pudo contactar a Google.' }; }
  if (!r.ok) return { ok: false, mensaje: `Google rechazó la autorización (${String(j.error || r.status).slice(0, 40)}). Revisa GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET y que el URI de redirección sea exactamente ${redirectUri()}.` };
  if (!String(j.scope || '').includes('gmail.send')) return { ok: false, mensaje: 'No se concedió el permiso de envío de Gmail. Vuelve a autorizar y acepta todos los permisos.' };
  let email = ''; try { const c = JSON.parse(Buffer.from(String(j.id_token).split('.')[1], 'base64url').toString()); email = c.email_verified === false ? '' : String(c.email || '').toLowerCase(); } catch {}
  if (email !== sender()) return { ok: false, mensaje: `Autorizaste con ${email || 'una cuenta desconocida'}, pero el remitente configurado es ${sender()}. No se guardó nada: vuelve a autorizar con la cuenta correcta.` };
  if (!j.refresh_token) return { ok: false, mensaje: 'Google no entregó un permiso permanente. Quita el acceso de esta app en myaccount.google.com/permissions y autoriza de nuevo.' };
  await store().setJSON('email/gmail/tokens', seal({ refresh_token: j.refresh_token, scope: j.scope, email, at: new Date().toISOString() })); cache = null;
  return { ok: true, email };
}
export async function desconectar(fetchFn = fetch) {
  const t = await leerTokens(); cache = null;
  if (t?.refresh_token) { try { await fetchFn('https://oauth2.googleapis.com/revoke?token=' + encodeURIComponent(t.refresh_token), { method: 'POST' }); } catch {} }
  await store().del('email/gmail/tokens');
}
async function accessToken(fetchFn) {
  if (cache && cache.exp > Date.now() + 60000) return { token: cache.token };
  const t = await leerTokens(); if (!t?.refresh_token) return { error: 'no_autorizado' };
  const r = await tokenReq(fetchFn, { refresh_token: t.refresh_token, grant_type: 'refresh_token' }), j = await r.json().catch(() => ({}));
  if (!r.ok) return { error: j.error === 'invalid_grant' ? 'reautorizar' : 'token', status: r.status };
  cache = { token: j.access_token, exp: Date.now() + (j.expires_in || 3600) * 1000 }; return { token: cache.token };
}

/* ---------- mensaje MIME (RFC 5322 / 2047), UTF-8 ---------- */
const ascii = s => /^[\x20-\x7e]*$/.test(s), w2047 = s => ascii(s) ? s : `=?UTF-8?B?${Buffer.from(s, 'utf8').toString('base64')}?=`;
const b64 = s => Buffer.from(s, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').trimEnd();
export function construirMime({ from, fromName, to, subject, text, html, replyTo, unsubUrl, date = new Date() }) {
  const bd = '=_jb_' + randomBytes(12).toString('hex'), nm = String(fromName || '').replace(/["\\\r\n]/g, '').trim();
  const h = [`From: ${nm ? (ascii(nm) ? `"${nm}"` : w2047(nm)) + ' ' : ''}<${from}>`, `To: <${to}>`, ...(replyTo ? [`Reply-To: <${replyTo}>`] : []), `Subject: ${w2047(String(subject).replace(/[\r\n]+/g, ' ').trim())}`, `Date: ${date.toUTCString().replace('GMT', '+0000')}`, 'MIME-Version: 1.0', ...(unsubUrl ? [`List-Unsubscribe: <${unsubUrl}>`, 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'] : []), `Content-Type: multipart/alternative; boundary="${bd}"`];
  const part = (type, body) => [`--${bd}`, `Content-Type: ${type}; charset=UTF-8`, 'Content-Transfer-Encoding: base64', '', b64(body)].join('\r\n');
  return h.join('\r\n') + '\r\n\r\n' + part('text/plain', text || '') + '\r\n' + part('text/html', html || '') + `\r\n--${bd}--\r\n`;
}

/* ---------- envío y pruebas ---------- */
export async function enviar(m, fetchFn = fetch) {
  const a = await accessToken(fetchFn);
  if (a.error) return { status: 401, mensaje: a.error === 'no_autorizado' ? 'Falta autorizar la cuenta de Gmail.' : a.error === 'reautorizar' ? 'Google rechazó renovar el permiso (invalid_grant).' : 'No se pudo renovar el permiso de Google.' };
  const raw = Buffer.from(construirMime({ from: sender(), fromName: m.fromName, to: m.to, subject: m.subject, text: m.text, html: m.html, replyTo: m.replyTo, unsubUrl: m.unsubUrl }), 'utf8').toString('base64url');
  const r = await fetchFn('https://gmail.googleapis.com/gmail/v1/users/me/messages/send', { method: 'POST', headers: { Authorization: 'Bearer ' + a.token, 'Content-Type': 'application/json' }, body: JSON.stringify({ raw }) });
  const j = await r.json().catch(() => ({})); if (r.status === 401) cache = null;
  return { status: r.status, id: j.id, mensaje: j.error?.message || '' };
}
export async function probar(fetchFn = fetch) {
  const f = faltan(); if (f.length) return { ok: false, estado: 'no_configurado', faltan: f, mensaje: `Faltan variables en el servidor: ${f.join(', ')}.` };
  const t = await leerTokens();
  if (!t?.refresh_token) return { ok: false, estado: 'no_autorizado', mensaje: `Falta autorizar la cuenta de Gmail. Pulsa «Autorizar con Google» e inicia sesión con ${sender()}.` };
  if (t.email !== sender()) return { ok: false, estado: 'cuenta_distinta', mensaje: `La cuenta autorizada (${t.email}) no es el remitente configurado (${sender()}). Desconecta y vuelve a autorizar.` };
  cache = null;
  try { const a = await accessToken(fetchFn); if (a.error) return { ok: false, estado: a.error, mensaje: a.error === 'reautorizar' ? 'Google rechazó renovar el permiso (invalid_grant): la autorización venció o fue revocada. Vuelve a autorizar. (Si la app de Google está en modo «Pruebas», el permiso caduca a los 7 días: publícala en «Producción».)' : 'No se pudo renovar el permiso de Google.' };
    return { ok: true, estado: 'autorizado', mensaje: `Autorizado como ${t.email}: Google renovó el permiso de envío. El correo de prueba confirma que Gmail acepta los mensajes.` }; }
  catch { return { ok: false, estado: 'red', mensaje: 'No se pudo contactar a Google.' }; }
}
export const paginaGmail = r => `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>JB SEGUROS</title></head><body style="font-family:Arial,sans-serif;background:#eef3f9;margin:0;padding:40px 16px"><div style="max-width:520px;margin:auto;background:#fff;border-radius:14px;padding:28px;border-top:5px solid ${r.ok ? '#19b5c4' : '#dc2626'}"><h2 style="color:#0a2a5e;margin-top:0">JB SEGUROS</h2><p>${r.ok ? `✅ Cuenta <b>${String(r.email).replace(/[<&>]/g, '')}</b> autorizada. Ya puedes cerrar esta ventana y volver al CRM (Configuración › Correo › Probar conexión).` : '❌ ' + String(r.mensaje).replace(/[<&>]/g, c => ({ '<': '&lt;', '&': '&amp;', '>': '&gt;' }[c]))}</p></div></body></html>`;
