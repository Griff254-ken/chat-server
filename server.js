/* =============================================================================
   Maricopa Concrete and Allied Company - Live chat backend
   Serves user.html (customer chat) and admin.html (support console).

   Stack: Express + ws (WebSocket) + MongoDB Atlas (Mongoose) + JWT.
   Attachments are stored in MongoDB, so they survive Render's ephemeral disk.
   ========================================================================== */
'use strict';

require('dotenv').config();

const http = require('http');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const compression = require('compression');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');
const { WebSocketServer } = require('ws');

/* ------------------------------------------------------------------ config */
const env = process.env;
const num = (v, d) => (v === undefined || v === '' || !Number.isFinite(Number(v)) ? d : Number(v));
const bool = (v, d) => (v === undefined || v === '' ? d : /^(1|true|yes|on)$/i.test(String(v)));
const log = (...a) => console.log(new Date().toISOString(), ...a);
const sleep = ms => new Promise(r => setTimeout(r, ms));

const CONFIG = {
  NODE_ENV: env.NODE_ENV || 'development',
  PORT: num(env.PORT, 3000),
  TRUST_PROXY: num(env.TRUST_PROXY, 1),
  PUBLIC_URL: (env.PUBLIC_URL || env.RENDER_EXTERNAL_URL || '').replace(/\/+$/, ''),
  MONGODB_URI: env.MONGODB_URI || '',
  MONGODB_DB: env.MONGODB_DB || 'maricopa_chat',
  JWT_SECRET: env.JWT_SECRET || '',
  BCRYPT_ROUNDS: num(env.BCRYPT_ROUNDS, 10),
  CORS_ORIGINS: (env.CORS_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean),
  ADMIN_EMAIL: (env.ADMIN_EMAIL || '').trim().toLowerCase(),
  ADMIN_PASSWORD: env.ADMIN_PASSWORD || '',
  ADMIN_NAME: env.ADMIN_NAME || 'Support Admin',
  ADMIN_RESET_PASSWORD: bool(env.ADMIN_RESET_PASSWORD, false),
  BUSINESS_HOURS: env.BUSINESS_HOURS || '',
  WELCOME_MESSAGE: env.WELCOME_MESSAGE || '',
  AUTO_ASSIGN_ON_REPLY: bool(env.AUTO_ASSIGN_ON_REPLY, true),
  AUTO_CLOSE_HOURS: num(env.AUTO_CLOSE_HOURS, 0),
  RETENTION_DAYS: num(env.RETENTION_DAYS, 0),
  SESSION_TTL_DAYS: num(env.SESSION_TTL_DAYS, 7),
  MAX_FILE_MB: num(env.MAX_FILE_MB, 10),
  MAX_FILES: num(env.MAX_FILES, 5),
  RATE_LIMIT_PER_MIN: num(env.RATE_LIMIT_PER_MIN, 1200),
  LOGIN_ATTEMPTS: num(env.LOGIN_ATTEMPTS_PER_15MIN, 10),
  NEW_CHATS_PER_HOUR: num(env.NEW_CHATS_PER_HOUR, 10),
  KEEP_ALIVE_URL: (env.KEEP_ALIVE_URL || '').replace(/\/+$/, ''),
  MAX_CUSTOMER_TEXT: 2000,
  MAX_ADMIN_TEXT: 4000,
  TYPING_TTL_MS: 4000,
  PRESENCE_GRACE_MS: 20000,
  TOKEN_ISSUER: 'mcac-chat'
};
const IS_PROD = CONFIG.NODE_ENV === 'production';

if (!CONFIG.MONGODB_URI || /[<>]/.test(CONFIG.MONGODB_URI)) {
  console.error('\n[FATAL] MONGODB_URI is missing or still contains <placeholders>.\n' +
    'Edit .env (or your Render environment variables) and paste your Atlas connection string.\n');
  process.exit(1);
}
if (!CONFIG.JWT_SECRET || CONFIG.JWT_SECRET.length < 32) {
  if (IS_PROD) { console.error('\n[FATAL] JWT_SECRET must be set and at least 32 characters long.\n'); process.exit(1); }
  CONFIG.JWT_SECRET = crypto.randomBytes(48).toString('hex');
  console.warn('[warn] JWT_SECRET missing - using a temporary one. Everyone is signed out on restart.');
}

const ALLOWED_FILE_TYPES = new Set([
  'image/jpeg', 'image/png', 'image/webp', 'image/gif', 'application/pdf', 'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'text/plain'
]);
const INLINE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);

const DEFAULT_CANNED = [
  { title: 'Greeting', text: 'Hi {{name}}, thanks for contacting Maricopa Concrete and Allied Company. This is {{agent}}. How can I help today?' },
  { title: 'Request project details', text: 'Could you tell me a bit more about the project: the location, approximate size or volume, and the date you need it?' },
  { title: 'Delivery details', text: "To schedule a delivery I'll need the site address, your preferred date and time window, and a contact number for the driver." },
  { title: 'Order lookup', text: 'Happy to check that for you. Could you share your order or invoice number?' },
  { title: 'Please hold', text: 'Thanks {{name}}, give me a moment while I look into that for you.' },
  { title: 'Follow up by email', text: "I'll send the details to {{email}} shortly. Is there anything else I can help with?" },
  { title: 'Closing', text: 'Thanks for chatting with us, {{name}}. If you need anything else, just start a new chat any time.' }
];

/* ----------------------------------------------------------------- helpers */
class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const randId = prefix => () => prefix + crypto.randomBytes(8).toString('hex');
const escapeRx = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** Normalise user text: strip control chars, unify newlines, trim, cap length. */
function clean(v, max) {
  return String(v == null ? '' : v)
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim()
    .slice(0, max);
}
/** Only http(s) URLs. Stops javascript: URLs reaching the admin console links. */
function httpUrl(v) {
  try { const u = new URL(String(v)); return /^https?:$/.test(u.protocol) ? u.href.slice(0, 500) : ''; }
  catch { return ''; }
}
const iso = d => new Date(d).toISOString();

let detectedBase = '';
const baseUrl = () => CONFIG.PUBLIC_URL || detectedBase;
const fileUrl = id => `${baseUrl()}/api/files/${id}`;

/* ------------------------------------------------------------------ models */
mongoose.set('strictQuery', true);
const { Schema } = mongoose;

const Admin = mongoose.model('Admin', new Schema({
  _id: { type: String, default: randId('adm_') },
  name: { type: String, required: true, trim: true, maxlength: 80 },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true },
  passwordHash: { type: String, required: true },
  active: { type: Boolean, default: true },
  lastLoginAt: Date
}, { timestamps: true }));

const Session = mongoose.model('Session', (() => {
  const s = new Schema({
    _id: { type: String, default: randId('sess_') },
    user: { name: String, email: String, phone: { type: String, default: '' } },
    topic: String,
    status: { type: String, enum: ['open', 'closed'], default: 'open' },
    createdAt: { type: Date, default: Date.now },
    updatedAt: { type: Date, default: Date.now },
    closedAt: Date,
    seq: { type: Number, default: 0 },
    lastMessage: { type: Schema.Types.Mixed, default: null },
    unreadAdmin: { type: Number, default: 0 },
    assignedTo: { type: Schema.Types.Mixed, default: null },
    priority: { type: String, enum: ['normal', 'high'], default: 'normal' },
    tags: { type: [String], default: [] },
    meta: { page: String, referrer: String, userAgent: String, language: String, timezone: String }
  }, { minimize: false });
  s.index({ status: 1, updatedAt: -1 });
  s.index({ updatedAt: -1, _id: -1 });
  return s;
})());

const Message = mongoose.model('Message', (() => {
  const s = new Schema({
    sessionId: { type: String, required: true },
    seq: { type: Number, required: true },
    clientId: String,
    sender: { type: String, enum: ['user', 'admin', 'system'], required: true },
    adminId: String,
    internal: { type: Boolean, default: false },
    adminOnly: { type: Boolean, default: false },
    text: { type: String, default: '' },
    attachments: [{ _id: false, id: String, name: String, size: Number, type: String }],
    status: { type: String, enum: ['sending', 'sent', 'delivered', 'read'], default: 'sent' },
    createdAt: { type: Date, default: Date.now }
  });
  s.index({ sessionId: 1, seq: 1 }, { unique: true });
  s.index({ sessionId: 1, clientId: 1 }, { unique: true, partialFilterExpression: { clientId: { $type: 'string' } } });
  return s;
})());

const Attachment = mongoose.model('Attachment', (() => {
  const s = new Schema({
    _id: { type: String, default: () => crypto.randomBytes(16).toString('hex') }, // 128-bit unguessable id
    sessionId: { type: String, required: true, index: true },
    owner: { type: String, enum: ['customer', 'admin'] },
    name: String,
    size: Number,
    type: String,
    data: { type: Buffer, required: true },
    used: { type: Boolean, default: false },
    createdAt: { type: Date, default: Date.now }
  });
  // Uploaded but never attached to a message -> auto-delete after 24h.
  s.index({ createdAt: 1 }, { expireAfterSeconds: 86400, partialFilterExpression: { used: false } });
  return s;
})());

const Canned = mongoose.model('CannedReply', new Schema({
  _id: { type: String, default: randId('cr_') },
  title: { type: String, required: true },
  text: { type: String, required: true },
  order: { type: Number, default: 0 }
}));

/* ------------------------------------------------------ serializers & state */
const attJSON = a => ({ id: a.id, url: fileUrl(a.id), name: a.name, size: a.size, type: a.type });
function msgJSON(m) {
  const o = {
    id: m.seq, sender: m.sender, text: m.text || '',
    attachments: (m.attachments || []).map(attJSON),
    createdAt: iso(m.createdAt), status: m.status
  };
  if (m.clientId) o.clientId = m.clientId;
  if (m.internal) o.internal = true;
  return o;
}

const RT = {
  admins: new Map(),            // adminId -> { sockets:Set, available:boolean, lastSeen:number }
  adminSockets: new Set(),
  customerSockets: new Map(),   // sessionId -> Set<ws>
  customerSeen: new Map(),      // sessionId -> last HTTP activity (for polling clients)
  customerOnline: new Map(),    // sessionId -> true (last broadcast state)
  typing: { customer: new Map(), admin: new Map() },
  adminOnlineBroadcast: null
};
const adminState = id => {
  let a = RT.admins.get(id);
  if (!a) { a = { sockets: new Set(), available: true, lastSeen: 0 }; RT.admins.set(id, a); }
  return a;
};
function isAnyAdminOnline() {
  const now = Date.now();
  for (const a of RT.admins.values()) {
    if (a.available && (a.sockets.size > 0 || now - a.lastSeen < CONFIG.PRESENCE_GRACE_MS)) return true;
  }
  return false;
}
function isCustomerOnline(sid) {
  const set = RT.customerSockets.get(sid);
  if (set && set.size) return true;
  const seen = RT.customerSeen.get(sid);
  return !!seen && Date.now() - seen < CONFIG.PRESENCE_GRACE_MS;
}

function sessionJSON(s) {
  const lm = s.lastMessage;
  return {
    id: s._id,
    user: { name: s.user.name, email: s.user.email, phone: s.user.phone || '' },
    topic: s.topic, status: s.status,
    createdAt: iso(s.createdAt), updatedAt: iso(s.updatedAt),
    lastMessage: lm ? { text: lm.text, sender: lm.sender, internal: !!lm.internal, hasAttachment: !!lm.hasAttachment, createdAt: iso(lm.createdAt) } : null,
    unread: s.unreadAdmin || 0,
    online: s.status === 'open' && isCustomerOnline(s._id),
    typing: RT.typing.customer.has(s._id),
    assignedTo: s.assignedTo || null,
    priority: s.priority, tags: s.tags || [],
    meta: s.meta || {}
  };
}

/* --------------------------------------------------------------- broadcast */
const open = ws => ws.readyState === 1;
function toAdmins(obj) {
  const data = JSON.stringify(obj);
  for (const ws of RT.adminSockets) if (open(ws)) { try { ws.send(data); } catch { /* ignore */ } }
}
/** Returns the number of live sockets reached. */
function toCustomer(sid, obj) {
  const set = RT.customerSockets.get(sid); let n = 0;
  if (!set) return 0;
  const data = JSON.stringify(obj);
  for (const ws of set) if (open(ws)) { try { ws.send(data); n++; } catch { /* ignore */ } }
  return n;
}
function toAllCustomers(obj) {
  const data = JSON.stringify(obj);
  for (const set of RT.customerSockets.values()) for (const ws of set) if (open(ws)) { try { ws.send(data); } catch { /* ignore */ } }
}
const emitSession = s => toAdmins({ type: 'session', session: sessionJSON(s) });

async function computeStats() {
  const sids = [...RT.customerOnline.keys()];
  const [openCount, unread, online] = await Promise.all([
    Session.countDocuments({ status: 'open' }),
    Session.countDocuments({ status: 'open', unreadAdmin: { $gt: 0 } }),
    sids.length ? Session.countDocuments({ _id: { $in: sids }, status: 'open' }) : 0
  ]);
  return { open: openCount, unread, onlineCustomers: online };
}
let statsTimer;
function scheduleStats() {
  clearTimeout(statsTimer);
  statsTimer = setTimeout(async () => {
    try { if (RT.adminSockets.size) toAdmins({ type: 'stats', stats: await computeStats() }); } catch { /* ignore */ }
  }, 300);
}

function refreshAdminPresence() {
  const on = isAnyAdminOnline();
  if (RT.adminOnlineBroadcast !== on) {
    RT.adminOnlineBroadcast = on;
    toAllCustomers({ type: 'presence', online: on });
  }
}
function refreshCustomerPresence(sid) {
  const on = isCustomerOnline(sid);
  const was = RT.customerOnline.has(sid);
  if (on === was) return;
  if (on) RT.customerOnline.set(sid, true); else RT.customerOnline.delete(sid);
  toAdmins({ type: 'presence', sessionId: sid, online: on });
  scheduleStats();
}
function touchCustomer(sid) { RT.customerSeen.set(sid, Date.now()); refreshCustomerPresence(sid); }

function setTyping(kind, sid, on) {
  const map = RT.typing[kind];
  const had = map.has(sid);
  clearTimeout(map.get(sid));
  if (on) map.set(sid, setTimeout(() => setTyping(kind, sid, false), CONFIG.TYPING_TTL_MS));
  else map.delete(sid);
  if (had !== !!on) {
    if (kind === 'customer') toAdmins({ type: 'typing', sessionId: sid, typing: !!on });
    else toCustomer(sid, { type: 'typing', typing: !!on });
  }
}

/* ------------------------------------------------------- message operations */
/**
 * Atomically allocates the next per-session sequence number (this is the message "id"
 * the frontends use), updates the conversation summary and stores the message.
 */
async function createMessage(sid, d) {
  const now = new Date();
  const update = { $inc: { seq: 1 } };
  if (d.sender !== 'system') {
    update.$set = {
      updatedAt: now,
      lastMessage: { text: d.text, sender: d.sender, internal: !!d.internal, hasAttachment: !!(d.attachments && d.attachments.length), createdAt: now }
    };
  }
  if (d.sender === 'user') update.$inc.unreadAdmin = 1;
  const filter = { _id: sid };
  if (!d.allowClosed) filter.status = 'open';
  const s = await Session.findOneAndUpdate(filter, update, { new: true }).lean();
  if (!s) return null;
  try {
    const doc = await Message.create({
      sessionId: sid, seq: s.seq, clientId: d.clientId, sender: d.sender, adminId: d.adminId,
      internal: !!d.internal, adminOnly: !!d.adminOnly, text: d.text || '',
      attachments: d.attachments || [], status: d.status || 'sent', createdAt: now
    });
    return { session: s, message: doc.toObject() };
  } catch (e) {
    if (e && e.code === 11000 && d.clientId) {          // lost a retry race: return the original
      const existing = await Message.findOne({ sessionId: sid, clientId: d.clientId }).lean();
      if (existing) return { session: s, message: existing, duplicate: true };
    }
    throw e;
  }
}

async function systemNote(sid, text, { adminOnly = true } = {}) {
  const out = await createMessage(sid, { sender: 'system', text, adminOnly, allowClosed: true, attachments: [] });
  if (out) {
    const json = msgJSON(out.message);
    toAdmins({ type: 'message', sessionId: sid, message: json });
    if (!adminOnly) toCustomer(sid, { type: 'message', message: json });
  }
  return out;
}

/** Move messages of one sender forward to delivered/read and notify the other side. */
async function bumpStatus(sid, sender, to, { upTo, from = ['sent'] } = {}) {
  const filter = { sessionId: sid, sender, internal: false, adminOnly: false, status: { $in: from } };
  if (upTo != null) filter.seq = { $lte: upTo };
  const docs = await Message.find(filter).select('seq clientId').lean();
  if (!docs.length) return 0;
  await Message.updateMany({ _id: { $in: docs.map(d => d._id) } }, { $set: { status: to } });
  for (const d of docs) {
    const ev = { type: 'status', id: d.seq, clientId: d.clientId, status: to };
    if (sender === 'admin') toAdmins({ ...ev, sessionId: sid }); // admins see status of their own messages
    else toCustomer(sid, ev);                                      // customer sees status of theirs
  }
  return docs.length;
}

async function resolveAttachments(sid, list) {
  if (!Array.isArray(list) || !list.length) return [];
  if (list.length > CONFIG.MAX_FILES) throw new HttpError(400, `You can attach at most ${CONFIG.MAX_FILES} files.`);
  const ids = [...new Set(list.map(a => (a && typeof a.id === 'string' ? a.id : '')).filter(id => /^[a-f0-9]{32}$/.test(id)))];
  if (!ids.length) throw new HttpError(400, 'Invalid attachment.');
  const docs = await Attachment.find({ _id: { $in: ids }, sessionId: sid }).select('-data').lean();
  if (docs.length !== ids.length) throw new HttpError(400, 'One or more attachments are invalid or have expired. Please upload them again.');
  await Attachment.updateMany({ _id: { $in: ids } }, { $set: { used: true } });
  return docs.map(d => ({ id: d._id, name: d.name, size: d.size, type: d.type }));
}

async function closeSession(sid, note) {
  const s = await Session.findOneAndUpdate({ _id: sid, status: 'open' }, { $set: { status: 'closed', closedAt: new Date() } }, { new: true }).lean();
  if (!s) return null;
  setTyping('customer', sid, false);
  setTyping('admin', sid, false);
  if (note) await systemNote(sid, note);
  toCustomer(sid, { type: 'closed' });
  toAdmins({ type: 'closed', sessionId: sid });
  const set = RT.customerSockets.get(sid);
  if (set) for (const ws of set) { try { ws.close(1000, 'closed'); } catch { /* ignore */ } }
  RT.customerSeen.delete(sid);
  refreshCustomerPresence(sid);
  emitSession(s);
  scheduleStats();
  return s;
}

/* ------------------------------------------------------------ auth helpers */
const bearer = req => {
  const h = req.get('authorization') || '';
  return h.startsWith('Bearer ') ? h.slice(7).trim() : '';
};
const verifyToken = t => jwt.verify(t, CONFIG.JWT_SECRET, { algorithms: ['HS256'], issuer: CONFIG.TOKEN_ISSUER });
const signAdmin = (admin, remember) =>
  jwt.sign({ role: 'admin' }, CONFIG.JWT_SECRET, { subject: admin._id, issuer: CONFIG.TOKEN_ISSUER, expiresIn: remember ? '30d' : '12h' });
const signCustomer = sid =>
  jwt.sign({ role: 'customer', sid }, CONFIG.JWT_SECRET, { issuer: CONFIG.TOKEN_ISSUER, expiresIn: `${CONFIG.SESSION_TTL_DAYS}d` });

const adminCache = new Map();
async function loadAdmin(id) {
  const c = adminCache.get(id);
  if (c && c.exp > Date.now()) return c.admin;
  const a = await Admin.findById(id).lean();
  const v = a && a.active ? { id: a._id, name: a.name, email: a.email } : null;
  adminCache.set(id, { admin: v, exp: Date.now() + 30000 });
  return v;
}
async function adminFromToken(token) {
  const p = verifyToken(token);
  if (p.role !== 'admin' || !p.sub) throw new Error('bad role');
  const admin = await loadAdmin(p.sub);
  if (!admin) throw new Error('inactive');
  return admin;
}
const adminAuth = wrap(async (req, res, next) => {
  try {
    req.admin = await adminFromToken(bearer(req));
  } catch { throw new HttpError(401, 'Please sign in again.'); }
  adminState(req.admin.id).lastSeen = Date.now();
  next();
});
function customerAuth(req, res, next) {
  try {
    const p = verifyToken(bearer(req));
    if (p.role !== 'customer' || p.sid !== req.params.id) throw new Error('mismatch');
    req.sid = p.sid;
  } catch { return next(new HttpError(401, 'Your session expired. Please start a new chat.')); }
  touchCustomer(req.sid);
  next();
}

/* -------------------------------------------------------------- attachments */
const SIGS = {
  'image/jpeg': [[0xff, 0xd8, 0xff]],
  'image/png': [[0x89, 0x50, 0x4e, 0x47]],
  'image/gif': [[0x47, 0x49, 0x46, 0x38]],
  'application/pdf': [[0x25, 0x50, 0x44, 0x46]],
  'application/msword': [[0xd0, 0xcf, 0x11, 0xe0]],
  'application/vnd.ms-excel': [[0xd0, 0xcf, 0x11, 0xe0]],
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': [[0x50, 0x4b, 0x03, 0x04]],
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': [[0x50, 0x4b, 0x03, 0x04]]
};
function sniffOk(type, buf) {
  if (!buf || !buf.length) return false;
  if (type === 'text/plain') return !buf.subarray(0, 4096).includes(0);
  if (type === 'image/webp') return buf.length > 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP';
  const sigs = SIGS[type];
  return !!sigs && sigs.some(sig => sig.every((b, i) => buf[i] === b));
}
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: CONFIG.MAX_FILE_MB * 1048576, files: 1, fields: 5, parts: 10 },
  fileFilter: (req, file, cb) => ALLOWED_FILE_TYPES.has(file.mimetype)
    ? cb(null, true) : cb(new HttpError(415, 'That file type is not supported.'))
});
async function storeAttachment(req, res, sid, owner) {
  if (!req.file) throw new HttpError(400, 'No file uploaded.');
  const s = await Session.findById(sid).select('status').lean();
  if (!s) throw new HttpError(404, 'Conversation not found.');
  if (s.status === 'closed') throw new HttpError(owner === 'admin' ? 409 : 410, 'This conversation has ended.');
  const f = req.file;
  if (!sniffOk(f.mimetype, f.buffer)) throw new HttpError(415, 'The file contents do not match its type.');
  let name = Buffer.from(f.originalname || 'file', 'latin1').toString('utf8');   // multer decodes as latin1
  name = clean(name.replace(/[\\/]/g, '_'), 120) || 'file';
  const doc = await Attachment.create({ sessionId: sid, owner, name, size: f.size, type: f.mimetype, data: f.buffer });
  res.status(201).json({ attachment: attJSON({ id: doc._id, name, size: f.size, type: f.mimetype }) });
}

/* --------------------------------------------------------------------- app */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', CONFIG.TRUST_PROXY);

// admin.html builds URLs as API_BASE + "/api/..." and its API_BASE ends in "/", which yields
// "//api/...". Collapse leading duplicate slashes so those requests still match.
app.use((req, res, next) => { req.url = req.url.replace(/^\/{2,}/, '/'); next(); });

app.use((req, res, next) => {
  if (!CONFIG.PUBLIC_URL && !detectedBase) detectedBase = `${req.protocol}://${req.get('host')}`;
  next();
});

const originAllowed = origin => {
  if (!origin) return true;
  if (!CONFIG.CORS_ORIGINS.length || CONFIG.CORS_ORIGINS.includes('*')) return true;
  return CONFIG.CORS_ORIGINS.some(o => o.replace(/\/+$/, '') === origin);
};
app.use(helmet({ contentSecurityPolicy: false, crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({
  origin: (origin, cb) => cb(null, originAllowed(origin)),
  credentials: true,
  methods: ['GET', 'POST', 'PATCH', 'OPTIONS'],
  allowedHeaders: ['Authorization', 'Content-Type', 'Accept'],
  maxAge: 600
}));
app.use(compression());
app.use(express.json({ limit: '100kb' }));

const jsonLimiter = (opts) => rateLimit({
  standardHeaders: true, legacyHeaders: false,
  handler: (req, res) => res.status(429).json({ error: 'Too many requests. Please slow down and try again shortly.' }),
  ...opts
});
const globalLimiter = jsonLimiter({ windowMs: 60000, limit: CONFIG.RATE_LIMIT_PER_MIN, skip: req => req.path === '/health' || req.path.startsWith('/files/') });
const loginLimiter = jsonLimiter({ windowMs: 15 * 60000, limit: CONFIG.LOGIN_ATTEMPTS, skipSuccessfulRequests: true });
const newChatLimiter = jsonLimiter({ windowMs: 3600000, limit: CONFIG.NEW_CHATS_PER_HOUR });
const customerMsgLimiter = jsonLimiter({ windowMs: 60000, limit: 40, keyGenerator: req => 'c:' + req.sid });
const customerUploadLimiter = jsonLimiter({ windowMs: 60000, limit: 15, keyGenerator: req => 'u:' + req.sid });

/* ---- health (reports DB readiness so the customer page can wait out cold starts) */
const dbReady = () => mongoose.connection.readyState === 1;
app.get('/', (req, res) => res.json({ service: 'maricopa-chat-backend', ok: true }));
app.get('/api/health', (req, res) =>
  res.status(dbReady() ? 200 : 503).json({ ok: dbReady(), db: dbReady() ? 'up' : 'connecting', uptime: Math.round(process.uptime()) }));

app.use('/api', globalLimiter);
app.use('/api', (req, res, next) => {
  if (!dbReady()) return res.status(503).json({ error: 'The service is starting up. Please try again in a moment.' });
  next();
});

/* ---- public file download (unguessable 128-bit id acts as the capability) */
app.get('/api/files/:id', wrap(async (req, res) => {
  const id = req.params.id;
  if (!/^[a-f0-9]{32}$/.test(id)) throw new HttpError(404, 'Not found');
  const etag = `"${id}"`;
  if (req.get('if-none-match') === etag) return res.status(304).end();
  const a = await Attachment.findById(id);
  if (!a) throw new HttpError(404, 'File not found');
  const inline = INLINE_TYPES.has(a.type);
  const ascii = a.name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  res.set({
    'Content-Type': a.type,
    'Content-Length': a.data.length,
    'Content-Disposition': `${inline ? 'inline' : 'attachment'}; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(a.name)}`,
    'Cache-Control': 'private, max-age=31536000, immutable',
    'ETag': etag,
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; sandbox",
    'Cross-Origin-Resource-Policy': 'cross-origin'
  });
  res.end(a.data);
}));

/* ======================================================================
   CUSTOMER API   /api/chat/*
   ==================================================================== */
const chat = express.Router();

chat.get('/status', (req, res) => res.json({ online: isAnyAdminOnline(), hours: CONFIG.BUSINESS_HOURS }));

chat.post('/sessions', newChatLimiter, wrap(async (req, res) => {
  const b = req.body || {};
  const name = clean(b.name, 80), email = clean(b.email, 120).toLowerCase();
  const phone = clean(b.phone, 30), topic = clean(b.topic, 100), first = clean(b.message, CONFIG.MAX_CUSTOMER_TEXT);
  if (name.length < 2) throw new HttpError(400, 'Please enter your full name.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw new HttpError(400, 'Enter a valid email address.');
  if (phone && !/^[+()\-.\s\d]{7,30}$/.test(phone)) throw new HttpError(400, 'Enter a valid phone number.');
  if (!topic) throw new HttpError(400, 'Please choose a topic.');
  const m = b.meta && typeof b.meta === 'object' ? b.meta : {};

  const session = await Session.create({
    user: { name, email, phone }, topic,
    meta: {
      page: httpUrl(m.page), referrer: httpUrl(m.referrer), userAgent: clean(m.userAgent, 300),
      language: clean(m.language, 35), timezone: clean(m.timezone, 64)
    }
  });
  const sid = session._id;
  RT.customerSeen.set(sid, Date.now());
  RT.customerOnline.set(sid, true);

  emitSession(session.toObject());                    // admins get the conversation first...
  const messages = [];
  if (CONFIG.WELCOME_MESSAGE) {
    const w = await systemNote(sid, CONFIG.WELCOME_MESSAGE, { adminOnly: false });
    if (w) messages.push(msgJSON(w.message));
  }
  if (first) {                                        // ...then the first message
    const out = await createMessage(sid, {
      sender: 'user', text: first, attachments: [], clientId: 'first-' + crypto.randomBytes(6).toString('hex'),
      status: isAnyAdminOnline() ? 'delivered' : 'sent'
    });
    if (out) {
      const json = msgJSON(out.message);
      messages.push(json);
      toAdmins({ type: 'message', sessionId: sid, message: json });
    }
  }
  scheduleStats();
  res.status(201).json({ sessionId: sid, token: signCustomer(sid), messages, admin: { online: isAnyAdminOnline() } });
}));

chat.get('/sessions/:id/messages', customerAuth, wrap(async (req, res) => {
  const sid = req.sid, after = Math.max(0, parseInt(req.query.after, 10) || 0);
  const s = await Session.findById(sid).select('status').lean();
  if (!s) throw new HttpError(404, 'Session not found.');
  const base = { sessionId: sid, internal: false, adminOnly: false };
  let msgs;
  if (after > 0) {
    // also re-send admin messages that were never confirmed delivered (closes the poll/send race)
    msgs = await Message.find({ ...base, $or: [{ seq: { $gt: after } }, { sender: 'admin', status: 'sent' }] }).sort({ seq: 1 }).limit(500).lean();
  } else {
    msgs = (await Message.find(base).sort({ seq: -1 }).limit(500).lean()).reverse();
  }
  const updates = after > 0
    ? (await Message.find({ ...base, sender: 'user', seq: { $lte: after } }).sort({ seq: -1 }).limit(100).select('seq status').lean())
        .map(m => ({ id: m.seq, status: m.status }))
    : [];
  if (msgs.some(m => m.sender === 'admin' && m.status === 'sent')) await bumpStatus(sid, 'admin', 'delivered');
  res.json({
    messages: msgs.map(msgJSON), updates,
    admin: { online: isAnyAdminOnline(), typing: RT.typing.admin.has(sid) },
    closed: s.status === 'closed'
  });
}));

chat.post('/sessions/:id/messages', customerAuth, customerMsgLimiter, wrap(async (req, res) => {
  const sid = req.sid, b = req.body || {};
  const text = clean(b.text, CONFIG.MAX_CUSTOMER_TEXT);
  const clientId = clean(b.clientId, 64) || undefined;
  const attachments = await resolveAttachments(sid, b.attachments);
  if (!text && !attachments.length) throw new HttpError(400, 'Message is empty.');
  if (clientId) {
    const dup = await Message.findOne({ sessionId: sid, clientId }).lean();
    if (dup) return res.json({ message: msgJSON(dup) });
  }
  const out = await createMessage(sid, {
    sender: 'user', text, attachments, clientId,
    status: isAnyAdminOnline() ? 'delivered' : 'sent'
  });
  if (!out) {
    const exists = await Session.exists({ _id: sid });
    throw exists ? new HttpError(410, 'This conversation has ended.') : new HttpError(404, 'Session not found.');
  }
  setTyping('customer', sid, false);
  const json = msgJSON(out.message);
  if (!out.duplicate) toAdmins({ type: 'message', sessionId: sid, message: json });
  scheduleStats();
  res.status(201).json({ message: json });
}));

chat.post('/sessions/:id/attachments', customerAuth, customerUploadLimiter, upload.single('file'),
  wrap((req, res) => storeAttachment(req, res, req.sid, 'customer')));

chat.post('/sessions/:id/typing', customerAuth, (req, res) => {
  setTyping('customer', req.sid, !!(req.body && req.body.typing));
  res.json({ ok: true });
});

chat.post('/sessions/:id/read', customerAuth, wrap(async (req, res) => {
  const upTo = Math.max(0, parseInt(req.body && req.body.upToId, 10) || 0);
  await bumpStatus(req.sid, 'admin', 'read', { upTo, from: ['sent', 'delivered'] });
  res.json({ ok: true });
}));

chat.post('/sessions/:id/close', customerAuth, wrap(async (req, res) => {
  await closeSession(req.sid, 'Conversation ended by the customer.');
  res.json({ ok: true });
}));

app.use('/api/chat', chat);

/* ======================================================================
   ADMIN API   /api/admin/*
   ==================================================================== */
const admin = express.Router();
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', CONFIG.BCRYPT_ROUNDS);

admin.post('/login', loginLimiter, wrap(async (req, res) => {
  const b = req.body || {};
  const email = clean(b.email, 120).toLowerCase();
  const password = typeof b.password === 'string' ? b.password : '';
  if (!email || !password || password.length > 200) throw new HttpError(400, 'Enter your email and password.');
  const a = await Admin.findOne({ email, active: true });
  const ok = await bcrypt.compare(password, a ? a.passwordHash : DUMMY_HASH);   // constant-ish time
  if (!a || !ok) throw new HttpError(401, 'Invalid email or password.');
  a.lastLoginAt = new Date();
  await a.save();
  adminState(a._id).lastSeen = Date.now();
  refreshAdminPresence();
  res.json({ token: signAdmin(a, !!b.remember), admin: { id: a._id, name: a.name, email: a.email } });
}));

admin.post('/logout', (req, res) => {
  try {
    const p = verifyToken(bearer(req));
    if (p.sub) { adminState(p.sub).lastSeen = 0; refreshAdminPresence(); }
  } catch { /* already signed out */ }
  res.json({ ok: true });
});

admin.use(adminAuth);

admin.get('/me', (req, res) => res.json({ admin: req.admin }));

admin.post('/presence', (req, res) => {
  adminState(req.admin.id).available = !!(req.body && req.body.online);
  refreshAdminPresence();
  res.json({ ok: true });
});

admin.get('/canned-replies', wrap(async (req, res) => {
  const rows = await Canned.find().sort({ order: 1, _id: 1 }).lean();
  res.json({ replies: rows.map(r => ({ id: r._id, title: r.title, text: r.text })) });
}));

admin.get('/sessions', wrap(async (req, res) => {
  const status = ['open', 'closed'].includes(req.query.status) ? req.query.status : null;
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));
  let offset = 0;
  if (req.query.cursor) {
    const n = parseInt(Buffer.from(String(req.query.cursor), 'base64url').toString(), 10);
    if (Number.isFinite(n) && n > 0) offset = n;
  }
  const filter = {};
  if (status) filter.status = status;
  const q = clean(req.query.q, 80);
  if (q) {
    const rx = new RegExp(escapeRx(q), 'i');
    filter.$or = [{ 'user.name': rx }, { 'user.email': rx }, { 'user.phone': rx }, { topic: rx }, { tags: rx }, { 'lastMessage.text': rx }];
  }
  const rows = await Session.find(filter).sort({ updatedAt: -1, _id: -1 }).skip(offset).limit(limit + 1).lean();
  const more = rows.length > limit;
  if (more) rows.pop();
  res.json({
    sessions: rows.map(sessionJSON),
    nextCursor: more ? Buffer.from(String(offset + limit)).toString('base64url') : null,
    stats: await computeStats()
  });
}));

const findSession = async id => {
  const s = await Session.findById(id).lean();
  if (!s) throw new HttpError(404, 'Conversation not found.');
  return s;
};

admin.get('/sessions/:id', wrap(async (req, res) => res.json({ session: sessionJSON(await findSession(req.params.id)) })));

admin.patch('/sessions/:id', wrap(async (req, res) => {
  await findSession(req.params.id);
  const b = req.body || {}, set = {};
  if (b.priority !== undefined) {
    if (!['normal', 'high'].includes(b.priority)) throw new HttpError(400, 'Invalid priority.');
    set.priority = b.priority;
  }
  if (b.tags !== undefined) {
    if (!Array.isArray(b.tags)) throw new HttpError(400, 'Tags must be a list.');
    set.tags = [...new Set(b.tags.map(t => clean(t, 30)).filter(Boolean))].slice(0, 12);
  }
  const s = Object.keys(set).length
    ? await Session.findByIdAndUpdate(req.params.id, { $set: set }, { new: true }).lean()
    : await findSession(req.params.id);
  emitSession(s);
  res.json({ session: sessionJSON(s) });
}));

admin.post('/sessions/:id/assign', wrap(async (req, res) => {
  const sid = req.params.id;
  await findSession(sid);
  const target = req.body && req.body.adminId;
  let assignedTo = null;
  if (target) {
    const a = (target === 'me' || target === req.admin.id)
      ? req.admin
      : await Admin.findOne({ _id: String(target), active: true }).lean();
    if (!a) throw new HttpError(404, 'That team member was not found.');
    assignedTo = { id: a.id || a._id, name: a.name };
  }
  const s = await Session.findByIdAndUpdate(sid, { $set: { assignedTo } }, { new: true }).lean();
  await systemNote(sid, assignedTo ? `Assigned to ${assignedTo.name} by ${req.admin.name}.` : `Unassigned by ${req.admin.name}.`);
  emitSession(s);
  scheduleStats();
  res.json({ session: sessionJSON(s) });
}));

admin.post('/sessions/:id/close', wrap(async (req, res) => {
  await findSession(req.params.id);
  const s = await closeSession(req.params.id, `Conversation closed by ${req.admin.name}.`);
  res.json({ session: sessionJSON(s || await findSession(req.params.id)) });
}));

admin.post('/sessions/:id/reopen', wrap(async (req, res) => {
  const sid = req.params.id;
  await findSession(sid);
  const s = await Session.findOneAndUpdate({ _id: sid, status: 'closed' }, { $set: { status: 'open' }, $unset: { closedAt: 1 } }, { new: true }).lean();
  if (s) {
    await systemNote(sid, `Conversation reopened by ${req.admin.name}.`);
    emitSession(s);
    scheduleStats();
  }
  res.json({ session: sessionJSON(s || await findSession(sid)) });
}));

admin.get('/sessions/:id/messages', wrap(async (req, res) => {
  const sid = req.params.id, after = Math.max(0, parseInt(req.query.after, 10) || 0);
  const s = await findSession(sid);
  const msgs = after > 0
    ? await Message.find({ sessionId: sid, seq: { $gt: after } }).sort({ seq: 1 }).limit(500).lean()
    : (await Message.find({ sessionId: sid }).sort({ seq: -1 }).limit(500).lean()).reverse();
  const updates = after > 0
    ? (await Message.find({ sessionId: sid, sender: 'admin', internal: false, seq: { $lte: after } })
        .sort({ seq: -1 }).limit(100).select('seq status').lean()).map(m => ({ id: m.seq, status: m.status }))
    : [];
  res.json({
    messages: msgs.map(msgJSON), updates,
    customer: { online: s.status === 'open' && isCustomerOnline(sid), typing: RT.typing.customer.has(sid) },
    closed: s.status === 'closed'
  });
}));

admin.post('/sessions/:id/messages', wrap(async (req, res) => {
  const sid = req.params.id, b = req.body || {};
  const internal = !!b.internal;
  const text = clean(b.text, CONFIG.MAX_ADMIN_TEXT);
  const clientId = clean(b.clientId, 64) || undefined;
  await findSession(sid);
  const attachments = internal ? [] : await resolveAttachments(sid, b.attachments);
  if (!text && !attachments.length) throw new HttpError(400, 'Message is empty.');
  if (clientId) {
    const dup = await Message.findOne({ sessionId: sid, clientId }).lean();
    if (dup) return res.json({ message: msgJSON(dup) });
  }
  const out = await createMessage(sid, { sender: 'admin', adminId: req.admin.id, text, attachments, internal, clientId, status: 'sent' });
  if (!out) throw new HttpError(409, 'Conversation is closed.');

  const json = msgJSON(out.message);
  if (!internal) {
    setTyping('admin', sid, false);
    const reached = toCustomer(sid, { type: 'message', message: json });
    if (reached > 0) {                                  // pushed over a live socket => delivered
      await Message.updateOne({ _id: out.message._id }, { $set: { status: 'delivered' } });
      json.status = 'delivered';
    }
    if (CONFIG.AUTO_ASSIGN_ON_REPLY && !out.session.assignedTo) {
      const assigned = await Session.findOneAndUpdate(
        { _id: sid, assignedTo: null },
        { $set: { assignedTo: { id: req.admin.id, name: req.admin.name } } }, { new: true }).lean();
      if (assigned) emitSession(assigned);
    }
  }
  toAdmins({ type: 'message', sessionId: sid, message: json });
  res.status(201).json({ message: json });
}));

admin.post('/sessions/:id/attachments', upload.single('file'), wrap(async (req, res) => {
  await storeAttachment(req, res, req.params.id, 'admin');
}));

admin.post('/sessions/:id/typing', wrap(async (req, res) => {
  await findSession(req.params.id);
  setTyping('admin', req.params.id, !!(req.body && req.body.typing));
  res.json({ ok: true });
}));

admin.post('/sessions/:id/read', wrap(async (req, res) => {
  const sid = req.params.id;
  const upTo = Math.max(0, parseInt(req.body && req.body.upToId, 10) || 0);
  await findSession(sid);
  await bumpStatus(sid, 'user', 'read', { upTo, from: ['sent', 'delivered'] });
  const unread = await Message.countDocuments({ sessionId: sid, sender: 'user', seq: { $gt: upTo } });
  const s = await Session.findByIdAndUpdate(sid, { $set: { unreadAdmin: unread } }, { new: true }).lean();
  emitSession(s);
  scheduleStats();
  res.json({ ok: true });
}));

app.use('/api/admin', admin);

/* ---- 404 + error handling */
app.use((req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, req, res, next) => { // eslint-disable-line no-unused-vars
  if (res.headersSent) return next(err);
  let status = err.status || 500, msg = err.message;
  if (err.type === 'entity.parse.failed') { status = 400; msg = 'Invalid JSON.'; }
  else if (err.type === 'entity.too.large') { status = 413; msg = 'Request is too large.'; }
  else if (err instanceof multer.MulterError) {
    status = err.code === 'LIMIT_FILE_SIZE' ? 413 : 400;
    msg = err.code === 'LIMIT_FILE_SIZE' ? `That file is larger than ${CONFIG.MAX_FILE_MB} MB.` : 'Invalid upload.';
  } else if (!(err instanceof HttpError)) {
    console.error('[error]', req.method, req.originalUrl, err);
    status = 500; msg = 'Something went wrong on our side. Please try again.';
  }
  res.status(status).json({ error: msg });
});

/* --------------------------------------------------------------- WebSocket */
const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });

function rejectUpgrade(socket, code, text) {
  try { socket.write(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\n\r\n`); } catch { /* ignore */ }
  socket.destroy();
}
function attachCommon(ws, onActivity) {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('error', () => { try { ws.terminate(); } catch { /* ignore */ } });
  ws.on('message', raw => {
    onActivity && onActivity();
    try { const m = JSON.parse(raw.toString()); if (m && m.type === 'ping') ws.send('{"type":"pong"}'); } catch { /* ignore */ }
  });
}

function onAdminSocket(ws, a) {
  const st = adminState(a.id);
  st.sockets.add(ws); st.lastSeen = Date.now();
  RT.adminSockets.add(ws);
  attachCommon(ws, () => { st.lastSeen = Date.now(); });
  ws.on('close', () => {
    st.sockets.delete(ws); RT.adminSockets.delete(ws); st.lastSeen = Date.now();
    refreshAdminPresence();
  });
  refreshAdminPresence();
  computeStats().then(stats => { if (open(ws)) ws.send(JSON.stringify({ type: 'stats', stats })); }).catch(() => {});
}
function onCustomerSocket(ws, sid) {
  let set = RT.customerSockets.get(sid);
  if (!set) { set = new Set(); RT.customerSockets.set(sid, set); }
  set.add(ws);
  attachCommon(ws, () => RT.customerSeen.set(sid, Date.now()));
  ws.on('close', () => {
    set.delete(ws);
    if (!set.size) { RT.customerSockets.delete(sid); RT.customerSeen.delete(sid); }
    refreshCustomerPresence(sid);
  });
  touchCustomer(sid);
}

server.on('upgrade', (req, socket, head) => {
  (async () => {
    let url;
    try { url = new URL(req.url, 'http://localhost'); } catch { return rejectUpgrade(socket, 400, 'Bad Request'); }
    const path = url.pathname.replace(/\/{2,}/g, '/');
    if (!originAllowed(req.headers.origin)) return rejectUpgrade(socket, 403, 'Forbidden');
    if (!dbReady()) return rejectUpgrade(socket, 503, 'Service Unavailable');
    const token = url.searchParams.get('token') || '';

    if (path === '/ws/admin') {
      let a;
      try { a = await adminFromToken(token); } catch { return rejectUpgrade(socket, 401, 'Unauthorized'); }
      return wss.handleUpgrade(req, socket, head, ws => onAdminSocket(ws, a));
    }
    if (path === '/ws/chat') {
      const sid = url.searchParams.get('sessionId') || '';
      try {
        const p = verifyToken(token);
        if (p.role !== 'customer' || p.sid !== sid) throw new Error('mismatch');
      } catch { return rejectUpgrade(socket, 401, 'Unauthorized'); }
      if (!(await Session.exists({ _id: sid }))) return rejectUpgrade(socket, 404, 'Not Found');
      return wss.handleUpgrade(req, socket, head, ws => onCustomerSocket(ws, sid));
    }
    rejectUpgrade(socket, 404, 'Not Found');
  })().catch(() => rejectUpgrade(socket, 500, 'Internal Server Error'));
});

/* ----------------------------------------------------- background maintenance */
const heartbeat = setInterval(() => {                    // drop dead sockets (proxies silently cut them)
  for (const ws of wss.clients) {
    if (!ws.isAlive) { ws.terminate(); continue; }
    ws.isAlive = false;
    try { ws.ping(); } catch { /* ignore */ }
  }
}, 30000);

const presenceSweep = setInterval(() => {                // expire polling-only clients
  const now = Date.now();
  for (const sid of [...RT.customerOnline.keys()]) refreshCustomerPresence(sid);
  for (const [sid, ts] of RT.customerSeen) if (now - ts > 120000) RT.customerSeen.delete(sid);
  refreshAdminPresence();
}, 5000);

async function maintenance() {
  if (!dbReady()) return;
  try {
    if (CONFIG.AUTO_CLOSE_HOURS > 0) {
      const cutoff = new Date(Date.now() - CONFIG.AUTO_CLOSE_HOURS * 3600000);
      const stale = await Session.find({ status: 'open', updatedAt: { $lt: cutoff } }).select('_id').limit(100).lean();
      for (const s of stale) if (!isCustomerOnline(s._id)) await closeSession(s._id, 'Closed automatically after inactivity.');
    }
    if (CONFIG.RETENTION_DAYS > 0) {
      const cutoff = new Date(Date.now() - CONFIG.RETENTION_DAYS * 86400000);
      const old = (await Session.find({ status: 'closed', closedAt: { $lt: cutoff } }).select('_id').limit(200).lean()).map(s => s._id);
      if (old.length) {
        await Promise.all([
          Message.deleteMany({ sessionId: { $in: old } }),
          Attachment.deleteMany({ sessionId: { $in: old } }),
          Session.deleteMany({ _id: { $in: old } })
        ]);
        log(`[retention] deleted ${old.length} closed conversation(s)`);
      }
    }
  } catch (e) { console.error('[maintenance]', e.message); }
}
const maintenanceTimer = setInterval(maintenance, 3600000);

let keepAliveTimer;
if (CONFIG.KEEP_ALIVE_URL) {
  keepAliveTimer = setInterval(() => { fetch(`${CONFIG.KEEP_ALIVE_URL}/api/health`).catch(() => {}); }, 10 * 60000);
}

/* ------------------------------------------------------------ DB + startup */
async function seed() {
  if (CONFIG.ADMIN_EMAIL && CONFIG.ADMIN_PASSWORD) {
    const existing = await Admin.findOne({ email: CONFIG.ADMIN_EMAIL });
    const hash = () => bcrypt.hash(CONFIG.ADMIN_PASSWORD, CONFIG.BCRYPT_ROUNDS);
    if (!existing) {
      await Admin.create({ name: CONFIG.ADMIN_NAME, email: CONFIG.ADMIN_EMAIL, passwordHash: await hash() });
      log(`[seed] created admin account ${CONFIG.ADMIN_EMAIL}`);
    } else if (CONFIG.ADMIN_RESET_PASSWORD) {
      existing.passwordHash = await hash(); existing.name = CONFIG.ADMIN_NAME; existing.active = true;
      await existing.save();
      log(`[seed] reset password for ${CONFIG.ADMIN_EMAIL} (set ADMIN_RESET_PASSWORD=false now)`);
    }
  } else if (!(await Admin.countDocuments())) {
    console.warn('[warn] No admin exists. Set ADMIN_EMAIL and ADMIN_PASSWORD to create one.');
  }
  if (!(await Canned.countDocuments())) {
    await Canned.insertMany(DEFAULT_CANNED.map((c, i) => ({ ...c, order: i })));
    log('[seed] inserted default canned replies');
  }
}

async function connectDb() {
  for (let attempt = 1; ; attempt++) {
    try {
      await mongoose.connect(CONFIG.MONGODB_URI, {
        dbName: CONFIG.MONGODB_DB, serverSelectionTimeoutMS: 10000, maxPoolSize: 20, retryWrites: true
      });
      log(`[db] connected to MongoDB Atlas (${CONFIG.MONGODB_DB})`);
      await Promise.all([Admin, Session, Message, Attachment, Canned].map(m => m.init()));   // build indexes
      await seed();
      return;
    } catch (e) {
      console.error(`[db] connection attempt ${attempt} failed: ${e.message}`);
      if (/bad auth|authentication failed/i.test(e.message)) console.error('[db] Check the username/password in MONGODB_URI.');
      if (/ENOTFOUND|querySrv|ETIMEDOUT|ECONNREFUSED|whitelist|IP/i.test(e.message)) console.error('[db] In Atlas > Network Access, allow 0.0.0.0/0 (or Render\'s IPs).');
      try { await mongoose.disconnect(); } catch { /* ignore */ }
      await sleep(Math.min(30000, 2000 * attempt));
    }
  }
}
mongoose.connection.on('disconnected', () => console.warn('[db] disconnected'));
mongoose.connection.on('reconnected', () => log('[db] reconnected'));

// Bind the port first so the host sees a healthy process while Atlas connects.
server.listen(CONFIG.PORT, () => {
  log(`[server] listening on :${CONFIG.PORT} (${CONFIG.NODE_ENV})`);
  connectDb();
});

let shuttingDown = false;
async function shutdown(sig) {
  if (shuttingDown) return;
  shuttingDown = true;
  log(`[server] ${sig} received, shutting down`);
  [heartbeat, presenceSweep, maintenanceTimer, keepAliveTimer, statsTimer].forEach(t => t && clearInterval(t));
  for (const ws of wss.clients) { try { ws.close(1001, 'server restarting'); } catch { /* ignore */ } }
  server.close(async () => {
    try { await mongoose.disconnect(); } catch { /* ignore */ }
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 8000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('unhandledRejection', e => console.error('[unhandledRejection]', e));
process.on('uncaughtException', e => console.error('[uncaughtException]', e));
