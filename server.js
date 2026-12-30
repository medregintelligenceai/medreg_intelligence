require('dotenv').config();
const express = require('express'), cors = require('cors'), crypto = require('crypto');
const { BREVO_API_KEY, GMAIL_USER, GEMINI_API_KEY, OWNER_EMAIL } = process.env;
if (!BREVO_API_KEY || !GMAIL_USER) {
  console.error('Set BREVO_API_KEY and GMAIL_USER'); process.exit(1);
}
const app = express(), otps = new Map(), lastSent = new Map();
let sent = [];
app.use(cors());
app.use(express.json({ limit: '25mb' }));
app.use(express.static(__dirname));
app.get('/', (req, res) => res.sendFile(__dirname + '/MedReg_Intelligence.html'));

async function sendMail({ to, subject, text, html, attachments }) {
  const body = {
    sender: { name: 'MedReg Intelligence', email: GMAIL_USER },
    to: (Array.isArray(to) ? to : [to]).map(email => ({ email })),
    subject, textContent: text, htmlContent: html
  };
  if (attachments && attachments.length) body.attachment = attachments;
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body)
  });
  if (!r.ok) throw new Error('Brevo ' + r.status + ': ' + await r.text());
}
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const clean = v => String(v || '').trim().toLowerCase();
const fail = (res, code, error) => res.status(code).json({ ok: false, error });
const validEmail = e => /^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(e);

app.post('/send-otp', async (req, res) => {
  const email = clean(req.body.email), now = Date.now();
  if (!validEmail(email)) return fail(res, 400, 'Invalid email address.');
  if (now - (lastSent.get(email) || 0) < 60000) return fail(res, 429, 'Please wait 60 seconds before requesting another OTP.');
  sent = sent.filter(t => now - t < 3600000);
  if (sent.length >= 30) return fail(res, 429, 'Hourly email limit reached. Try later.');
  lastSent.set(email, now); sent.push(now);
  const otp = String(crypto.randomInt(100000, 1000000));
  try {
    await sendMail({ to: email,
      subject: 'MedReg Intelligence - Your OTP Code',
      text: `Your MedReg Intelligence OTP is ${otp}. It expires in 10 minutes.`,
      html: `<div style="font-family:Segoe UI,Arial,sans-serif;max-width:480px;margin:auto;border:1px solid #e5e7eb">
<div style="background:#8B1E24;color:#fff;padding:20px"><b style="font-size:20px">&#10010; MedReg Intelligence</b><br><small>SMARTER COMPLIANCE, SAFER HEALTHCARE.</small></div>
<div style="padding:24px;color:#111"><p>Your one-time sign-in code:</p>
<p style="font-size:36px;letter-spacing:10px;color:#8B1E24;font-weight:700;text-align:center">${otp}</p>
<p>It expires in 10 minutes. Do not share it. If you did not request it, ignore this email.</p></div></div>`
    });
    otps.set(email, { h: hash(otp), exp: Date.now() + 600000, tries: 0 });
    res.json({ ok: true });
  } catch (e) {
    console.error('Mail error:', e.message); lastSent.delete(email);
    fail(res, 500, 'Email could not be sent. Try again later.');
  }
});

app.post('/verify-otp', (req, res) => {
  const email = clean(req.body.email), rec = otps.get(email);
  if (!rec || Date.now() > rec.exp) { otps.delete(email); return fail(res, 400, 'OTP expired. Request a new one.'); }
  if (hash(String(req.body.otp || '')) !== rec.h) {
    if (++rec.tries >= 5) { otps.delete(email); return fail(res, 429, 'Too many wrong attempts. Request a new OTP.'); }
    return fail(res, 400, 'Wrong OTP. Try again.');
  }
  otps.delete(email); res.json({ ok: true });
});

// AI verification: documents + equipment photos (OCR included via Gemini)
app.post('/api/verify', async (req, res) => {
  if (!GEMINI_API_KEY) return fail(res, 500, 'GEMINI_API_KEY is not set on the server.');
  const { device = {}, files = [], mode = 'full' } = req.body || {};
  if (!Array.isArray(files) || !files.length) return fail(res, 400, 'No files received.');
  if (files.length > 15) return fail(res, 400, 'Maximum 15 files at a time.');

  const prompt = `You are a medical device compliance verification expert for India (CDSCO).
Device details given by user: ${JSON.stringify(device)}
Mode: ${mode} ("instant" = check only whether this single file is readable/correct type; "full" = complete verification).

Read every attached file, including scanned PDFs and photos (OCR). Check:
1. Model, manufacturer and serial number match across documents and equipment photo label.
2. CE / FDA / CDSCO markings visible on label/photo where applicable.
3. Signature and seal visible on documents where expected.
4. Issue date and expiry date of each document; flag expired documents.
5. Photo quality: if equipment photo is blurry/unreadable, say retake photo, do not reject only for blur.
6. Duplicate documents uploaded more than once.
7. Missing documents for this device type/class.
Never invent values you cannot read; write "Not readable" instead.

Reply ONLY with valid JSON in this exact shape:
{"decision":"SELECTED or REJECTED or RETAKE_PHOTO","score":0,
"summary_en":"","summary_ta":"",
"extracted":{"model":"","manufacturer":"","serial":"","markings":[]},
"documents":[{"name":"","type":"","status":"OK or PROBLEM or EXPIRED or NOT_READABLE","expiry_date":"YYYY-MM-DD or empty","reason_en":"","reason_ta":""}],
"missing_documents":[],"problems_en":[],"problems_ta":[],
"expiry_alerts":[{"document":"","expiry_date":"YYYY-MM-DD"}]}`;

  const parts = [{ text: prompt }];
  for (const f of files) {
    if (!f.data || !f.mimeType) continue;
    parts.push({ text: `File name: ${f.name || 'file'} (kind: ${f.kind || 'document'})` });
    parts.push({ inlineData: { mimeType: f.mimeType, data: f.data } });
  }

  try {
    const model = process.env.GEMINI_MODEL || 'gemini-2.5-flash';
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-goog-api-key': GEMINI_API_KEY },
      body: JSON.stringify({
        contents: [{ parts }],
        generationConfig: { responseMimeType: 'application/json', temperature: 0.1 }
      })
    });
    if (!r.ok) throw new Error('Gemini ' + r.status + ': ' + await r.text());
    const data = await r.json();
    const text = data.candidates?.[0]?.content?.parts?.map(p => p.text || '').join('') || '{}';
    res.json({ ok: true, result: JSON.parse(text) });
  } catch (e) {
    console.error('Verify error:', e.message);
    fail(res, 500, 'AI verification failed. Try again.');
  }
});

// Report email to applicant + owner, with calendar (.ics) / PDF attachments
app.post('/api/report', async (req, res) => {
  const { applicantEmail, subject, html, text, attachments = [] } = req.body || {};
  const to = [clean(applicantEmail), clean(OWNER_EMAIL || GMAIL_USER)].filter(validEmail);
  if (!to.length) return fail(res, 400, 'No valid email to send report.');
  try {
    await sendMail({
      to: [...new Set(to)],
      subject: subject || 'MedReg Intelligence - Verification Report',
      text: text || 'Your verification report is attached / included.',
      html: html || '<p>Your verification report is ready.</p>',
      attachments: attachments.filter(a => a.name && a.content).slice(0, 5)
    });
    res.json({ ok: true, sentTo: [...new Set(to)] });
  } catch (e) {
    console.error('Report mail error:', e.message);
    fail(res, 500, 'Report email could not be sent.');
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log('MedReg server on port ' + PORT));
