require('dotenv').config();
const express = require('express'), cors = require('cors'), crypto = require('crypto');
const { BREVO_API_KEY, GMAIL_USER } = process.env;
if (!BREVO_API_KEY || !GMAIL_USER) {
  console.error('Set BREVO_API_KEY and GMAIL_USER in .env'); process.exit(1);
}
const app = express(), otps = new Map(), lastSent = new Map();
let sent = [];
app.use(cors());
app.use(express.json({ limit: '5kb' }));
app.use(express.static(__dirname));
app.get('/', (req, res) => res.sendFile(__dirname + '/MedReg_Intelligence.html'));
async function sendMail({ to, subject, text, html }) {
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': BREVO_API_KEY, 'Content-Type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      sender: { name: 'MedReg Intelligence', email: GMAIL_USER },
      to: [{ email: to }], subject, textContent: text, htmlContent: html
    })
  });
  if (!r.ok) throw new Error('Brevo ' + r.status + ': ' + await r.text());
}
const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const clean = v => String(v || '').trim().toLowerCase();
const fail = (res, code, error) => res.status(code).json({ ok: false, error });

app.post('/send-otp', async (req, res) => {
  const email = clean(req.body.email), now = Date.now();
  if (!/^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]+$/.test(email)) return fail(res, 400, 'Invalid email address.');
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

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => console.log('MedReg server on port ' + PORT));