require('dotenv').config();
const express = require('express'), cors = require('cors'), nodemailer = require('nodemailer'), crypto = require('crypto');
const { GMAIL_USER, GMAIL_APP_PASSWORD } = process.env;
if (!GMAIL_USER || !GMAIL_APP_PASSWORD || GMAIL_APP_PASSWORD === 'xxxx') {
  console.error('Set GMAIL_USER and GMAIL_APP_PASSWORD in .env'); process.exit(1);
}
const app = express(), otps = new Map(), lastSent = new Map();
let sent = []; // send times, for an hourly cap
// "null" is the origin of an HTML file opened from disk
app.use(cors({ origin: ['null', 'http://localhost:3000', 'http://127.0.0.1:5500'] }));
app.use(express.json({ limit: '5kb' }));
const mail = nodemailer.createTransport({ service: 'gmail', auth: { user: GMAIL_USER, pass: GMAIL_APP_PASSWORD.replace(/\s/g, '') } });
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
    await mail.sendMail({
      from: `"MedReg Intelligence" <${GMAIL_USER}>`, to: email,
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
    fail(res, 500, 'Email could not be sent. Check the App Password in .env.');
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

app.listen(3000, '127.0.0.1', () => console.log('OTP server on http://localhost:3000'));
