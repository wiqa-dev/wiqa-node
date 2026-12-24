'use strict';
// Monthly report in Arabic for a site owner, built from Wiqa's events file.
//
// Turn the events file on in the middleware:
//   app.use(wiqa.express({ mode: 'block', eventsFile: '/var/log/wiqa/events.jsonl' }));
// Then, once a month:
//   npx wiqa report /var/log/wiqa/events.jsonl --month 2026-12 --site "متجر الريحان" -o report.html
// The HTML is one self-contained page: open it, print it to PDF, send it. It holds counts, kinds, paths and
// dates only; Wiqa never records what the attacker typed, so the report cannot leak it either.
// The page is the same one wiqa-python makes from the same file.
const fs = require('node:fs');
const readline = require('node:readline');

const KIND_AR = {
  'nosql-operator': 'حقن أوامر MongoDB',
  'nosql-injection': 'حقن أوامر MongoDB',
  'js-injection': 'تشغيل كود جوه قاعدة البيانات',
  'regex-dos': 'محاولة تعليق السيرفر',
  xss: 'زرع كود في الصفحات (XSS)',
  'sql-injection': 'حقن أوامر SQL',
  'command-injection': 'تشغيل أوامر على السيرفر',
  'path-traversal': 'فتح ملفات ممنوعة',
  ssrf: 'استغلال السيرفر للوصول للشبكة الداخلية',
  idor: 'فتح بيانات مستخدم تاني',
  'brute-force': 'تخمين باسوردات',
  'unsafe-deserialization': 'بيانات بتشغّل كود',
  'template-injection': 'كود جوه القوالب',
  'xml-external-entity': 'XML بيقرا ملفات',
  'malicious-upload': 'ملف مرفوع متنكر',
  'cross-site-request': 'طلب من موقع تاني باسم المستخدم',
  'error-leak': 'صفحة خطأ بتكشف تفاصيل',
  misconfig: 'إعداد خطر',
  'weak-password-hash': 'تخزين باسوردات ضعيف',
  'jwt-misuse': 'إعداد توكن ضعيف',
  ban: 'حظر مؤقت لعنوان',
};
const WEAKNESS_KINDS = new Set(['error-leak', 'misconfig', 'weak-password-hash', 'jwt-misuse']);
const TOP = 8;
const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/;

/** A count per key that remembers first-seen order, like Python's Counter. */
class Counter extends Map {
  add(key, by = 1) { this.set(key, (this.get(key) || 0) + by); }
  /** The n most common entries; ties keep first-seen order. */
  mostCommon(n) { return [...this.entries()].sort((a, b) => b[1] - a[1]).slice(0, n); }
}

function emptySummary(month) {
  return {
    month, attacks: 0, blocked: 0, bans: 0, attackers: new Set(),
    kinds: new Counter(), paths: new Counter(), days: new Counter(), weaknesses: new Counter(),
  };
}

/** Events from a JSON-lines file; lines that are not an event are skipped. */
async function* readEvents(file) {
  const lines = readline.createInterface({ input: fs.createReadStream(file, { encoding: 'utf8' }), crlfDelay: Infinity });
  for await (const line of lines) {
    let event;
    try { event = JSON.parse(line); } catch { continue; }
    if (event && typeof event === 'object' && !Array.isArray(event) && typeof event.time === 'string') yield event;
  }
}

/** Adds one event to the summary when it belongs to the summary's month. */
function addEvent(summary, event) {
  if (!event.time.startsWith(summary.month)) return;
  const kind = String(event.kind ?? '');
  const action = String(event.action ?? '');
  if (kind === 'ban') { if (action === 'banned') summary.bans += 1; return; }
  if (WEAKNESS_KINDS.has(kind)) { summary.weaknesses.add(kind); return; }
  summary.attacks += 1;
  if (action === 'blocked' || event.detail === 'login-locked') summary.blocked += 1;
  summary.kinds.add(kind);
  summary.paths.add(String(event.path ?? '-'));
  summary.days.add(event.time.slice(0, 10));
  if (event.ip !== undefined && event.ip !== null && event.ip !== '-') summary.attackers.add(String(event.ip));
}

function summarize(events, month) {
  const summary = emptySummary(month);
  for (const event of events) addEvent(summary, event);
  return summary;
}

async function summarizeFile(file, month) {
  const summary = emptySummary(month);
  for await (const event of readEvents(file)) addEvent(summary, event);
  return summary;
}

function escapeHtml(text) {
  return String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
}

const num = (n) => n.toLocaleString('en-US');

function bars(counter, label = {}) {
  if (!counter.size) return '<p class="empty">مفيش.</p>';
  const top = counter.mostCommon(TOP);
  const peak = top[0][1];
  return top.map(([key, count]) => {
    const name = escapeHtml(label[key] ?? key);
    const width = Math.max(2, Math.round((100 * count) / peak));
    return `<div class="row"><span class="name">${name}</span><span class="bar">`
      + `<i style="width:${width}%"></i></span><b>${num(count)}</b></div>`;
  }).join('\n');
}

function render(summary, site) {
  const [year, month] = summary.month.split('-');
  const monthLabel = `${month} / ${year}`;
  const busiest = summary.days.mostCommon(1);
  const busiestText = busiest.length ? `أكتر يوم: ${busiest[0][0]} (${num(busiest[0][1])} محاولة)` : '';
  const verdict = summary.attacks
    ? `الشهر ده وقاء اتعامل مع ${num(summary.attacks)} محاولة على موقعك، `
      + `ووقف منهم ${num(summary.blocked)} قبل ما يوصلوا للكود أو لقاعدة البيانات.`
    : 'الشهر ده مفيش ولا محاولة هجوم اتسجلت على موقعك.';
  const weak = [...summary.weaknesses.keys()].map((k) => `<li>${escapeHtml(KIND_AR[k] ?? k)}</li>`).join('') || '<li>مفيش.</li>';
  const days = new Counter([...summary.days.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)));
  const siteText = escapeHtml(site);
  return `<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>تقرير وقاء: ${siteText} ${monthLabel}</title>
<style>
body{font-family:"Segoe UI",Tahoma,"Noto Sans Arabic",sans-serif;color:#14171c;max-width:760px;margin:40px auto;
padding:0 24px;line-height:1.7}
h1{font-size:26px;margin:0}.sub{color:#5b6470;margin:4px 0 28px}
.verdict{font-size:18px;border-inline-start:4px solid #0f7b5f;padding:8px 16px;background:#f1f7f4}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:28px 0}
.stat{border:1px solid #dfe3e8;border-radius:8px;padding:14px}.stat b{display:block;font-size:26px}
.stat span{color:#5b6470;font-size:13px}h2{font-size:18px;margin:32px 0 12px}
.row{display:grid;grid-template-columns:220px 1fr 70px;gap:12px;align-items:center;margin:6px 0;font-size:14px}
.name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.bar{background:#eef0f3;height:10px;border-radius:5px}
.bar i{display:block;height:100%;background:#0f7b5f;border-radius:5px}b{font-variant-numeric:tabular-nums}
.empty{color:#5b6470}footer{margin-top:40px;color:#5b6470;font-size:13px;border-top:1px solid #dfe3e8;padding-top:12px}
@media print{body{margin:0}}
</style></head><body>
<h1>تقرير الحماية الشهري</h1>
<p class="sub">${siteText} · شهر ${monthLabel}</p>
<p class="verdict">${verdict}</p>
<div class="stats">
<div class="stat"><b>${num(summary.attacks)}</b><span>محاولة هجوم</span></div>
<div class="stat"><b>${num(summary.blocked)}</b><span>اتوقفت</span></div>
<div class="stat"><b>${num(summary.attackers.size)}</b><span>عنوان مختلف حاول</span></div>
<div class="stat"><b>${num(summary.bans)}</b><span>عنوان اتحظر مؤقتًا</span></div>
</div>
<h2>نوع المحاولات</h2>
${bars(summary.kinds, KIND_AR)}
<h2>أكتر الصفحات اللي اتهاجمت</h2>
${bars(summary.paths)}
<h2>المحاولات على مدار الشهر</h2>
${bars(days)}
<p class="sub">${busiestText}</p>
<h2>نقط ضعف في الكود محتاجة تتصلح</h2>
<ul>${weak}</ul>
<footer>اتعمل بواسطة وقاء. التقرير فيه أعداد وأنواع بس: وقاء مبيسجلش اللي المهاجم كتبه ولا بيانات عملائك،
وكل ده فضل على السيرفر بتاعك.</footer>
</body></html>
`;
}

const USAGE = `usage: npx wiqa report EVENTS_FILE [--month YYYY-MM] [--site NAME] [-o OUTPUT]

Makes the Arabic monthly report from the events file the middleware writes (eventsFile option).
  --month   YYYY-MM (default: this month)
  --site    site name shown in the report (default: موقعك)
  -o        output file (default: wiqa-report.html)`;

function thisMonth() {
  const now = new Date();
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
}

function parseArgs(argv) {
  const args = { events: null, month: thisMonth(), site: 'موقعك', output: 'wiqa-report.html' };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const value = () => {
      const next = argv[i + 1];
      if (next === undefined) throw new Error(`${arg} needs a value`);
      i += 1;
      return next;
    };
    if (arg === '--month') args.month = value();
    else if (arg === '--site') args.site = value();
    else if (arg === '-o' || arg === '--output') args.output = value();
    else if (arg === '-h' || arg === '--help') args.help = true;
    else if (arg.startsWith('-')) throw new Error(`unknown option ${arg}`);
    else if (args.events === null) args.events = arg;
    else throw new Error(`unexpected argument ${arg}`);
  }
  return args;
}

/** The `wiqa report` command. Returns the exit code; output goes to the given streams. */
async function main(argv, { out = process.stdout, err = process.stderr } = {}) {
  let args;
  try { args = parseArgs(argv); } catch (e) { err.write(`${e.message}\n${USAGE}\n`); return 2; }
  if (args.help) { out.write(`${USAGE}\n`); return 0; }
  if (!args.events) { err.write(`${USAGE}\n`); return 2; }
  if (!MONTH.test(args.month)) { err.write('--month must look like 2026-12\n'); return 2; }
  if (!fs.existsSync(args.events)) { err.write(`no events file at ${args.events}\n`); return 2; }
  const summary = await summarizeFile(args.events, args.month);
  fs.writeFileSync(args.output, render(summary, args.site), 'utf8');
  out.write(`${args.output}: ${summary.attacks} attempts, ${summary.blocked} blocked\n`);
  return 0;
}

module.exports = { main, summarize, summarizeFile, render, readEvents, KIND_AR };
