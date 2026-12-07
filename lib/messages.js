'use strict';
// Human explanations for each finding, in Arabic and English, with the fix for Node code.

const TEXT = {
  'nosql-operator': {
    ar: 'حد بعت أمر MongoDB ({detail}) مكان قيمة عادية في {location}. ده ممكن يخلّيه يدخل من غير باسورد، أو يقرا بيانات مش بتاعته.',
    en: 'A MongoDB operator ({detail}) was sent where a plain value was expected in {location}. This can bypass a login or read other users\' data.',
    fix_ar: 'حوّل القيمة لنص قبل الـ query: String(req.body.password)، أو اتأكد بـ zod/joi إن نوعها string، وارفض أي object.',
  },
  'regex-dos': {
    ar: 'القيمة في {location} فيها نمط regex ممكن يعلّق قاعدة البيانات أو السيرفر (ReDoS).',
    en: 'The value in {location} contains a regex pattern that can stall the database or server (ReDoS).',
    fix_ar: 'اعمل escape لكلام اليوزر قبل ما تحطه في $regex أو new RegExp: value.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&").',
  },
  xss: {
    ar: 'القيمة في {location} فيها كود HTML/JavaScript ممكن يشتغل في متصفح أي حد يشوفها (XSS). ده ممكن يسرق جلسات المستخدمين أو يعمل حاجات باسمهم.',
    en: 'The value in {location} contains HTML/JavaScript that would run in the browser of anyone who views it (XSS). This can steal sessions or act on behalf of users.',
    fix_ar: 'اعرض كلام اليوزر كنص مش HTML (escape)، وفي React متستخدمش dangerouslySetInnerHTML، ولو لازم HTML نضّفه بـ DOMPurify.',
  },
  'nosql-injection': {
    ar: 'أمر MongoDB ({detail}) جه من اليوزر ووصل فعلًا جوه الـ query في {location}. دي ثغرة حقيقية مش مجرد محاولة: الكود بيحط كلام اليوزر في الـ query زي ما هو.',
    en: 'A MongoDB operator ({detail}) from the user actually reached the query in {location}. This is a real vulnerability, not just an attempt: the code puts user input into the query as is.',
    fix_ar: 'حوّل القيمة لـ String قبل ما تحطها في الـ filter، وفي Mongoose فعّل mongoose.set("sanitizeFilter", true)، ومتبنيش الـ filter من object جاي من اليوزر مباشرة.',
  },
  'js-injection': {
    ar: 'كلام من اليوزر اتحط جوه كود JavaScript بيتنفذ على قاعدة البيانات ({detail}) في {location}. ده بيدّي المهاجم قدرة يشغّل كود على السيرفر بتاع MongoDB.',
    en: 'User text was placed inside JavaScript that MongoDB executes ({detail}) in {location}. This lets an attacker run code on the database server.',
    fix_ar: 'متستخدمش $where أو $function مع كلام اليوزر؛ استخدم operators عادية زي $eq و$in.',
  },
  'sql-injection': {
    ar: 'كلام اليوزر غيّر شكل جملة SQL نفسها ({detail}) في {location}. ده معناه إن الكود بيلزق كلام اليوزر في الـ SQL، والمهاجم يقدر يقرا أو يمسح أي داتا.',
    en: 'User input changed the structure of the SQL statement itself ({detail}) in {location}. The code pastes user input into SQL, so an attacker can read or delete any data.',
    fix_ar: 'استخدم parameters بدل template string: db.query("... WHERE name = $1", [value]) أو "?" في mysql2 وsqlite، أو استخدم الـ ORM.',
  },
  'command-injection': {
    ar: 'كلام اليوزر غيّر شكل أمر بيتنفذ على السيرفر ({detail}) في {location}. المهاجم يقدر يشغّل أي أمر على السيرفر: يقرا ملفات، يمسح، أو ياخد تحكم كامل.',
    en: 'User input changed the shape of a command run on the server ({detail}) in {location}. An attacker can run any command: read files, delete data or take over the server.',
    fix_ar: 'متستخدمش exec ولا shell: true مع كلام اليوزر. استخدم execFile("convert", [name]) بـ array، ولو اليوزر بيبعت اسم ملف حط "--" قبله عشان مايتقريش كـ option.',
  },
  'path-traversal': {
    ar: 'كلام اليوزر خلّى مسار ملف يطلع برا الفولدر المسموح ({detail}) في {location}. المهاجم يقدر يقرا ملفات زي .env أو /etc/passwd، أو يكتب ويمسح ملفات مش بتاعته.',
    en: 'User input made a file path leave the intended folder ({detail}) in {location}. An attacker can read files such as .env or /etc/passwd, or write and delete files.',
    fix_ar: 'خد اسم الملف بس: path.basename(name)، وبعد ما تبني المسار اتأكد إنه لسه جوه الفولدر: path.resolve(base, name).startsWith(path.resolve(base) + path.sep). والأحسن تخزّن الملفات بـ id من عندك.',
  },
  ssrf: {
    ar: 'رابط أو host جاي من اليوزر خلّى السيرفر يتصل بعنوان داخلي ({detail}). المهاجم يقدر يوصل لخدمات جوه السيرفر أو الشبكة، أو يسرق مفاتيح السحابة من الـ metadata.',
    en: 'A URL or host from the user made the server connect to an internal address ({detail}). An attacker can reach internal services or steal cloud credentials from the metadata service.',
    fix_ar: 'اسمح بس بالـ hosts اللي محتاجها (allowlist)، وارفض أي عنوان داخلي بعد ما الـ DNS يتحل، واقفل الـ redirects (redirect: "manual") أو افحص كل redirect.',
  },
};

function explain(finding) {
  const text = TEXT[finding.kind];
  if (!text) return { ar: finding.kind, en: finding.kind, fix_ar: '' };
  const fill = (s) => s.replaceAll('{detail}', finding.detail).replaceAll('{location}', finding.location);
  return { ar: fill(text.ar), en: fill(text.en), fix_ar: text.fix_ar };
}

module.exports = { explain, KINDS: Object.keys(TEXT) };
