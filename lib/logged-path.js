'use strict';
// The path as it is logged. A link that resets a password or accepts an invitation carries its secret in the path, and a log is
// read by more people than the link was sent to. What follows such a word becomes ***, and so does a part that looks random.
// Numbers, names and slugs stay. The checks and onFinding still get the real path.
const HIDDEN = '***';
const LONGEST_READ = 1000;
const LONGEST_LOGGED = 300;
const BEFORE_A_SECRET = /(?:^|[-_.])(?:resets?|tokens?|verify|verification|confirm|confirmation|activate|activation|invite|invites|invitations?|magic[-_]?link|unsubscribe|recover|recovery|secrets?|otp|api[-_]?keys?|sessions?)(?:$|[-_.])/i;
const UUID = /[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/i;
const RUNS = /[A-Za-z0-9]{6,}/g;
const TURNS = /[A-Za-z]+|[0-9]+/g;
const LONG = 16; // a secret in one piece, or the shortest written with - and _ in between

const looksRandom = (part) => {
  const text = part.replace(/%[0-9A-Fa-f]{2}|[^\0-\x7F]/gu, '-'); // a letter of another alphabet
  return UUID.test(text) || (text.match(RUNS) || []).some((run) => {
    const turns = run.match(TURNS).length; // letters and numbers take turns more often than in "iphone15pro"
    return turns > 1 && (run.length >= LONG || (turns > 3 && text.length >= LONG));
  });
};
const comesBefore = (part) => BEFORE_A_SECRET.test(part.replace(/([a-z])([A-Z])/g, '$1-$2'));

/** hidePaths: ['/share/*']: what stands in the place of * is hidden too. Returns (path) => the path to log. */
function hider(hidePaths = []) {
  if (!Array.isArray(hidePaths) || !hidePaths.every((rule) => typeof rule === 'string' && rule[0] === '/')) {
    throw new Error("hidePaths looks like ['/share/*']");
  }
  const rules = hidePaths.map((rule) => rule.split('/'));
  return (path) => {
    const parts = String(path).slice(0, LONGEST_READ).split('/');
    const named = rules.filter((rule) => rule.length === parts.length && rule.every((one, i) => one === '*' || one === parts[i]));
    let after = false;
    return parts.map((part, i) => {
      const word = comesBefore(part);
      const hide = part !== '' && (named.some((rule) => rule[i] === '*') || looksRandom(part) || (after && !word));
      after ||= word;
      return hide ? HIDDEN : part;
    }).join('/').slice(0, LONGEST_LOGGED);
  };
}

module.exports = { hider };
