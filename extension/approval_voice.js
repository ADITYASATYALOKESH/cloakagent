// Turns a spoken approval answer into a decision.
//
// Anything that sounds like a refusal denies. Only a phrase that is an approval
// from start to end approves; everything else returns null and asks again. So
// "don't allow", or a stray "yes" in a sentence, can never release a password.

const REFUSAL =
  /\b(no|nope|not|never|dont|cant|cannot|wont|\w+n't|deny|reject|decline|refuse|disallow|cancel|block|stop)\b/;

const YES = "(?:(?:yes|ok|okay) )?";
const SCOPE = `^${YES}(?:(?:allow|approve) )?(?:for )?(?:(?:a|the|this) )?`;
const DAY = new RegExp(`${SCOPE}(?:day|24 ?h|24 hours?|twenty four hours?)$`);
const SESSION = new RegExp(`${SCOPE}session$`);
const ONCE = new RegExp(
  `^(?:yes|ok|okay|${YES}(?:allow|approve|confirm|proceed)(?: (?:it|this))?(?: once)?)$`
);

export function parseApprovalCommand(transcript, rememberable) {
  const t = transcript
    .toLowerCase()
    .replace(/\u2019/g, "'")
    .replace(/[^a-z0-9' ]+/g, " ")
    .replace(/\bplease\b/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (REFUSAL.test(t)) return { decision: "deny" };
  if (DAY.test(t)) {
    return rememberable
      ? { decision: "day" }
      : { error: "24h grant is not allowed for this action. Say allow once or deny." };
  }
  if (SESSION.test(t)) {
    return rememberable
      ? { decision: "session" }
      : { error: "Session grant is not allowed for this action. Say allow once or deny." };
  }
  if (ONCE.test(t)) return { decision: "once" };
  return null;
}
