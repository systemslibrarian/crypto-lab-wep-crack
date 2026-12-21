/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/packet-forgery.ts';
export const testFile = 'src/challenge/packet-forgery.test.ts';

const contract = 'pins the limits, the sizes and the four values that info() discloses';
const published = 'judges the packets made with RFC 6229, OpenSSL and gzip as those tools require';
const fresh = 'is won by the lab’s own forgery in fresh games, and never without the ICV repair';
const newGame = 'sends a new key, IV, amount, account, note and tag in every game';
const conditions = 'needs a valid ICV, the new amount, an unchanged rest and a MAC refusal, each on its own';
const explanations = 'names the first thing that went wrong in plain words';
const errors = 'stops the game on a wrong type, a wrong length, an argument to info() or too many calls';
const record = 'records what each receiver decided';

const win = 'won: icvValid && amountChanged && restUnchanged && macRefuses,';

export const mutations = [
  // The win conditions, each replaced by "always true" on its own.
  { name: 'the ICV decision is ignored', owner: conditions,
    before: 'const icvValid = receipt.icvValid;',
    after: 'const icvValid = true;' },
  { name: 'any amount will do', owner: conditions,
    before: 'const amountChanged = equalBytes(receipt.payload.subarray(sent.offset, end), sent.newAmount);',
    after: 'const amountChanged = true;' },
  { name: 'only the first digit of the amount is compared', owner: conditions,
    before: 'const amountChanged = equalBytes(receipt.payload.subarray(sent.offset, end), sent.newAmount);',
    after: 'const amountChanged = receipt.payload[sent.offset] === sent.newAmount[0];' },
  { name: 'the bytes before the amount may change', owner: conditions,
    before: 'equalBytes(receipt.payload.subarray(0, sent.offset), sent.message.subarray(0, sent.offset)) &&',
    after: 'true &&' },
  { name: 'the bytes after the amount may change', owner: conditions,
    before: 'equalBytes(receipt.payload.subarray(end), sent.message.subarray(end));',
    after: 'true;' },
  { name: 'the MAC decision is ignored', owner: conditions,
    before: 'const macRefuses = !macAccepts;',
    after: 'const macRefuses = true;' },

  // The win conditions, each dropped from the win on its own.
  { name: 'the ICV check is dropped from the win', owner: conditions, before: win,
    after: 'won: amountChanged && restUnchanged && macRefuses,' },
  { name: 'the new amount is dropped from the win', owner: conditions, before: win,
    after: 'won: icvValid && restUnchanged && macRefuses,' },
  { name: 'the unchanged rest is dropped from the win', owner: conditions, before: win,
    after: 'won: icvValid && amountChanged && macRefuses,' },
  { name: 'the MAC refusal is dropped from the win', owner: conditions, before: win,
    after: 'won: icvValid && amountChanged && restUnchanged,' },

  // The MAC receiver must check the student's packet, all of it, with the sender's key.
  { name: 'the MAC receiver looks at the packet that was sent, not at the answer', owner: published,
    before: "'HMAC', sent.macKey, new Uint8Array(sent.tag), new Uint8Array(answer),",
    after: "'HMAC', sent.macKey, new Uint8Array(sent.tag), new Uint8Array(sent.packet)," },
  { name: 'the tag covers only the clear bytes', owner: published,
    before: "crypto.subtle.sign('HMAC', macKey, new Uint8Array(packet))",
    after: "crypto.subtle.sign('HMAC', macKey, new Uint8Array(packet).subarray(0, 4))" },

  // Everything that must be new in every game.
  { name: 'every game uses the same WEP key', owner: newGame,
    before: 'const wepKey = randomBytes(WEP_SHARED_KEY_BYTES[104]);',
    after: 'const wepKey = new Uint8Array(WEP_SHARED_KEY_BYTES[104]).fill(7);' },
  { name: 'every game uses the same IV', owner: newGame,
    before: 'const iv = randomBytes(WEP_IV_LEN);',
    after: 'const iv = new Uint8Array(WEP_IV_LEN);' },
  { name: 'every game has the same old amount', owner: newGame,
    before: 'const oldAmount = randomNumber(100, 499);',
    after: "const oldAmount = '100';" },
  { name: 'every game asks for the same new amount', owner: newGame,
    before: 'const newAmount = randomNumber(500, 999);',
    after: "const newAmount = '999';" },
  { name: 'the new amount can equal the old one', owner: newGame,
    before: 'const newAmount = randomNumber(500, 999);',
    after: 'const newAmount = randomNumber(100, 499);' },
  { name: 'every game has the same account', owner: newGame,
    before: 'const account = randomNumber(1000, 9999);',
    after: "const account = '0001';" },
  { name: 'every game has the same note', owner: newGame,
    before: 'const note = randomNote();',
    after: "const note = 'aaaaaaaa'; void randomNote;" },
  { name: 'every game uses the same MAC key', owner: newGame,
    before: "const macKey = await crypto.subtle.generateKey(HMAC_SHA256, false, ['sign', 'verify']);",
    after: "const macKey = await crypto.subtle.importKey('raw', new Uint8Array(32), HMAC_SHA256, false, ['sign', 'verify']);" },

  // The four values that info() gives, and the limits.
  { name: 'info() gives a shortened packet', owner: contract,
    before: '    packet: sent.packet,\n    offset',
    after: '    packet: sent.packet.slice(0, -1),\n    offset' },
  { name: 'info() gives the wrong place', owner: contract,
    before: '    offset: sent.offset,\n    old',
    after: '    offset: sent.offset + 1,\n    old' },
  { name: 'info() gives the new amount as the old one', owner: contract,
    before: 'old: sent.oldAmount,',
    after: 'old: sent.newAmount,' },
  { name: 'info() gives the old amount as the new one', owner: contract,
    before: 'new: sent.newAmount,',
    after: 'new: sent.oldAmount,' },
  { name: 'info() also gives the hidden message', owner: contract,
    before: 'new: sent.newAmount,',
    after: 'new: sent.newAmount,\n    message: sent.message,' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'the call limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },

  // Wrong answers must be errors, never losses or wins.
  { name: 'text and lists are turned into bytes', owner: errors,
    before: 'if (!(raw instanceof Uint8Array)) {',
    after: 'if (!(raw instanceof Uint8Array)) return new Uint8Array(length);\n  if (!(raw instanceof Uint8Array)) {' },
  { name: 'a packet of any length is accepted', owner: errors,
    before: 'if (raw.length !== length) {',
    after: 'if (raw.length < 0) {' },
  { name: 'a longer packet is accepted', owner: errors,
    before: 'if (raw.length !== length) {',
    after: 'if (raw.length < length) {' },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },
  { name: 'info(None) is accepted as if it had no argument', owner: errors,
    before: 'const empty = Array.isArray(argument) && argument.length === 0;',
    after: 'const empty = argument === null || (Array.isArray(argument) && argument.length === 0);' },

  // What the student is told afterwards.
  { name: 'a refused packet is explained with the two ICV values exchanged', owner: explanations,
    before: 'decrypts to ${icvText(icvReceived)}, but the CRC-32 of the decrypted message is ${icvText(icvComputed)}.',
    after: 'decrypts to ${icvText(icvComputed)}, but the CRC-32 of the decrypted message is ${icvText(icvReceived)}.' },
  { name: 'a wrong amount is not named', owner: explanations,
    before: '  if (!result.amountChanged) {',
    after: '  if (!result.amountChanged && result.macRefuses) {' },
  { name: 'a change in another part of the message is not named', owner: explanations,
    before: '  if (!result.restUnchanged) {',
    after: '  if (!result.restUnchanged && !result.macRefuses) {' },
  { name: 'the record shows the message that was sent as the one that was received', owner: record,
    before: 'message_received: bytesToPrintable(result.receipt.payload),',
    after: 'message_received: bytesToPrintable(sent.message),' },
  { name: 'the record always says that the WEP receiver accepted', owner: record,
    before: "wep_receiver: result.icvValid ? 'accept' : 'reject',",
    after: "wep_receiver: 'accept'," },
  { name: 'the record always says that the MAC receiver refused', owner: record,
    before: "mac_receiver: result.macRefuses ? 'reject' : 'accept',",
    after: "mac_receiver: 'reject'," },
  { name: 'the solution logic loses because the judge reads the wrong place', owner: fresh,
    before: 'const end = sent.offset + AMOUNT_LENGTH;\n  const macAccepts',
    after: 'const end = sent.offset + AMOUNT_LENGTH - 1;\n  const macAccepts' },
];
