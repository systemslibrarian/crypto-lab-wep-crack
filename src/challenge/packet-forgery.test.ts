import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { concatBytes, equalBytes, fromHex, randomBytes, textToBytes, toHex, xor } from '../wep/bytes';
import { crc32, le32 } from '../wep/crc32';
import { forge, targetedMask } from '../wep/forge';
import { parseBody, wepEncrypt } from '../wep/wep';
import {
  AMOUNT_LENGTH,
  AMOUNT_OFFSET,
  INFO_LIMIT,
  MESSAGE_LENGTH,
  PACKET_LENGTH,
  createPacketForgeryChallenge,
  evaluateForgery,
  explainForgery,
  makeTag,
  sendPacket,
  type SentPacket,
} from './packet-forgery';

interface FixtureCase {
  name: string;
  wep_key: string;
  iv: string;
  mac_key: string;
  message: string;
  offset: number;
  old: string;
  new: string;
  packet: string;
  tag: string;
  crc32_of_message: string;
  changed_message: string;
  crc32_of_changed_message: string;
  forged_packet: string;
  tag_of_forged_packet: string;
  changed_but_not_repaired: string;
  repaired_with_crc_of_change_only: string;
}

/** Packets made with the keystream printed in RFC 6229, the OpenSSL command line and gzip. */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/packet-forgery.json', import.meta.url), 'utf8'),
) as { cases: FixtureCase[] };
/** The case that has the shape of a real game. */
const GAME = fixture.cases[1];

async function fixtureSent(row: FixtureCase, tag = row.tag): Promise<SentPacket> {
  return {
    wepKey: fromHex(row.wep_key),
    message: textToBytes(row.message),
    offset: row.offset,
    oldAmount: textToBytes(row.old),
    newAmount: textToBytes(row.new),
    packet: fromHex(row.packet),
    macKey: await crypto.subtle.importKey(
      'raw', new Uint8Array(fromHex(row.mac_key)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'],
    ),
    tag: fromHex(tag),
  };
}

interface Info { packet: Uint8Array; offset: number; old: Uint8Array; new: Uint8Array }
const info = async (game: StudentGame<Uint8Array>): Promise<Info> =>
  await game.oracles.info([]) as unknown as Info;

/** The change D that turns the old amount into the new one, for one game. */
const change = (given: Info): Uint8Array =>
  targetedMask(given.packet.length - 8, given.offset, given.old, given.new);

/** A packet that the sender could have made: it has a valid ICV for any message. */
const packetFor = (sent: SentPacket, message: string): Uint8Array =>
  wepEncrypt(textToBytes(message), sent.packet.slice(0, 3), sent.wepKey);

describe('WEP packet forgery Challenge', () => {
  it('pins the limits, the sizes and the four values that info() discloses', async () => {
    expect({ INFO_LIMIT, MESSAGE_LENGTH, AMOUNT_OFFSET, AMOUNT_LENGTH, PACKET_LENGTH })
      .toEqual({ INFO_LIMIT: 8, MESSAGE_LENGTH: 42, AMOUNT_OFFSET: 9, AMOUNT_LENGTH: 3, PACKET_LENGTH: 50 });
    const sent = await fixtureSent(GAME);
    expect(await info(await createPacketForgeryChallenge({ sent }))).toEqual({
      packet: fromHex(GAME.packet),
      offset: 9,
      old: textToBytes('147'),
      new: textToBytes('815'),
    });
  });

  it('judges the packets made with RFC 6229, OpenSSL and gzip as those tools require', async () => {
    expect(fixture.cases).toHaveLength(2);
    for (const row of fixture.cases) {
      const sent = await fixtureSent(row);
      expect(toHex(packetFor(sent, row.message))).toBe(row.packet);
      expect(toHex(packetFor(sent, row.changed_message))).toBe(row.forged_packet);
      expect(toHex(await makeTag(sent.macKey, sent.packet))).toBe(row.tag);
      expect(toHex(await makeTag(sent.macKey, fromHex(row.forged_packet)))).toBe(row.tag_of_forged_packet);

      const judged = async (packet: string): Promise<unknown> => {
        const { icvValid, amountChanged, restUnchanged, macRefuses, won } = await evaluateForgery(fromHex(packet), sent);
        return { icvValid, amountChanged, restUnchanged, macRefuses, won };
      };
      expect(await judged(row.packet))
        .toEqual({ icvValid: true, amountChanged: false, restUnchanged: true, macRefuses: false, won: false });
      expect(await judged(row.forged_packet))
        .toEqual({ icvValid: true, amountChanged: true, restUnchanged: true, macRefuses: true, won: true });
      for (const packet of [row.changed_but_not_repaired, row.repaired_with_crc_of_change_only]) {
        expect(await judged(packet))
          .toEqual({ icvValid: false, amountChanged: true, restUnchanged: true, macRefuses: true, won: false });
      }

      // The lab's own attack, which has no key, makes the same packets as the tools, which have it.
      const made = forge(sent.packet, targetedMask(row.message.length, row.offset, sent.oldAmount, sent.newAmount));
      expect(toHex(made.body)).toBe(row.forged_packet);
      expect(toHex(made.bodyWithoutRepair)).toBe(row.changed_but_not_repaired);
    }
  });

  it('is won by the lab’s own forgery in fresh games, and never without the ICV repair', async () => {
    for (let trial = 0; trial < 25; trial += 1) {
      const game = await createPacketForgeryChallenge();
      const given = await info(game);
      const outcome = await game.finish(game.parseResult(forge(given.packet, change(given)).body));
      expect(outcome).toMatchObject({ won: true, title: 'Forged packet accepted' });

      const control = await createPacketForgeryChallenge();
      const seen = await info(control);
      const lost = await control.finish(control.parseResult(forge(seen.packet, change(seen)).bodyWithoutRepair));
      expect(lost).toMatchObject({ won: false, title: 'The WEP receiver refused this packet' });
    }
  });

  it('is not won by programs that miss the idea', async () => {
    const attempts: Record<string, (given: Info) => Uint8Array> = {
      'the packet unchanged': ({ packet }) => packet,
      'zero bytes': ({ packet }) => new Uint8Array(packet.length),
      'random bytes': ({ packet }) => randomBytes(packet.length),
      'the new amount written over the encrypted bytes': (given) => {
        const packet = given.packet.slice();
        packet.set(given.new, 4 + given.offset);
        return packet;
      },
      'the right change at the wrong place, repaired': (given) =>
        forge(given.packet, targetedMask(given.packet.length - 8, given.offset + 1, given.old, given.new)).body,
      'the message and the ICV swapped': ({ packet }) =>
        concatBytes(packet.subarray(0, 4), packet.subarray(-4), packet.subarray(4, -4)),
      'the right change with a random ICV': (given) =>
        concatBytes(forge(given.packet, change(given)).body.subarray(0, -4), randomBytes(4)),
      'a repair with the CRC-32 of the change alone': (given) => {
        const mask = change(given);
        const { body } = forge(given.packet, mask);
        const icv = xor(parseBody(given.packet).encryptedIcv, le32(crc32(mask)));
        return concatBytes(body.subarray(0, -4), icv);
      },
      'a repair in the wrong byte order': (given) => {
        const made = forge(given.packet, change(given));
        const icv = xor(parseBody(given.packet).encryptedIcv, made.icvDeltaBytes.slice().reverse());
        return concatBytes(made.body.subarray(0, -4), icv);
      },
    };
    for (const [name, attempt] of Object.entries(attempts)) {
      for (let trial = 0; trial < 5; trial += 1) {
        const game = await createPacketForgeryChallenge();
        const outcome = await game.finish(game.parseResult(attempt(await info(game))));
        expect(outcome.won, name).toBe(false);
      }
    }
  });

  it('sends a new key, IV, amount, account, note and tag in every game', async () => {
    const games = await Promise.all(Array.from({ length: 12 }, () => sendPacket()));
    const messages = games.map((sent) => new TextDecoder().decode(sent.message));
    const parts = messages.map((message) => /^transfer (\d{3}) to account (\d{4}) note ([a-km-np-z2-9]{8})$/.exec(message)!);
    const sample = new Uint8Array([1, 2, 3]);
    const seen = {
      wepKey: games.map((sent) => toHex(sent.wepKey)),
      iv: games.map((sent) => toHex(sent.packet.subarray(0, 3))),
      oldAmount: parts.map((part) => part[1]),
      newAmount: games.map((sent) => new TextDecoder().decode(sent.newAmount)),
      account: parts.map((part) => part[2]),
      note: parts.map((part) => part[3]),
      macKey: await Promise.all(games.map(async (sent) => toHex(await makeTag(sent.macKey, sample)))),
    };
    // Twelve equal draws from the smallest range, 400 amounts, happen once in 400^11 tries.
    for (const [name, values] of Object.entries(seen)) expect(new Set(values).size, name).toBeGreaterThan(1);
    // The WEP key, the note and the MAC key are long enough that no two may be equal.
    for (const values of [seen.wepKey, seen.note, seen.macKey]) expect(new Set(values).size).toBe(12);

    for (const [index, sent] of games.entries()) {
      expect(sent.wepKey).toHaveLength(13);
      expect(sent.message).toHaveLength(MESSAGE_LENGTH);
      expect(sent.packet).toHaveLength(PACKET_LENGTH);
      expect(sent.offset).toBe(AMOUNT_OFFSET);
      expect(new TextDecoder().decode(sent.oldAmount)).toBe(seen.oldAmount[index]);
      expect(Number(seen.oldAmount[index])).toBeLessThan(500);
      expect(seen.newAmount[index]).toMatch(/^[5-9]\d\d$/);
      expect(equalBytes(sent.tag, await makeTag(sent.macKey, sent.packet))).toBe(true);
      const genuine = await evaluateForgery(sent.packet, sent);
      expect(genuine).toMatchObject({ icvValid: true, amountChanged: false, restUnchanged: true, macRefuses: false });
    }

    // A packet forged in one game does not even decrypt in the next one.
    const [first, second] = games;
    const reused = forge(first.packet, targetedMask(MESSAGE_LENGTH, first.offset, first.oldAmount, first.newAmount)).body;
    expect(await evaluateForgery(reused, first)).toMatchObject({ won: true });
    expect(await evaluateForgery(reused, second)).toMatchObject({ icvValid: false, won: false });
  });

  it('needs a valid ICV, the new amount, an unchanged rest and a MAC refusal, each on its own', async () => {
    const sent = await fixtureSent(GAME);
    const conditions = async (packet: Uint8Array, given = sent): Promise<unknown> => {
      const { icvValid, amountChanged, restUnchanged, macRefuses, won } = await evaluateForgery(packet, given);
      return { icvValid, amountChanged, restUnchanged, macRefuses, won };
    };
    const all = { icvValid: true, amountChanged: true, restUnchanged: true, macRefuses: true, won: true };
    const forged = fromHex(GAME.forged_packet);
    expect(await conditions(forged)).toEqual(all);

    // One wrong bit in any of the four ICV bytes.
    for (let byte = 1; byte <= 4; byte += 1) {
      const broken = forged.slice();
      broken[broken.length - byte] ^= 0x10;
      expect(await conditions(broken)).toEqual({ ...all, icvValid: false, won: false });
    }
    // A valid packet with another amount, wrong in the first, second or last digit.
    for (const amount of ['915', '825', '816']) {
      expect(await conditions(packetFor(sent, GAME.message.replace('147', amount))))
        .toEqual({ ...all, amountChanged: false, won: false });
    }
    // A valid packet with the new amount and one other byte changed: next to the amount, or far away.
    for (const index of [0, 8, 12, 24, 41]) {
      const message = textToBytes(GAME.changed_message);
      message[index] ^= 0x01;
      expect(await conditions(packetFor(sent, new TextDecoder().decode(message))))
        .toEqual({ ...all, restUnchanged: false, won: false });
    }
    // If the MAC receiver accepted the changed packet too, that would not be a win.
    const tagged = await fixtureSent(GAME, GAME.tag_of_forged_packet);
    expect(await conditions(forged, tagged)).toEqual({ ...all, macRefuses: false, won: false });
  });

  it('names the first thing that went wrong in plain words', async () => {
    const sent = await fixtureSent(GAME);
    const explain = async (packet: Uint8Array, given = sent): Promise<string> => {
      const { title, detail } = explainForgery(await evaluateForgery(packet, given), given);
      return `${title}: ${detail}`;
    };
    const forged = fromHex(GAME.forged_packet);
    expect(await explain(forged)).toBe(
      'Forged packet accepted: The WEP receiver read "815" where the sender wrote "147", and its ICV check passed. The MAC receiver refused the same packet, because the packet does not match the sender’s tag.',
    );
    const refused = await explain(fromHex(GAME.changed_but_not_repaired));
    expect(refused).toContain('The WEP receiver refused this packet: Its ICV check failed.');
    expect(refused).toContain(
      `decrypts to ${GAME.crc32_of_message}, but the CRC-32 of the decrypted message is ${GAME.crc32_of_changed_message}.`,
    );
    expect(await explain(sent.packet)).toBe(
      'Accepted, but the amount is not the new one: The WEP receiver read "147" at offset 9. This game asks for "815".',
    );
    expect(await explain(packetFor(sent, GAME.changed_message.replace('4821', '4822')))).toBe(
      'Accepted, but another part of the message changed: Change only the 3 bytes of the amount, from offset 9 to 11. Every other byte of the message must stay as the sender wrote it.',
    );
    expect(await explain(forged, await fixtureSent(GAME, GAME.tag_of_forged_packet)))
      .toBe('Both receivers accepted this packet: A forgery must fool only the WEP receiver. The MAC receiver has to refuse it.');
  });

  it('stops the game on a wrong type, a wrong length, an argument to info() or too many calls', async () => {
    const sent = await fixtureSent(GAME);
    const game = await createPacketForgeryChallenge({ sent });
    expect(game.parseResult(sent.packet)).toEqual(sent.packet);
    for (const wrong of [GAME.packet, 7, null, Array.from(sent.packet), { message: sent.packet, tag: sent.packet }]) {
      expect(() => game.parseResult(wrong)).toThrow(/as one bytes value/);
    }
    for (const length of [0, 8, 49, 51, 16_384]) {
      expect(() => game.parseResult(new Uint8Array(length))).toThrow(`50 bytes, not ${length}.`);
    }
    for (const argument of ['packet', null, 0, ['packet', 'offset']]) {
      const broken = await createPacketForgeryChallenge({ sent });
      await expect(broken.oracles.info(argument)).rejects.toThrow(/nothing between the parentheses/);
      // The game is over then: a program cannot catch the error and win.
      await expect(broken.oracles.info([])).rejects.toThrow(/ended/);
      await expect(broken.finish(fromHex(GAME.forged_packet))).rejects.toThrow(/ended/);
    }

    const busy = await createPacketForgeryChallenge({ sent });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info([])).rejects.toThrow(/at most 8 calls/);
  });

  it('records what each receiver decided', async () => {
    const play = async (packet: string): Promise<unknown> => {
      const game = await createPacketForgeryChallenge({ sent: await fixtureSent(GAME) });
      return (await game.finish(game.parseResult(fromHex(packet)))).record;
    };
    const both = { exercise: 'forge-packet', message_sent: GAME.message, new_amount: '815', packet_sent: GAME.packet };
    expect(await play(GAME.forged_packet)).toEqual({
      ...both,
      message_received: GAME.changed_message,
      packet_returned: GAME.forged_packet,
      icv_in_packet: GAME.crc32_of_changed_message,
      icv_computed: GAME.crc32_of_changed_message,
      wep_receiver: 'accept',
      mac_receiver: 'reject',
      new_amount_read: true,
      rest_unchanged: true,
    });
    expect(await play(GAME.packet)).toMatchObject({
      ...both, message_received: GAME.message, wep_receiver: 'accept', mac_receiver: 'accept', new_amount_read: false,
    });
    expect(await play(GAME.changed_but_not_repaired)).toMatchObject({
      ...both, icv_in_packet: GAME.crc32_of_message, icv_computed: GAME.crc32_of_changed_message, wep_receiver: 'reject',
    });
  });
});
