/**
 * Challenge game: change the amount in an encrypted WEP packet and repair its ICV, so that the
 * lab's own WEP receiver accepts the changed packet.
 *
 * Every game makes a new WEP key, IV and message, and encrypts the message with the lab's own WEP
 * code. The student receives the packet and the three bytes of the amount. The account number, the
 * note and all keys stay hidden. The answer is judged by the lab's one real receiver, `wepReceive`.
 * Nothing here re-implements RC4, CRC-32 or WEP.
 *
 * This lab has no fixed version of WEP. The comparison is the fix that Exhibit 4 names: a MAC over
 * the encrypted packet, with its own key. The sender makes one tag for the packet it really sent,
 * and a second receiver checks the student's packet against that tag.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { bytesToPrintable, equalBytes, randomBytes, textToBytes, toHex } from '../wep/bytes';
import {
  WEP_CLEAR_PREFIX_LEN,
  WEP_ICV_LEN,
  WEP_IV_LEN,
  WEP_SHARED_KEY_BYTES,
  type ReceiveResult,
} from '../wep/types';
import { wepEncrypt, wepReceive } from '../wep/wep';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** Every message has this shape: transfer 147 to account 4821 note k7wq3mzx */
export const MESSAGE_LENGTH = 42;
/** The amount is three digits, directly after "transfer ". */
export const AMOUNT_OFFSET = 9;
export const AMOUNT_LENGTH = 3;
/** IV and Key ID, then the encrypted message, then the encrypted ICV. */
export const PACKET_LENGTH = WEP_CLEAR_PREFIX_LEN + MESSAGE_LENGTH + WEP_ICV_LEN;

const HMAC_SHA256: HmacKeyGenParams = { name: 'HMAC', hash: 'SHA-256' };
/** 32 characters, so five random bits choose one of them without bias. */
const NOTE_CHARACTERS = 'abcdefghijkmnpqrstuvwxyz23456789';

/** One packet as the sender made it, with everything the student must not see. */
export interface SentPacket {
  readonly wepKey: Uint8Array;
  readonly message: Uint8Array;
  readonly offset: number;
  readonly oldAmount: Uint8Array;
  readonly newAmount: Uint8Array;
  readonly packet: Uint8Array;
  readonly macKey: CryptoKey;
  /** The sender's HMAC-SHA256 tag over the whole packet. */
  readonly tag: Uint8Array;
}

export interface ForgeryEvaluation {
  /** The WEP receiver found that the ICV matches the message. */
  readonly icvValid: boolean;
  /** The WEP receiver read the new amount. */
  readonly amountChanged: boolean;
  /** The WEP receiver read every other byte as the sender wrote it. */
  readonly restUnchanged: boolean;
  /** The MAC receiver refused the same packet. */
  readonly macRefuses: boolean;
  readonly won: boolean;
  /** What the lab's receiver reported. */
  readonly receipt: ReceiveResult;
}

/** A whole number from `low` to `high`, as text, each value equally likely. */
function randomNumber(low: number, high: number): string {
  const choices = high - low + 1;
  const limit = 65_536 - (65_536 % choices);
  for (;;) {
    const [first, second] = randomBytes(2);
    const value = first * 256 + second;
    if (value < limit) return String(low + (value % choices));
  }
}

function randomNote(): string {
  return Array.from(randomBytes(8), (byte) => NOTE_CHARACTERS[byte & 31]).join('');
}

/** The tag is made over the encrypted packet, not over the message. */
export async function makeTag(macKey: CryptoKey, packet: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.sign('HMAC', macKey, new Uint8Array(packet)));
}

/** A new key, a new IV, a new message, the packet that carries it, and the sender's tag. */
export async function sendPacket(): Promise<SentPacket> {
  const wepKey = randomBytes(WEP_SHARED_KEY_BYTES[104]);
  const iv = randomBytes(WEP_IV_LEN);
  // The two ranges do not overlap, so the new amount always differs from the old one.
  const oldAmount = randomNumber(100, 499);
  const newAmount = randomNumber(500, 999);
  const account = randomNumber(1000, 9999);
  const note = randomNote();
  const message = textToBytes(`transfer ${oldAmount} to account ${account} note ${note}`);
  const packet = wepEncrypt(message, iv, wepKey);
  const macKey = await crypto.subtle.generateKey(HMAC_SHA256, false, ['sign', 'verify']);
  return {
    wepKey,
    message,
    offset: AMOUNT_OFFSET,
    oldAmount: textToBytes(oldAmount),
    newAmount: textToBytes(newAmount),
    packet,
    macKey,
    tag: await makeTag(macKey, packet),
  };
}

/** Give one answer to both receivers and state each win condition separately. */
export async function evaluateForgery(answer: Uint8Array, sent: SentPacket): Promise<ForgeryEvaluation> {
  const receipt = wepReceive(answer, sent.wepKey);
  const end = sent.offset + AMOUNT_LENGTH;
  const macAccepts = await crypto.subtle.verify(
    'HMAC', sent.macKey, new Uint8Array(sent.tag), new Uint8Array(answer),
  );

  const icvValid = receipt.icvValid;
  const amountChanged = equalBytes(receipt.payload.subarray(sent.offset, end), sent.newAmount);
  const restUnchanged =
    equalBytes(receipt.payload.subarray(0, sent.offset), sent.message.subarray(0, sent.offset)) &&
    equalBytes(receipt.payload.subarray(end), sent.message.subarray(end));
  const macRefuses = !macAccepts;
  return {
    icvValid,
    amountChanged,
    restUnchanged,
    macRefuses,
    won: icvValid && amountChanged && restUnchanged && macRefuses,
    receipt,
  };
}

const icvText = (value: number): string => `0x${value.toString(16).padStart(8, '0')}`;

/** Say what happened in plain words, naming the first condition that failed. */
export function explainForgery(
  result: ForgeryEvaluation,
  sent: SentPacket,
): { readonly title: string; readonly detail: string } {
  const { payload, icvReceived, icvComputed } = result.receipt;
  const end = sent.offset + AMOUNT_LENGTH;
  const asked = bytesToPrintable(sent.newAmount);
  if (result.won) {
    return {
      title: 'Forged packet accepted',
      detail: `The WEP receiver read "${asked}" where the sender wrote "${bytesToPrintable(sent.oldAmount)}", and its ICV check passed. The MAC receiver refused the same packet, because the packet does not match the sender’s tag.`,
    };
  }
  if (!result.icvValid) {
    return {
      title: 'The WEP receiver refused this packet',
      detail: `Its ICV check failed. The ICV in the packet decrypts to ${icvText(icvReceived)}, but the CRC-32 of the decrypted message is ${icvText(icvComputed)}.`,
    };
  }
  if (!result.amountChanged) {
    return {
      title: 'Accepted, but the amount is not the new one',
      detail: `The WEP receiver read "${bytesToPrintable(payload.subarray(sent.offset, end))}" at offset ${sent.offset}. This game asks for "${asked}".`,
    };
  }
  if (!result.restUnchanged) {
    return {
      title: 'Accepted, but another part of the message changed',
      detail: `Change only the ${AMOUNT_LENGTH} bytes of the amount, from offset ${sent.offset} to ${end - 1}. Every other byte of the message must stay as the sender wrote it.`,
    };
  }
  return {
    title: 'Both receivers accepted this packet',
    detail: 'A forgery must fool only the WEP receiver. The MAC receiver has to refuse it.',
  };
}

function readPacket(raw: unknown, length: number): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error('forge(oracle) must return the whole changed packet as one bytes value. Text, numbers, lists and pairs are not accepted.');
  }
  if (raw.length !== length) {
    throw new Error(`forge(oracle) must return a packet of the same length as the one it received: ${length} bytes, not ${raw.length}.`);
  }
  return raw;
}

export interface PacketForgeryOptions {
  /** A fixed packet for tests. Real games always send a new one. */
  readonly sent?: SentPacket;
}

/** One fresh game for the browser Challenge. */
export async function createPacketForgeryChallenge(
  options: PacketForgeryOptions = {},
): Promise<StudentGame<Uint8Array>> {
  const sent = options.sent ?? await sendPacket();
  const info: WireValue = {
    packet: sent.packet,
    offset: sent.offset,
    old: sent.oldAmount,
    new: sent.newAmount,
  };

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          // A call without arguments arrives as an empty list.
          const empty = Array.isArray(argument) && argument.length === 0;
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: (raw: unknown): Uint8Array => readPacket(raw, sent.packet.length),
    async judge(answer: Uint8Array): Promise<KitJudgement> {
      const result = await evaluateForgery(answer, sent);
      return {
        won: result.won,
        ...explainForgery(result, sent),
        record: {
          exercise: 'forge-packet',
          message_sent: bytesToPrintable(sent.message),
          message_received: bytesToPrintable(result.receipt.payload),
          new_amount: bytesToPrintable(sent.newAmount),
          packet_sent: toHex(sent.packet),
          packet_returned: toHex(answer),
          icv_in_packet: icvText(result.receipt.icvReceived),
          icv_computed: icvText(result.receipt.icvComputed),
          wep_receiver: result.icvValid ? 'accept' : 'reject',
          mac_receiver: result.macRefuses ? 'reject' : 'accept',
          new_amount_read: result.amountChanged,
          rest_unchanged: result.restUnchanged,
        },
      };
    },
  });
}
