import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import forgePacketSolution from '../python/solutions/forge_packet.py?raw';
import forgePacketStarter from '../python/starters/forge_packet.py?raw';
import { INFO_LIMIT, PACKET_LENGTH, createPacketForgeryChallenge } from './challenge/packet-forgery';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(0); }';

const API_HINT =
  'def forge(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "packet" (the encrypted packet, as bytes), "offset" (where the amount starts in the message), "old" (the amount now, such as b"147") and "new" (the amount that the receiver must read, such as b"815"). In Python, zlib.crc32(data) is the same CRC-32 that WEP uses. WEP writes it as 4 bytes, lowest byte first: value.to_bytes(4, "little").';

export const forgePacket: StudentExercise<Uint8Array> = {
  id: 'wep-forge-packet',
  label: 'Change an encrypted amount and repair the ICV',
  description:
    'A sender encrypts a payment message with WEP. You know the three digits of the amount and where they are. You do not know the key, the account number or the note.',
  inputHint:
    `Return the whole changed packet as one bytes value: the first 4 bytes, the encrypted message and the encrypted ICV. It must be exactly as long as the packet you received, ${PACKET_LENGTH} bytes.`,
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the WEP receiver accepts your packet and reads the new amount, the rest of the message is unchanged, and the MAC receiver refuses the same packet. The result is about this lab’s model of WEP. It says nothing about WPA2 or WPA3, which this lab does not study.',
  },
  card: {
    construction:
      'A packet starts with 4 bytes that are not encrypted: the IV and the Key ID. Then come the encrypted message and the encrypted ICV. The ICV is the CRC-32 of the message. RC4 encrypts the message and the ICV with one keystream. The WEP receiver decrypts both and accepts the packet when the ICV matches the message. The MAC receiver does not look at the ICV. It checks the sender’s tag, which was made for the whole encrypted packet with HMAC-SHA256 and the second key.',
    game:
      'The message looks like “transfer 147 to account 4821 note k7wq3mzx”. You receive the packet, the place of the amount, the old amount and a new amount. Return a packet that makes the WEP receiver read the new amount, with every other byte of the message unchanged.',
    budget: `Reading the packet is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      'Before you run anything, decide how often the WEP receiver can accept a packet that was changed without the key: never, sometimes or always.',
    notes: [
      'Guessing does not help: four random ICV bytes pass the check about once in 4.3 billion games.',
      'The tag belongs to the original packet. You cannot make a tag for your own packet, because you do not have the second key.',
    ],
    links: [
      {
        href: 'https://doi.org/10.1145/381677.381695',
        label: 'Borisov, Goldberg and Wagner, 2001: the paper that describes this attack',
      },
      { href: 'https://doi.org/10.17487/RFC1952', label: 'RFC 1952, section 8: sample code for this CRC-32' },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: forgePacketStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: forgePacketSolution,
    title: 'Flip the amount, then correct the ICV',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'RC4 encrypts with XOR, so every bit that you flip in the encrypted message is also flipped in the message that the receiver decrypts. CRC-32 has a similar rule. For messages of the same length, the bits that you flip decide which bits of the CRC-32 change, whatever the message says. Your program flips exactly those bits in the encrypted ICV, so the check passes, and no key is needed. The MAC receiver refuses the packet, because the tag depends on every byte of the packet and on the second key. Without that key you cannot make the tag for your changed packet. A MAC stops this attack, but it does not repair the other weaknesses of WEP.',
  },
  createGame: () => createPacketForgeryChallenge(),
};

export function mountWepCrackChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [forgePacket],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Change the amount in an encrypted WEP packet, without the key, so that the WEP receiver still accepts it.',
    intro:
      'Exhibit 4 forges a packet for you. Now you write the attack yourself in Python and measure how often it works. Every WEP packet carries a check value, the ICV, that should show when a message was changed. The message and the ICV are both encrypted, and you have no key.',
    rules:
      'Every game makes new keys, a new IV and a new message. Two receivers check your packet. The WEP receiver checks the ICV. The MAC receiver checks a message authentication code (MAC): a tag that the sender made with a second secret key. You win a game when the WEP receiver accepts your packet and reads the new amount, every other byte of the message is unchanged, and the MAC receiver refuses the same packet. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys and a new message. Your Python runs inside this page, on your own computer. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received, with bytes written in hex, and what the two receivers decided about your packet. The keys and the hidden parts of the message are never shown to your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you think a packet that was changed without the key can pass the ICV check.',
        'Run the starter without changing it. The WEP receiver accepts the packet, but you do not win. Explain why.',
        'Change only the encrypted amount and leave the ICV alone. Explain why the WEP receiver refuses every packet.',
        'Repair the ICV as well, and compare your measured success with your prediction.',
        'The MAC receiver refuses the same packet. Name the one thing that you would need to fool it.',
      ],
      handIn:
        'Hand in your program, the exported results and two sentences: why the ICV does not stop you, and why the MAC stops you.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'wep-crack-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'wep-crack-challenge.json',
  });
}
