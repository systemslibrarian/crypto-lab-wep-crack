"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import re
import subprocess
import sys
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import rc4  # noqa: E402
from labkit.helpers import xor  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "packet-forgery.json").read_text(encoding="utf-8"))
GAME = FIXTURE["cases"][1]  # the case that has the shape of a real game
SOLUTION = (ROOT / "solutions" / "forge_packet.py").read_text(encoding="utf-8")
REPAIR = 'new_icv = xor(encrypted_icv, correction.to_bytes(4, "little"))'


def sent(row=GAME, tag="tag"):
    """The packet of one fixture case, as the sender made it."""
    packet, mac_key = bytes.fromhex(row["packet"]), bytes.fromhex(row["mac_key"])
    return oracle.Sent(
        bytes.fromhex(row["wep_key"]), row["message"].encode(), row["offset"],
        row["old"].encode(), row["new"].encode(), packet, mac_key, bytes.fromhex(row[tag]),
    )


def packet_for(message, row=GAME):
    """A packet that the sender could have made: it has a valid ICV for any message."""
    return oracle.wep_encrypt(message, bytes.fromhex(row["iv"]), bytes.fromhex(row["wep_key"]))


def play(source, games=20):
    """Play fresh games with this program and return the results."""
    path = ROOT / "solutions" / "forge_packet.py"
    code, results = compile(source, str(path), "exec"), []
    for _ in range(games):
        namespace = {"__name__": "__student__", "xor": xor}
        exec(code, namespace)
        results.append(run_game.play(namespace["forge"], "forge-packet"))
    return results


class FixtureTests(unittest.TestCase):
    def test_rc4_gives_the_keystream_printed_in_rfc_6229(self):
        stream = rc4.keystream(bytes.fromhex(FIXTURE["rfc6229_key"]), 4112)
        self.assertEqual(len(FIXTURE["rfc6229_rows"]), 6)
        for offset, row in FIXTURE["rfc6229_rows"].items():
            self.assertEqual(stream[int(offset):int(offset) + 16].hex(), row, offset)

    def test_openssl_and_gzip_packets_are_reproduced(self):
        self.assertEqual(len(FIXTURE["cases"]), 2)
        for row in FIXTURE["cases"]:
            packet, forged = bytes.fromhex(row["packet"]), bytes.fromhex(row["forged_packet"])
            message, changed = row["message"].encode(), row["changed_message"].encode()
            self.assertEqual(packet_for(message, row), packet)
            self.assertEqual(packet_for(changed, row), forged)
            self.assertEqual(f"0x{zlib.crc32(message):08x}", row["crc32_of_message"])
            self.assertEqual(f"0x{zlib.crc32(changed):08x}", row["crc32_of_changed_message"])
            mac_key = bytes.fromhex(row["mac_key"])
            self.assertEqual(oracle.make_tag(mac_key, packet).hex(), row["tag"])
            self.assertEqual(oracle.make_tag(mac_key, forged).hex(), row["tag_of_forged_packet"])
            receipt = oracle.wep_receive(packet, bytes.fromhex(row["wep_key"]))
            self.assertEqual((receipt.icv_valid, receipt.message), (True, message))

    def test_each_fixture_packet_gets_the_required_result(self):
        for row in FIXTURE["cases"]:
            for name, title in (
                ("packet", "Accepted, but the amount is not the new one"),
                ("forged_packet", "Forged packet accepted"),
                ("changed_but_not_repaired", "The WEP receiver refused this packet"),
                ("repaired_with_crc_of_change_only", "The WEP receiver refused this packet"),
            ):
                result = oracle.Game("forge-packet", sent(row)).finish(bytes.fromhex(row[name]))
                self.assertEqual((result.title, result.won), (title, name == "forged_packet"))

    def test_the_solution_makes_the_packet_that_openssl_made_with_the_key(self):
        forge = run_game.load_program(ROOT / "solutions" / "forge_packet.py")()
        for row in FIXTURE["cases"]:
            self.assertEqual(forge(oracle.Game("forge-packet", sent(row))).hex(), row["forged_packet"])


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        changed = GAME["changed_message"].encode()
        forged = bytes.fromhex(GAME["forged_packet"])

        def title(packet, **options):
            return oracle.judge(packet, sent(**options)).title

        self.assertEqual(title(forged), "Forged packet accepted")
        for place in (-1, -2, -3, -4):  # one wrong bit in any of the four ICV bytes
            broken = bytearray(forged)
            broken[place] ^= 0x10
            self.assertEqual(title(bytes(broken)), "The WEP receiver refused this packet")
        for amount in (b"915", b"825", b"816"):  # a valid packet with another amount
            packet = packet_for(changed.replace(b"815", amount))
            self.assertEqual(title(packet), "Accepted, but the amount is not the new one")
        for place in (0, 8, 12, 24, 41):  # a valid packet with one other byte changed
            message = bytearray(changed)
            message[place] ^= 1
            self.assertEqual(title(packet_for(bytes(message))), "Accepted, but another part of the message changed")
        self.assertEqual(title(forged, tag="tag_of_forged_packet"), "Both receivers accepted this packet")

    def test_info_gives_four_public_values_and_every_game_is_new(self):
        self.assertEqual(
            oracle.Game("forge-packet", sent()).info(),
            {"packet": bytes.fromhex(GAME["packet"]), "offset": 9, "old": b"147", "new": b"815"},
        )
        games = [oracle.send_packet() for _ in range(12)]
        parts = []
        for game in games:
            shape = re.fullmatch(rb"transfer (\d{3}) to account (\d{4}) note ([a-km-np-z2-9]{8})", game.message)
            parts.append(shape.groups())
            self.assertEqual((game.old, len(game.packet), game.packet[3]), (shape[1], 50, 0))
            self.assertTrue(100 <= int(game.old) < 500 <= int(game.new) <= 999)
            self.assertTrue(oracle.mac_accepts(game.packet, game.tag, game.mac_key))
        fresh = list(zip(*parts)) + [
            [game.new for game in games], [game.packet[:3] for game in games],
            [game.wep_key for game in games], [game.mac_key for game in games],
        ]
        for values in fresh:
            self.assertGreater(len(set(values)), 1)

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        for wrong in (None, "", GAME["packet"], 7, [1, 2, 3], (b"a", b"b")):
            with self.assertRaises(TypeError):
                oracle.Game("forge-packet", sent()).finish(wrong)
        for size in (0, 8, 49, 51):
            with self.assertRaises(ValueError):
                oracle.Game("forge-packet", sent()).finish(bytes(size))
        with self.assertRaises(ValueError):
            oracle.create_game("another-exercise")
        game = oracle.Game("forge-packet", sent())
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()

    def test_a_program_cannot_catch_an_error_and_win(self):
        forged = bytes.fromhex(GAME["forged_packet"])
        for break_a_rule, words in (
            (lambda game: game.info("packet"), "nothing between the parentheses"),
            (lambda game: [game.info() for _ in range(oracle.INFO_LIMIT + 1)], "at most 8 calls"),
        ):
            game = oracle.Game("forge-packet", sent())
            for step in (break_a_rule, lambda game: game.info(), lambda game: game.finish(forged)):
                with self.assertRaisesRegex(Exception, words):
                    step(game)

    def test_each_game_judges_one_answer(self):
        # Otherwise a program could read the two ICV values of a refused packet and repair it from them.
        game = oracle.Game("forge-packet", sent())
        self.assertFalse(game.finish(bytes.fromhex(GAME["changed_but_not_repaired"])).won)
        with self.assertRaisesRegex(RuntimeError, "this game is over"):
            game.finish(bytes.fromhex(GAME["forged_packet"]))


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_every_fresh_game(self):
        self.assertTrue(all(result.won for result in play(SOLUTION)))

    def test_the_solution_without_its_idea_never_wins(self):
        for part, wrong in (
            (REPAIR, "new_icv = encrypted_icv"),
            ("zlib.crc32(change) ^ zlib.crc32(bytes(size))", "zlib.crc32(change)"),
            ('to_bytes(4, "little")', 'to_bytes(4, "big")'),
        ):
            self.assertEqual(SOLUTION.count(part), 1, part)
            for result in play(SOLUTION.replace(part, wrong)):
                self.assertEqual(result.title, "The WEP receiver refused this packet", wrong)

    def test_the_command_line_plays_and_counts(self):
        for folder, line in (("solutions", "forge-packet: 3/3 wins"), ("starters", "forge-packet: 0/3 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "forge_packet.py"), "--trials", "3"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
