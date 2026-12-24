# WEP Crack Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-wep-crack/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/forge_packet.py` and read it. It already splits a packet into its parts for you.
2. Run it. It returns the packet as it came, so it wins no games yet.

   ```sh
   python3 run_game.py starters/forge_packet.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

A sender encrypts a message with WEP. The message looks like this:
`transfer 147 to account 4821 note k7wq3mzx`. The amount, the account number and the note are
new in every game.

| `oracle.info()` gives you | What it is |
| --- | --- |
| `"packet"` | the encrypted packet: 4 bytes of IV and Key ID, 42 encrypted message bytes, 4 encrypted ICV bytes |
| `"offset"` | where the amount starts in the message |
| `"old"` | the amount that the sender wrote, for example `b"147"` |
| `"new"` | the amount that the receiver must read, for example `b"815"` |

You do not receive the key, the account number or the note. Your program returns the whole changed
packet as `bytes`, exactly as long as the packet it received.

You win a game when all four of these are true:

1. The WEP receiver accepts your packet: the ICV matches the message.
2. The receiver reads the new amount.
3. The receiver reads every other byte as the sender wrote it.
4. The MAC receiver refuses the same packet. It checks a message authentication code (MAC): a tag
   that the sender made for the original packet with a second secret key.

You may call `oracle.info()` up to 8 times per game, and you return one packet. Use nothing else from
the game: its keys are on your own computer here, but reading them is not an attack on WEP.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the sender, the two receivers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: RC4 and small helper functions, such as `xor(a, b)`. Your program can use the helpers
  without an import.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

WEP is an old, broken design. This kit only plays with byte strings that it makes itself. Do not use
WEP, RC4 or this code to protect real data.
