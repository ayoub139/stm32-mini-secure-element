#!/usr/bin/env python3
"""Send APDUs to the STM32 mini secure element over the ST-LINK serial port.

Frame format (both directions), LEN is 2 bytes big-endian:
    PC -> card : [LEN_H][LEN_L][APDU ...]
    card -> PC : [LEN_H][LEN_L][DATA ...][SW1][SW2]     (LEN = len(DATA) + 2)

Standard library only (termios), no pyserial needed.

Usage:
    ./apdu_client.py 00CA000104                 # send one APDU (hex)
    ./apdu_client.py 0020008004 31323334        # spaces allowed, joined
    ./apdu_client.py --demo                     # run the demo scenario
    ./apdu_client.py -i                         # interactive prompt
Options:
    -p /dev/ttyACM0   serial port (default /dev/ttyACM0)
    -t 2.0            response timeout in seconds
"""

import argparse
import os
import select
import sys
import termios
import time
import tty

SW_MEANINGS = {
    0x9000: "OK",
    0x6700: "wrong length",
    0x6982: "security status not satisfied",
    0x6983: "PIN blocked",
    0x6A81: "function not supported",
    0x6A86: "incorrect P1/P2",
    0x6A88: "referenced data not found",
    0x6D00: "INS not supported",
    0x6E00: "CLA not supported",
    0x6F00: "internal error",
}


def describe_sw(sw):
    if (sw & 0xFFF0) == 0x63C0:
        return f"wrong PIN, {sw & 0x0F} tries left"
    if (sw & 0xFF00) == 0x6C00:
        return f"wrong Le, correct Le = {sw & 0xFF}"
    return SW_MEANINGS.get(sw, "unknown")


class Card:
    def __init__(self, port, timeout):
        self.timeout = timeout
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY)
        attrs = termios.tcgetattr(self.fd)
        tty.setraw(self.fd)  # raw 8N1: no echo, no CR/LF translation
        attrs = termios.tcgetattr(self.fd)
        attrs[4] = attrs[5] = termios.B115200  # ispeed, ospeed
        attrs[2] &= ~(termios.CRTSCTS if hasattr(termios, "CRTSCTS") else 0)
        attrs[2] |= termios.CLOCAL | termios.CREAD
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)
        termios.tcflush(self.fd, termios.TCIOFLUSH)

    def close(self):
        os.close(self.fd)

    def _read_exact(self, n):
        out = b""
        deadline = time.monotonic() + self.timeout
        while len(out) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(
                    f"timeout: expected {n} bytes, got {len(out)}: {out.hex(' ')}")
            ready, _, _ = select.select([self.fd], [], [], left)
            if ready:
                out += os.read(self.fd, n - len(out))
        return out

    def transmit(self, apdu):
        frame = len(apdu).to_bytes(2, "big") + apdu
        os.write(self.fd, frame)
        length = int.from_bytes(self._read_exact(2), "big")
        if length < 2:
            raise ValueError(f"bad response length {length} (must be >= 2)")
        body = self._read_exact(length)
        return body[:-2], (body[-2] << 8) | body[-1]


def parse_hex(text):
    cleaned = "".join(text.split())
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        raise SystemExit(f"invalid hex: {text!r}")


def send(card, apdu, label=None):
    if label:
        print(f"--- {label}")
    print(f">> {apdu.hex(' ').upper()}")
    data, sw = card.transmit(apdu)
    if data:
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        print(f"<< {data.hex(' ').upper()}  |{printable}|")
    print(f"<< SW {sw:04X}  ({describe_sw(sw)})")
    return data, sw


DEMO = [
    ("GET DATA (tag 0001, Le=4)", "00 CA 00 01 04"),
    ("GET DATA with Le too small -> 6C04", "00 CA 00 01 03"),
    ("GET DATA unknown tag -> 6A88", "00 CA 00 02 04"),
    ("Unsupported CLA -> 6E00", "80 CA 00 01 04"),
    ("Unsupported INS -> 6D00", "00 FF 00 00"),
    ("VERIFY wrong PIN 9999 -> 63C4", "00 20 00 80 04 39 39 39 39"),
    ("VERIFY wrong length -> 6700 (no try consumed)", "00 20 00 80 03 31 32 33"),
    ("VERIFY correct PIN 1234 -> 9000 (counter reset)", "00 20 00 80 04 31 32 33 34"),
    ("Malformed APDU (Lc=2, 1 data byte)", "00 20 00 80 02 31"),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("apdu", nargs="*", help="APDU in hex")
    ap.add_argument("-p", "--port", default="/dev/ttyACM0")
    ap.add_argument("-t", "--timeout", type=float, default=2.0)
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("-i", "--interactive", action="store_true")
    args = ap.parse_args()

    card = Card(args.port, args.timeout)
    try:
        if args.demo:
            for label, hexa in DEMO:
                send(card, parse_hex(hexa), label)
        elif args.interactive:
            print("Type an APDU in hex (empty line or Ctrl+D to quit).")
            while True:
                try:
                    line = input("apdu> ").strip()
                except EOFError:
                    break
                if not line:
                    break
                try:
                    send(card, parse_hex(line))
                except (TimeoutError, ValueError) as e:
                    print(f"!! {e}")
        elif args.apdu:
            send(card, parse_hex(" ".join(args.apdu)))
        else:
            ap.print_help()
    except TimeoutError as e:
        print(f"!! {e}", file=sys.stderr)
        return 1
    finally:
        card.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
