#!/usr/bin/env python3
r"""
pcapgrep - search packet captures for text, even when it is split across
packets, compressed, or encoded. Reads .pcap and .pcapng files using only
the Python 3 standard library: no installs, works offline.

A companion to Wireshark: it reads the same capture files but does not need
Wireshark or tshark installed. Use it to find which stream holds your text,
then open that stream in Wireshark for a closer look.

Reassembles TCP streams and UDP/ICMP flows, then searches each one as-is and
after trying common decodings: gzip/zlib, HTTP chunked, base64, base32, hex,
URL-encoding, ROT13, reversed text, single-byte XOR, UTF-16 text, doubled
characters, and one-character-per-packet channels (including DNS query names).

Searches are case-sensitive by default; add -i to ignore case.

Examples:
  pcapgrep.py capture.pcapng password                    # any word
  pcapgrep.py capture.pcap -i "authorization:"           # ignore upper/lower case
  pcapgrep.py capture.pcap -e '[\w.+-]+@[\w-]+\.[\w.]+'  # pattern, e.g. emails
  pcapgrep.py capture.pcap --flag CTF                    # CTF flags: CTF{...}
  pcapgrep.py capture.pcap secret --no-decode            # plain text only
  pcapgrep.py capture.pcap --list                        # list streams

Exit status: 0 if something matched, 1 if not, 2 on error (like grep).
"""
import argparse, base64, binascii, ipaddress, re, struct, sys, zlib
from collections import defaultdict

# ---------------------------------------------------------------- reading

def packets(path):
    """Yield (linktype, frame bytes) from a pcap or pcapng file."""
    with open(path, "rb") as f:
        d = f.read()
    magic = d[:4]
    if magic == b"\x0a\x0d\x0d\x0a":  # pcapng
        i, linktypes, e = 0, [], "<"
        while i + 12 <= len(d):
            if d[i:i+4] == b"\x0a\x0d\x0d\x0a":
                e = "<" if d[i+8:i+12] == b"\x4d\x3c\x2b\x1a" else ">"
                linktypes = []
            btype, blen = struct.unpack(e + "II", d[i:i+8])
            if blen < 12:
                break
            body = d[i+8:i+blen-4]
            if btype == 1:
                linktypes.append(struct.unpack(e + "H", body[:2])[0])
            elif btype == 6:
                iface, _, _, cap, _ = struct.unpack(e + "IIIII", body[:20])
                yield (linktypes[iface] if iface < len(linktypes) else 1), body[20:20+cap]
            elif btype == 3:
                yield (linktypes[0] if linktypes else 1), body[4:]
            i += blen
        return
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        raise ValueError("not a pcap or pcapng file")
    lt = struct.unpack(e + "I", d[20:24])[0]
    i = 24
    while i + 16 <= len(d):
        cap = struct.unpack(e + "I", d[i+8:i+12])[0]
        yield lt, d[i+16:i+16+cap]
        i += 16 + cap

def ip_layer(lt, p):
    if lt == 1:  # Ethernet (with optional VLAN tags)
        if len(p) < 14:
            return None
        et, off = struct.unpack(">H", p[12:14])[0], 14
        while et in (0x8100, 0x88a8) and len(p) >= off + 4:
            et, off = struct.unpack(">H", p[off+2:off+4])[0], off + 4
        return p[off:] if et in (0x0800, 0x86dd) else None
    if lt == 113: return p[16:]           # Linux cooked
    if lt == 276: return p[20:]           # Linux cooked v2
    if lt in (0, 108): return p[4:]       # BSD loopback
    if lt in (101, 12, 14, 228, 229): return p  # raw IP
    return None

def parse(ip):
    """Return (proto, src, dst, seq, payload) or None."""
    if not ip:
        return None
    v = ip[0] >> 4
    if v == 4 and len(ip) >= 20:
        ihl = (ip[0] & 15) * 4
        tot = struct.unpack(">H", ip[2:4])[0] or len(ip)
        proto, src, dst, l4 = ip[9], ip[12:16], ip[16:20], ip[ihl:tot]
    elif v == 6 and len(ip) >= 40:
        proto, src, dst, l4 = ip[6], ip[8:24], ip[24:40], ip[40:]
    else:
        return None
    s, t = str(ipaddress.ip_address(src)), str(ipaddress.ip_address(dst))
    if v == 6:
        s, t = f"[{s}]", f"[{t}]"
    if proto == 6 and len(l4) >= 20:
        sp, dp, seq = struct.unpack(">HHI", l4[:8])
        return ("TCP", f"{s}:{sp}", f"{t}:{dp}", seq, l4[(l4[12] >> 4) * 4:])
    if proto == 17 and len(l4) >= 8:
        sp, dp = struct.unpack(">HH", l4[:4])
        return ("UDP", f"{s}:{sp}", f"{t}:{dp}", None, l4[8:])
    if proto in (1, 58) and len(l4) >= 8:
        return ("ICMP", s, t, None, l4[8:])
    return None

def reassemble(segs):
    """Order TCP segments by sequence number, dropping retransmitted overlap."""
    if not segs:
        return b""
    base = min(segs)
    out, nxt = bytearray(), None
    for s in sorted(segs, key=lambda x: (x - base) % 2**32):
        pl, rel = segs[s], (s - base) % 2**32
        if nxt is None or rel >= nxt:
            out += pl
            nxt = rel + len(pl)
        elif rel + len(pl) > nxt:
            out += pl[nxt - rel:]
            nxt = rel + len(pl)
    return bytes(out)

def dns_first_label(payload):
    i = 12
    if len(payload) > i and 0 < payload[i] < 64:
        return payload[i+1:i+1+payload[i]]
    return b""

def load_streams(path):
    tcp, other, dns = defaultdict(dict), defaultdict(list), []
    for lt, p in packets(path):
        r = parse(ip_layer(lt, p))
        if not r or not r[4]:
            continue
        proto, a, b, seq, pl = r
        if proto == "TCP":
            tcp[(a, b)].setdefault(seq, pl)
        else:
            other[(proto, a, b)].append(pl)
            if proto == "UDP" and (a.endswith(":53") or b.endswith(":53")):
                dns.append(dns_first_label(pl))
    streams = []  # (name, data, is_aggregate)
    for (a, b), segs in tcp.items():
        streams.append((f"TCP {a} -> {b}", reassemble(segs), False))
    for (proto, a, b), pls in other.items():
        streams.append((f"{proto} {a} -> {b}", b"".join(pls), False))
        if len(pls) > 1:
            streams.append((f"{proto} {a} -> {b} (1st byte of each packet)", bytes(x[0] for x in pls), True))
            streams.append((f"{proto} {a} -> {b} (last byte of each packet)", bytes(x[-1] for x in pls), True))
    if any(dns):
        streams.append(("DNS query names (first labels joined)", b"".join(dns), True))
    return streams

# ---------------------------------------------------------------- decoding

PRINTABLE = bytes(range(32, 127)) + b"\t\n\r"
ROT13 = bytes.maketrans(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    b"NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm")
XOR = [bytes(c ^ k for c in range(256)) for k in range(256)]

def printable_ratio(b):
    if not b:
        return 0
    sample = b[:2048]
    return 1 - len(sample.translate(None, PRINTABLE)) / len(sample)

def xor_keys(blob, anchor):
    """Find single-byte XOR keys that would turn part of blob into anchor.
    XOR-ing neighbouring bytes cancels the key, so one pass finds every key.
    A key only counts if the decoded text around the hit is readable."""
    if len(anchor) < 3 or len(blob) < len(anchor):
        return []
    n = len(blob)
    diffs = (int.from_bytes(blob[:-1], "big") ^ int.from_bytes(blob[1:], "big")).to_bytes(n - 1, "big")
    sig = bytes(anchor[i] ^ anchor[i+1] for i in range(len(anchor) - 1))
    keys = []
    for m in re.finditer(b"(?=" + re.escape(sig) + b")", diffs):
        pos = m.start()
        k = blob[pos] ^ anchor[0]
        if k == 0 or k in keys:
            continue
        window = blob[max(0, pos - 16):pos + len(anchor) + 32].translate(XOR[k])
        if printable_ratio(window) >= 0.75:
            keys.append(k)
    return keys

def inflate(data):
    """Decompress gzip/zlib/deflate, keeping whatever decodes before an error."""
    for wb in (47, -15):
        d, out = zlib.decompressobj(wb), bytearray()
        try:
            for i in range(0, len(data), 4096):
                out += d.decompress(data[i:i+4096])
                if d.eof:
                    break
        except zlib.error:
            pass
        if out:
            return bytes(out)
    return b""

def dechunk(body):
    out, i = bytearray(), 0
    while True:
        m = re.match(rb"([0-9a-fA-F]+)[^\r\n]*\r\n", body[i:])
        if not m:
            break
        n = int(m.group(1), 16)
        if n == 0:
            break
        start = i + m.end()
        out += body[start:start+n]
        i = start + n + 2
    return bytes(out)

def candidates(blob, how, anchor):
    """Yield (decoded bytes, label, loose) for each decoding worth trying."""
    last = how.rsplit(" -> ", 1)[-1]
    whole = last in ("plain", "decompressed", "dechunked", "base64", "base32", "hex", "url-decoded") or last.startswith("XOR")
    # HTTP chunked bodies
    for m in re.finditer(rb"Transfer-Encoding:\s*chunked.*?\r\n\r\n", blob, re.I | re.S):
        body = dechunk(blob[m.end():])
        if body:
            yield body, "dechunked", False
    # compressed data
    for m in re.finditer(rb"\x1f\x8b\x08|\x78[\x01\x5e\x9c\xda]", blob):
        out = inflate(blob[m.start():])
        if len(out) > 4:
            yield out, "decompressed", False
    # base64 / base32 / hex runs
    for m in re.finditer(rb"[A-Za-z0-9+/_-]{16,}={0,2}", blob):
        s = m.group().replace(b"-", b"+").replace(b"_", b"/")
        for cut in range(4):
            t = s[cut:]
            try:
                yield base64.b64decode(t + b"=" * (-len(t) % 4)), "base64", False
            except (binascii.Error, ValueError):
                pass
    for m in re.finditer(rb"[A-Z2-7]{16,}={0,6}", blob):
        t = m.group()
        try:
            yield base64.b32decode(t + b"=" * (-len(t) % 8)), "base32", False
        except (binascii.Error, ValueError):
            pass
    for m in re.finditer(rb"(?:[0-9a-fA-F]{2}[\s:]?){8,}", blob):
        try:
            yield binascii.unhexlify(re.sub(rb"[\s:]", b"", m.group())), "hex", False
        except (binascii.Error, ValueError):
            pass
    if b"%" in blob:
        yield bytes(re.sub(rb"%([0-9a-fA-F]{2})", lambda x: bytes([int(x.group(1), 16)]), blob)), "url-decoded", False
    # single-byte XOR (only when there is a literal to look for)
    if anchor and last == "plain":
        for k in xor_keys(blob, anchor):
            yield blob.translate(XOR[k]), f"XOR 0x{k:02x}", False
    # whole-blob transforms: never chained back to back
    if whole:
        yield blob.translate(ROT13), "rot13", False
        yield blob[::-1], "reversed", False
        if b"\x00" in blob:
            yield blob.replace(b"\x00", b""), "nulls-removed", False   # UTF-16 text
        yield re.sub(rb"(.)\1", rb"\1", blob, flags=re.S), "de-duplicated", True

# ---------------------------------------------------------------- searching

class Searcher:
    def __init__(self, pattern, anchor, context, depth, decode):
        self.pattern, self.anchor, self.context = pattern, anchor, context
        self.depth, self.decode = depth, decode
        self.hits = {}  # (text, where) -> (how, before, text, after, loose)

    def run(self, blob, where):
        self.seen = set()
        self._search(blob, where, "plain", 0, False)

    def _search(self, blob, where, how, depth, loose):
        if not blob:
            return
        h = hash(blob)
        if h in self.seen:
            return
        self.seen.add(h)
        for m in self.pattern.finditer(blob):
            text = m.group()
            key = (text.lower(), where)
            if key not in self.hits or (self.hits[key][4] and not loose):
                a, b = max(0, m.start() - self.context), m.end() + self.context
                self.hits[key] = (how, blob[a:m.start()], text, blob[m.end():b], loose)
        if not self.decode or depth >= self.depth:
            return
        for out, label, lz in candidates(blob, how, self.anchor):
            if out and out != blob:
                # only keep digging into decodings that look meaningful
                if depth + 1 < self.depth and printable_ratio(out) < 0.6 and label not in ("decompressed", "dechunked") and not label.startswith("XOR"):
                    for m in self.pattern.finditer(out):
                        self._record_leaf(m, out, where, how + " -> " + label, loose or lz)
                    continue
                self._search(out, where, how + " -> " + label, depth + 1, loose or lz)

    def _record_leaf(self, m, blob, where, how, loose):
        key = (m.group().lower(), where)
        if key not in self.hits:
            a, b = max(0, m.start() - self.context), m.end() + self.context
            self.hits[key] = (how, blob[a:m.start()], m.group(), blob[m.end():b], loose)

    def results(self, aggregate_names):
        hits = list(self.hits.items())
        found = defaultdict(set)      # stream -> texts found there
        has_strict = set()            # streams with a non-loose match
        for (txt, where), v in hits:
            found[where].add(txt)
            if not v[4]:
                has_strict.add(where)
        out = []
        for (txt, where), (how, pre, text, post, loose) in hits:
            last = how.rsplit(" -> ", 1)[-1]
            if loose and where in has_strict:
                continue  # garbled copy of a cleaner match
            if last == "rot13" and txt.translate(ROT13) in found[where]:
                continue  # just the ROT13 echo of a real match
            if last == "reversed" and txt[::-1] in found[where]:
                continue  # just the mirror image of a real match
            out.append((where, how, pre, text, post))
        real = {o[3].lower() for o in out if o[0] not in aggregate_names}
        return [o for o in out if not (o[0] in aggregate_names and o[3].lower() in real)]

# ---------------------------------------------------------------- output

def show(b):
    return bytes(c if 32 <= c < 127 else 46 for c in b).decode()

def main():
    ap = argparse.ArgumentParser(
        description="Search packet captures for text, even when split across packets, compressed or encoded.",
        epilog="Examples:\n  %(prog)s cap.pcapng password\n  %(prog)s cap.pcap -i 'authorization:'\n"
               "  %(prog)s cap.pcap -e '[\\w.+-]+@[\\w-]+\\.[\\w.]+'\n  %(prog)s cap.pcap --flag CTF\n  %(prog)s cap.pcap --list",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file", help="capture file (.pcap or .pcapng)")
    ap.add_argument("text", nargs="?", help="text to search for")
    ap.add_argument("-e", "--regex", metavar="PATTERN", help="search with a regular expression instead")
    ap.add_argument("--flag", metavar="PREFIX", help="find CTF-style flags, e.g. --flag CTF finds CTF{...}")
    ap.add_argument("-i", "--ignore-case", action="store_true", help="case-insensitive match")
    ap.add_argument("-C", "--context", type=int, metavar="N", help="bytes of context around each match (default 40 for text, 0 otherwise)")
    ap.add_argument("--no-decode", action="store_true", help="search plain data only, skip decodings")
    ap.add_argument("--depth", type=int, default=3, metavar="N", help="max layers of decoding to stack (default 3)")
    ap.add_argument("-m", "--max", type=int, default=100, metavar="N", help="max matches to print (default 100)")
    ap.add_argument("--list", action="store_true", help="list streams with sizes and previews, then exit")
    a = ap.parse_args()

    modes = sum(x is not None for x in (a.text, a.regex, a.flag))
    if not a.list and modes != 1:
        ap.error("give exactly one of: TEXT, -e PATTERN, or --flag PREFIX")

    try:
        streams = load_streams(a.file)
    except (OSError, ValueError) as err:
        print(f"pcapgrep: {a.file}: {err}", file=sys.stderr)
        return 2

    if a.list:
        for name, data, _ in sorted(streams, key=lambda s: -len(s[1])):
            print(f"{name}  [{len(data)} bytes]\n    {show(data[:120])}")
        return 0

    flags = re.I | re.S if a.ignore_case else re.S
    if a.flag:
        anchor = (a.flag + "{").encode()
        pattern = re.compile(re.escape(anchor) + rb"[\x20-\x7c\x7e]{0,300}\}", flags)
        context = 0 if a.context is None else a.context
    elif a.regex:
        anchor = None
        try:
            pattern = re.compile(a.regex.encode(), flags)
        except re.error as err:
            print(f"pcapgrep: bad regex: {err}", file=sys.stderr)
            return 2
        context = 0 if a.context is None else a.context
    else:
        anchor = a.text.encode()
        pattern = re.compile(re.escape(anchor), flags)
        context = 40 if a.context is None else a.context
    if a.ignore_case:
        anchor = None  # XOR search needs an exact literal

    s = Searcher(pattern, anchor, context, a.depth, not a.no_decode)
    for name, data, _ in streams:
        s.run(data, name)
    aggregate = {n for n, _, agg in streams if agg}
    results = s.results(aggregate)

    color = sys.stdout.isatty()
    hl = (lambda t: f"\033[1;31m{t}\033[0m") if color else (lambda t: t)
    for n, (where, how, pre, text, post) in enumerate(results[:a.max], 1):
        print(f"[{n}] {where}" + ("" if how == "plain" else f"   (found via: {how.replace('plain -> ', '')})"))
        print(f"    {show(pre)}{hl(show(text))}{show(post)}\n")
    if not results:
        print("No matches. Run with --list to see what streams the capture contains.", file=sys.stderr)
        return 1
    extra = f" (showing first {a.max}; use -m to see more)" if len(results) > a.max else ""
    print(f"{len(results)} match(es) in {len({r[0] for r in results})} stream(s){extra}", file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
