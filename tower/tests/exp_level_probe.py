"""The probes of the levels 1-4 (25.9), the whole sets (not in check-tower-long and not in the nightly run: make check-level-proof runs this file after exp_level_proof.py; the numbers are in
docs/measurements/tower.md): the small sets and the tests of sensitivity are in test_level_probe.py. The four probes run at once (threads, one emulator pair each):
  level 1  16 windows of 16 bits (the table bases of level1_probe.tw), all 744 valid (n, d, s) of each, six contents: 11 904 cases, and the 255 nops: 12 159 cases;
  level 2  the 2304 nibble patterns, the four edge triples and 200 000 triples of the fixed-seed sequence (the number of the random triples of levelproof.py), l2c line by line;
  level 3  every entry of four tables and four arrays: 3692 cases;
  level 4  14 bases of the file (up to the bit 2^33 - 8: a sparse file of 1 GiB), all 136 (n, p) of 16 bits, both kinds, six contents: 1904 cases.
Each spoiled variant of test_level_probe.py is run on its whole set too (the pass l2c with the nibble patterns, the array of the second side of level 3, the request of level 4).
Run: make check-level-proof (or python3 -B tower/tests/exp_level_probe.py)"""
import os
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

sys.dont_write_bytecode = True
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import levelprobe as P
import levelproof as L
from test_level_probe import spoiled_l2c, verdict

RANDOM = 200000
R = {}


def say(*a):
    print(*a, file=sys.stderr, flush=True)


def timed(f):
    t = time.time()
    r = f()
    r['seconds'] = time.time() - t
    return r


def level4(nb, probe_text=None):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'area1.bin')
        with open(path, 'wb') as h:
            h.truncate(0)
        return timed(lambda: P.solo('level4_probe.tw', P.params(nb), files=[path], timeout=1800, probe_text=probe_text))


def setUpModule():
    jobs = {
        'l1': lambda: timed(lambda: P.pair('level1_probe.tw', 'level1_serve.l2', P.params(16, 8, 1), timeout=1800)),
        'l2': lambda: timed(lambda: P.pair('level2_probe.tw', 'chain:l2c', P.params(RANDOM & 255, RANDOM >> 8 & 255, RANDOM >> 16, 5), timeout=3000)),
        'l3': lambda: timed(lambda: P.pair('level3_probe.tw', 'level3_serve.tw', P.params(4), timeout=1800)),
        'l4': lambda: level4(14),
        'l2_spoiled': lambda: timed(lambda: P.pair('level2_probe.tw', spoiled_l2c(), P.params(0, 0, 0, 5), timeout=1800)),
        'l3_spoiled': lambda: timed(lambda: P.pair('level3_probe.tw', 'level3_serve.tw', P.params(4), timeout=1800, second_text=P.source('level3_serve.tw').replace(
            b'copy &A1@&idx[0:5] &val[0:13]', b'copy &A1@&idx[1:6] &val[0:13]'))),
        'l4_spoiled': lambda: level4(14, P.source('level4_probe.tw').replace(b':put_n block\ncopy &q[44:76] &n32', b':put_n block\ncopy &q[44:76] &c16w')),
    }
    for name in ('level1_probe.tw', 'level2_probe.tw', 'level3_probe.tw', 'level3_serve.tw', 'level4_probe.tw', 'level1_serve.l2'):
        P.image(name)                                                    # the images by the chain first, in one thread
    with ThreadPoolExecutor(len(jobs)) as ex:
        futures = {k: ex.submit(f) for k, f in jobs.items()}
        for k, f in futures.items():
            R[k] = f.result()
    say('\nlevel  cases     bad   probe ticks   second side ticks   seconds')
    for k in ('l1', 'l2', 'l3', 'l4'):
        r = R[k]
        cases, bad = verdict(r['line'])
        say('%-6s %-9d %-5d %-13s %-19s %.0f' % (k, cases, bad, r['pticks'], r.get('sticks', '-'), r['seconds']))


class Whole(unittest.TestCase):
    def test_level1(self):
        self.assertEqual(R['l1']['prc'], 0)
        self.assertEqual(verdict(R['l1']['line']), (16 * len(list(L.valid_cases(16))) + 255, 0))

    def test_level2(self):
        self.assertEqual((R['l2']['prc'], R['l2']['src']), (0, 0))
        self.assertEqual(verdict(R['l2']['line']), (len(L.carry_triples()) + 4 + RANDOM, 0))

    def test_level3(self):
        self.assertEqual(verdict(R['l3']['line']), (3692, 0))

    def test_level4(self):
        self.assertEqual(R['l4']['prc'], 0)
        self.assertEqual(verdict(R['l4']['line']), (14 * 136, 0))

    def test_spoiled_variants_are_found(self):
        cases, bad = verdict(R['l2_spoiled']['line'])
        self.assertEqual(cases, 2304 + 4)
        self.assertTrue(bad > 1000, bad)
        self.assertEqual(verdict(R['l3_spoiled']['line']), (3692, 64))
        cases, bad = verdict(R['l4_spoiled']['line'])
        self.assertEqual(cases, 14 * 136)
        self.assertTrue(bad > 1000, bad)


if __name__ == '__main__':
    unittest.main()
