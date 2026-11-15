"""The probes of the levels 1-4 (25.9, 7.2.40 B.2-B.3): the proof of a level done by a program of the chain through a channel, not by a loop of Python (levelproof.py is that loop). The probe is
a program of language 3 (tower/programs/prove/level*_probe.tw) which runs on the checked emulator, sends the second side what to do (addresses, lengths, values), takes the answers and compares
them with what it knows; it writes one line to stderr: `cases XXXXXX bad XXXXXX`. Python here only builds the images by the chain (levelprobe.py), starts both sides, sends the parameters and
compares that one line. The second sides: level 1 the machine's own row of four numbers (level1_serve.l2, a text of language 2), level 2 the pass l2c, level 3 a text of language 4 with
tables and computed addresses (level3_serve.tw), level 4 the host (a file, -r). The small sets are here (about 20 s on a warm cache of chain.py); the whole sets are in exp_level_probe.py
(make check-level-proof). Each level has a test of sensitivity: a spoiled second side (a line of the pass, an entry of a table, a field of a request, a missing file), a wrong answer on
the way, a second side that is silent: the probe says bad.
Run: make check-tower  or  python3 -B tower/tests/test_level_probe.py"""
import os
import re
import sys
import tempfile

sys.dont_write_bytecode = True
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain
import common
import levelprobe as P
import levelproof as L

PROGRAMS = os.path.join(common.HERE, 'programs')


def setUpModule():
    common.ensure_built()


def verdict(line):
    """(cases, bad) of the line `cases XXXXXX bad XXXXXX`."""
    m = re.fullmatch(r'cases ([0-9a-f]{6}) bad ([0-9a-f]{6})\n', line)
    assert m, line
    return int(m.group(1), 16), int(m.group(2), 16)


def spoiled_l2c():
    """The pass l2c made from its text with one line of the word `c` spoiled (the end of the second interval is twice the start plus nothing: s + n becomes s + s), in a directory outside
    the repository; the chain makes the image (l3c, l2l, seed): (image, A, P) for levelprobe."""
    with open(os.path.join(PROGRAMS, 'l2c.tw'), 'rb') as h:
        src = h.read()
    bad = src.replace(b'add &X2 &X0 &S2', b'add &X2 &X2 &S2')
    assert bad != src
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, 'l2c.tw')
        with open(path, 'wb') as h:
            h.write(bad)
        with open(path, 'rb') as h:
            img = chain.step('seed', 'seed', chain.language1(h.read()))
    return img, 20, 2


class Sets(unittest.TestCase):
    def test_the_sets_are_those_of_levelproof(self):
        """The numbers of cases the probes count are the sizes of the sets of levelproof.py: 744 valid (n, d, s) of a 16-bit window; 255 pairs (d, s) of the nops (16 * 16 minus d = s = S);
        2304 patterns of a nibble step; 136 = 16 * 17 / 2 (n, p)."""
        self.assertEqual(len(list(L.valid_cases(16))), 744)
        self.assertEqual(len(L.carry_triples()), 2304)
        self.assertEqual(sum(17 - n for n in range(1, 17)), 136)


class Level1(unittest.TestCase):
    """Level 1, the row of four numbers, and the word `copy n d s` of level 2 as the row it is defined by: 744 cases per window, the windows are the first of the table of the probe;
    the nops (n = 0) at the edges: 255 cases."""

    def test_windows_and_nops(self):
        r = P.pair('level1_probe.tw', 'level1_serve.l2', P.params(2, 8, 1))
        self.assertEqual((r['prc'], r['src']), (0, 0))
        self.assertEqual(verdict(r['line']), (2 * 744 + 255, 0))

    def test_one_wrong_answer_is_one_bad_case(self):
        """The bit of one answer is flipped on the way: one case bad, nothing else."""
        r = P.pair('level1_probe.tw', 'level1_serve.l2', P.params(1, 2, 0), fault=lambda i, b: b ^ 1 if i == 50 else b)
        n = sum(1 for n_, d, s in L.valid_cases(16) if n_ <= 2)
        self.assertEqual(verdict(r['line']), (n, 1))

    def test_silent_second_side(self):
        """No answer at all: the cell of the answer is not the right one, every case is bad, nothing waits for ever."""
        r = P.pair('level1_probe.tw', 'level1_serve.l2', P.params(1, 2, 0), fault=lambda i, b: None)
        n, bad = verdict(r['line'])
        self.assertEqual((n, bad), (422, 422))

    def test_spoiled_second_side(self):
        """The layer is read one byte off (r 288 328 for r 280 320): the fields of the row are wrong, the checked emulator stops it, every case is bad."""
        src = P.source('level1_serve.l2')
        bad = src.replace(b'r 280 320 fffffb fffffb', b'r 288 328 fffffb fffffb')
        self.assertNotEqual(bad, src)
        r = P.pair('level1_probe.tw', 'level1_serve.l2', P.params(1, 2, 0), second_text=bad)
        self.assertNotEqual(r['src'], 0)
        self.assertEqual(verdict(r['line']), (422, 422))


class Level2(unittest.TestCase):
    """Level 2, `c n d s` = `r d d+n s s+n`: the pass l2c is the second side."""

    def test_patterns_and_sequence(self):
        """The nibble patterns of two positions (256 + 512 triples), the four edge triples and 40 of the fixed-seed sequence."""
        r = P.pair('level2_probe.tw', 'chain:l2c', P.params(40, 0, 0, 2))
        self.assertEqual((r['prc'], r['src']), (0, 0))
        self.assertEqual(verdict(r['line']), (256 + 512 + 4 + 40, 0))

    def test_one_wrong_answer(self):
        r = P.pair('level2_probe.tw', 'chain:l2c', P.params(0, 0, 0, 1), fault=lambda i, b: b ^ 1 if i == 60 else b)
        self.assertEqual(verdict(r['line']), (256 + 4, 1))

    def test_silent_second_side(self):
        r = P.pair('level2_probe.tw', 'chain:l2c', P.params(0, 0, 0, 1), fault=lambda i, b: None)
        self.assertEqual(verdict(r['line']), (260, 260))

    def test_spoiled_pass(self):
        """A line of the pass l2c spoiled (the sum s + n made s + s): the probe finds the cases (not all: s = n gives the same)."""
        r = P.pair('level2_probe.tw', spoiled_l2c(), P.params(0, 0, 0, 1))
        cases, bad = verdict(r['line'])
        self.assertEqual(cases, 260)
        self.assertTrue(200 < bad <= cases, bad)


class Level3(unittest.TestCase):
    """Level 3, the function: tables of lut and arrays with the computed address, four shapes, every entry."""

    def test_all_entries(self):
        r = P.pair('level3_probe.tw', 'level3_serve.tw', P.params(4))
        self.assertEqual((r['prc'], r['src']), (0, 0))
        self.assertEqual(verdict(r['line']), (4 + 32 + 256 + 1024 + 2 * (4 + 32 + 128 + 1024), 0))

    def test_two_shapes(self):
        r = P.pair('level3_probe.tw', 'level3_serve.tw', P.params(2))
        self.assertEqual(verdict(r['line']), (4 + 32 + 2 * (4 + 32), 0))

    def test_spoiled_table_entry(self):
        """One entry of a table of the second side spoiled (the entry 0 of the table 1: 78 for 77): one case bad."""
        src = P.source('level3_serve.tw')
        bad = src.replace(b':T1 table 5 13\n  77 78', b':T1 table 5 13\n  78 78')
        self.assertNotEqual(bad, src)
        r = P.pair('level3_probe.tw', 'level3_serve.tw', P.params(2), second_text=bad)
        self.assertEqual(verdict(r['line']), (108, 1))

    def test_silent_second_side(self):
        r = P.pair('level3_probe.tw', 'level3_serve.tw', P.params(1), fault=lambda i, b: None)
        self.assertEqual(verdict(r['line']), (4 + 2 * 4, 4 + 2 * 4))


class Level4(unittest.TestCase):
    """Level 4, the long copy to and from the host: a file is the area 1, the probe makes the requests of SYS."""

    def run_probe(self, nb, probe_text=None, with_file=True):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, 'area1.bin')
            with open(path, 'wb') as h:
                h.truncate(0)
            return P.solo('level4_probe.tw', P.params(nb), files=[path] if with_file else [], probe_text=probe_text)

    def test_four_bases(self):
        r = self.run_probe(4)
        self.assertEqual(r['prc'], 0)
        self.assertEqual(verdict(r['line']), (4 * 136, 0))

    def test_no_area(self):
        """No file: the area is not there, reads are zeros, the writes are lost: the six contents are not read back, every case is bad."""
        r = self.run_probe(2, with_file=False)
        self.assertEqual(verdict(r['line']), (2 * 136, 2 * 136))

    def test_spoiled_request(self):
        """The put of n bits asks for 16 (the field arg of the request is the constant 16): the bits after the n are overwritten, most cases are bad."""
        src = P.source('level4_probe.tw')
        bad = src.replace(b':put_n block\ncopy &q[44:76] &n32', b':put_n block\ncopy &q[44:76] &c16w')
        self.assertNotEqual(bad, src)
        r = self.run_probe(2, probe_text=bad)
        cases, nbad = verdict(r['line'])
        self.assertEqual(cases, 272)
        self.assertTrue(200 < nbad < cases, nbad)


class Texts(unittest.TestCase):
    def test_probes_are_in_the_subset_of_l3c(self):
        """The chain compiler reads the probes (and the second sides): no word of Python only."""
        for name in ('level1_probe.tw', 'level2_probe.tw', 'level3_probe.tw', 'level4_probe.tw', 'level3_serve.tw'):
            with self.subTest(name):
                img, p = P.image(name)
                self.assertGreater(len(img), 1000)
        img, p = P.image('level1_serve.l2')
        self.assertGreater(len(img), 100)


if __name__ == '__main__':
    unittest.main()
