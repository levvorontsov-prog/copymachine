"""The helpers of the probes of the levels (25.9): two processes on the checked emulator joined by pipes through a go-between, as in test_prove.py. The probe is a program of
the chain (language 3 or 4, tower/programs/prove/level*_probe.tw); the second side is a program too (a text of language 2 for the levels 1 and 2 of the machine itself, language 4 for
the table and the computed address) or the host (level 4: a file of the emulator, -r). Python only builds the images by the chain, starts both, sends the parameters (the first bytes of
the stdin of the probe), and reads the one line the probe writes to its stderr (stdout is the channel).
pair(probe, second, params) -> dict(line, ticks of both, rcs)         solo(probe, params, files) -> the same for a probe with no second program"""
import os
import re
import subprocess
import sys
import threading
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chain
import common
from common import stream

PROGRAMS = os.path.join(common.HERE, 'programs', 'prove')
TIMEOUT = 600
_MEMO = {}
LANG4 = ('level3_serve.tw',)       # texts of language 4 (l4c first: the computed address, the host address); the others are language 3


def source(name):
    with open(os.path.join(PROGRAMS, name), 'rb') as h:
        return h.read()


def image(name, text=None):
    """The image of programs/prove/<name> built by the chain (.tw: language 3, or 4 when the text has a host or computed address: l4c is run when `lang4`; .l2: language 2)."""
    key = (name, text)
    if key not in _MEMO:
        src = text if text is not None else source(name)
        if name.endswith('.l2'):
            _MEMO[key] = (l2_image(src), 2)
        else:
            _MEMO[key] = chain.build(src, lang4=name in LANG4)
    return _MEMO[key]


def resolve(name, text=None):
    """(image, A, P) of a program: `chain:<pass>` is a pass of the chain (l2c, l3c ...), else a file of programs/prove."""
    if isinstance(name, tuple):
        return name
    if name.startswith('chain:'):
        return chain.tool(name[6:])
    img, P = image(name, text)
    return img, 20, P


def l2_image(src):
    """The image of a text of language 2 (the chain: l2l twice over the text, then the seed)."""
    t = src + b'\0'
    return chain.step('seed', 'seed', chain.step('l2l', 'l2l', t + t))


def audit(err):
    """(what the program wrote to its own stderr, the ticks of the checked emulator)."""
    m = re.search(rb'VM1_AUDIT_TICKS=(\d+)', err)
    return err.split(b'VM1_AUDIT')[0], int(m.group(1)) if m else None


def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def relay(src, dst, fault, log):
    """The bytes of src go to dst; fault(i, byte) gives the byte to send (None cuts: that byte and the rest are dropped); log gets the bytes as they were; at the end dst is closed."""
    n = 0
    try:
        while True:
            chunk = os.read(src, 65536)
            if not chunk:
                break
            out = bytearray()
            for b in chunk:
                log.append(b)
                f = fault(n, b)
                n += 1
                if f is None:
                    return
                out.append(f)
            try:
                write_all(dst, bytes(out))
            except OSError:
                pass
    finally:
        os.close(dst)
        os.close(src)


def pair(probe, second, params=b'', fault=lambda i, b: b, timeout=TIMEOUT, probe_text=None, second_text=None):
    """The probe (a name in programs/prove) and the second side joined by two pipes: the images go first into their stdins, then the parameters into the stdin of the probe, then the answers
    of the second side (`fault` is applied to them). Returns dict(line, pticks, sticks, prc, src, serr)."""
    pimg, pA, pP = resolve(probe, probe_text)
    simg, sA, sP = resolve(second, second_text)
    s_in_r, s_in_w = os.pipe()
    s_out_r, s_out_w = os.pipe()
    p_in_r, p_in_w = os.pipe()
    p_out_r, p_out_w = os.pipe()
    procs = []
    try:
        s = subprocess.Popen([common.CHK, '-s', str(2 ** sA - 6), '-p', str(sP), '-t', '0'], stdin=s_in_r, stdout=s_out_w, stderr=subprocess.PIPE)
        procs.append(s)
        p = subprocess.Popen([common.CHK, '-s', str(2 ** pA - 6), '-p', str(pP), '-t', '0'], stdin=p_in_r, stdout=p_out_w, stderr=subprocess.PIPE)
        procs.append(p)
        for fd in (s_in_r, s_out_w, p_in_r, p_out_w):
            os.close(fd)
        write_all(s_in_w, simg)
        write_all(p_in_w, pimg + params)
        log = bytearray()
        threads = [threading.Thread(target=relay, args=(s_out_r, p_in_w, fault, bytearray()), daemon=True),
                   threading.Thread(target=relay, args=(p_out_r, s_in_w, lambda i, b: b, log), daemon=True)]
        for t in threads:
            t.start()
        end, res = time.monotonic() + timeout, []
        for q in procs:
            try:
                _, err = q.communicate(timeout=max(0.1, end - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise AssertionError('the process did not finish in %d s (a blocked read): killed' % timeout) from None
            res.append((q.returncode, err))
        for t in threads:
            t.join(5)
    finally:
        for q in procs:
            if q.poll() is None:
                q.kill()
                q.communicate()
    (src, serr), (prc, perr) = res
    line, pticks = audit(perr)
    sline, sticks = audit(serr)
    return dict(line=line.decode(errors='replace'), pticks=pticks, sticks=sticks, prc=prc, src=src, serr=sline.decode(errors='replace'), traffic=len(log))


def solo(probe, params=b'', files=(), timeout=TIMEOUT, probe_text=None):
    """A probe whose second side is the host: one process, -r files (the areas 1...), the stdin is the parameters."""
    img, P = image(probe, probe_text)
    t0 = time.monotonic()
    r = common.run(img, 20, P, checked=True, limit=0, stdin=params, files=files)
    line = r.err.split('VM1_AUDIT')[0]
    return dict(line=line, pticks=r.ticks, prc=r.rc, seconds=time.monotonic() - t0)


def params(*values):
    """The parameter bytes as `key` stores them: one byte each."""
    return b''.join(stream(v, 8) for v in values)
