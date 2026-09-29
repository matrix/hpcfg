#!/usr/bin/env python3
"""
hpcfg functional test suite.

One file, standard library only, so that the same command runs on Linux, macOS
and Windows.  It builds every corpus it needs, so nothing outside the tree has
to be downloaded or kept in step.

    python tests/hpcfg_test.py
    python tests/hpcfg_test.py --list
    python tests/hpcfg_test.py -k keyboard -v

The core tests need the hpcfg binary and nothing else.  The interoperability
tests need the readers they are about, and are reported as skipped when those
are not given:

    python tests/hpcfg_test.py --hashcat ../hashcat/hashcat \\
                               --pcfg-cracker ../pcfg_cracker/pcfg_guesser.py \\
                               --pcfg-go ../pcfg-go/pcfg_guesser

The exit status is 0 when every test that ran passed.  A skip is not a failure;
what was skipped, and why, is printed at the end.
"""

import argparse
import configparser
import filecmp
import hashlib
import json
import re
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

# What each sanitizer prints when it finds something.  Checked on every run, so a
# binary built with one turns the whole suite into that sanitizer's test.
SAN_MARKS = ("runtime error:", "ERROR: AddressSanitizer", "WARNING: ThreadSanitizer",
             "ERROR: LeakSanitizer", "SUMMARY: AddressSanitizer",
             "SUMMARY: ThreadSanitizer", "SUMMARY: UndefinedBehaviorSanitizer")

# The sanitizers --full builds and runs the suite against.  Separate builds: address
# and thread cannot be combined, and each wants its own instrumentation of everything.
SANITIZERS = (("address", "-fsanitize=address -fno-omit-frame-pointer"),
              ("thread", "-fsanitize=thread"),
              ("undefined", "-fsanitize=undefined"))

# How far a probability may be off before it counts as wrong.  Terminal lists
# are normalised as they are written, so this is float noise, not tolerance for
# a real difference.
PCFG_MAXLINE = 65536   # include/pcfg_common.h
EPS = 1e-9


# ---------------------------------------------------------------------------
# Test registry
# ---------------------------------------------------------------------------

TESTS = []


class Skip(Exception):
    """Raised by a test that cannot run here.  Not a failure."""


def test(section, needs=None):
    """Register a test.  `needs` names an optional external tool."""
    def deco(fn):
        TESTS.append({
            "section": section,
            "name": fn.__name__[5:] if fn.__name__.startswith("test_") else fn.__name__,
            "fn": fn,
            "needs": needs,
            "doc": (fn.__doc__ or "").strip().split("\n")[0],
        })
        return fn
    return deco


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def check_eq(got, want, what):
    if got != want:
        raise AssertionError("%s: got %r, want %r" % (what, got, want))


# ---------------------------------------------------------------------------
# Running hpcfg
# ---------------------------------------------------------------------------

class Env:
    """Everything a test is handed: the binary, the tools, a scratch directory."""

    def __init__(self, hpcfg, tools, workdir):
        self.hpcfg = hpcfg
        self.tools = tools
        self.workdir = workdir
        self._n = 0
        self.log = []  # every command this test ran, for the transcript a failure leaves

    def tmp(self, name):
        """A fresh path under the scratch directory.  Not created."""
        self._n += 1
        return self.workdir / ("%03d_%s" % (self._n, name))

    def run(self, *args, stdin=None, want_ok=True, timeout=600):
        """Run hpcfg.  Returns (returncode, stdout, stderr) as text."""
        argv = [str(self.hpcfg)] + [str(a) for a in args]
        data = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
        t_started = time.perf_counter()
        p = subprocess.run(argv, input=data, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout)
        out = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace")
        self.log.append({"argv": argv, "rc": p.returncode, "stdout": out, "stderr": err,
                         "elapsed": time.perf_counter() - t_started})
        # A sanitizer says what it found on stderr and, for UBSan, carries on with a
        # zero exit status.  Unchecked, a run under one is a run that proves nothing.
        for mark in SAN_MARKS:
            if mark in err:
                raise AssertionError(
                    "hpcfg %s reported %s\n--- stderr ---\n%s"
                    % (" ".join(str(a) for a in args), mark.strip(), err[:2000]))
        if want_ok and p.returncode != 0:
            raise AssertionError(
                "hpcfg %s exited %d\n--- stdout ---\n%s\n--- stderr ---\n%s"
                % (" ".join(str(a) for a in args), p.returncode, out, err))
        return p.returncode, out, err

    def train(self, corpus, name="rs", *extra):
        """Train on `corpus`, return the ruleset directory."""
        out = self.tmp(name)
        _, _, err = self.run("-t", corpus, "-g", out, *extra)

        # A run that exits 0 has written a ruleset, and every ruleset has a grammar.
        # Checked here so that a training which somehow did not fails on the spot,
        # with its own output to hand, rather than on whatever reads it later.
        grammar = Path(out) / "Grammar" / "grammar.txt"

        if not grammar.is_file():
            raise AssertionError(
                "training exited 0 but wrote no %s\n--- what it printed ---\n%s\n"
                "--- what the directory holds ---\n%s"
                % (grammar, err, "\n".join(sorted(str(q.relative_to(out))
                                                   for q in Path(out).rglob("*"))) or "(nothing)"))

        return out

    def tool(self, key):
        path = self.tools.get(key)
        if not path:
            raise Skip("pass --%s to run this" % key.replace("_", "-"))
        return path


# ---------------------------------------------------------------------------
# Corpora
#
# Built here rather than shipped, and built the same way everywhere: a tiny
# linear congruential generator instead of `random`, whose stream is not
# promised to be stable across Python versions.
# ---------------------------------------------------------------------------

class Rng:
    def __init__(self, seed=20260906):
        self.s = seed & 0xFFFFFFFF

    def next(self):
        self.s = (1103515245 * self.s + 12345) & 0x7FFFFFFF
        return self.s

    def pick(self, seq):
        return seq[self.next() % len(seq)]

    def frac(self):
        return self.next() / float(0x7FFFFFFF)


WORDS = ["love", "monkey", "dragon", "princess", "summer", "winter", "hunter",
         "soccer", "master", "shadow", "ninja", "tiger", "flower", "orange",
         "purple", "silver", "golden", "secret", "forest", "rocket"]
SUFFIX = ["", "1", "12", "123", "1234", "01", "2010", "2011", "2019", "2020",
          "!", "!!", "@", "#1", "99", "007"]
PREFIX = ["", "the", "my", "xx", "i"]
WALKS = ["qwerty", "1qaz2wsx", "asdfgh", "zxcvbn", "1q2w3e", "qazwsx"]


def write_lines(path, lines, newline="\n", encoding="utf-8"):
    """Write text with the line ending we asked for, on every platform."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding=encoding, newline="") as f:
        for line in lines:
            f.write(line + newline)
    return path


def make_corpus(path, n=20000, seed=20260906):
    """A corpus with alpha, digits, symbols, years, walks and compounds in it."""
    r = Rng(seed)
    out = []
    for _ in range(n):
        p = r.frac()
        if p < 0.08:
            w = r.pick(WALKS) + r.pick(SUFFIX)
        elif p < 0.16:
            w = r.pick(WORDS) + r.pick(WORDS) + r.pick(SUFFIX)
        else:
            w = r.pick(PREFIX) + r.pick(WORDS) + r.pick(SUFFIX)
        if r.frac() < 0.03:
            w = w.capitalize()
        out.append(w)
    return write_lines(path, out)


def make_weighted(path, n=4000, sep=":", seed=7):
    r = Rng(seed)
    out = []
    for _ in range(n):
        w = r.pick(PREFIX) + r.pick(WORDS) + r.pick(SUFFIX)
        out.append("%d%s%s" % (1 + r.next() % 40, sep, w))
    return write_lines(path, out)


def repeat(path, words, times=40, newline="\n", encoding="utf-8"):
    lines = [w for w in words for _ in range(times)]
    return write_lines(path, lines, newline=newline, encoding=encoding)


# ---------------------------------------------------------------------------
# Reading a ruleset
# ---------------------------------------------------------------------------

def read_text(path):
    """Bytes to text, tolerating whatever the corpus put in a terminal."""
    return path.read_bytes().decode("utf-8", "surrogateescape")


def prob_file(path):
    """A "value<TAB>probability" list as a dict.  Order is never significant."""
    out = {}
    for line in read_text(path).splitlines():
        i = line.rfind("\t")
        if i < 0:
            continue
        v = line[i + 1:]
        try:
            out[line[:i]] = float(v)
        except ValueError:
            # Cpcfg v1.21 writes a probability as the fraction it came from,
            # "5640/5816" rather than 0.969...  hpcfg never does, but this
            # reads another trainer's lists so the two can be compared.
            n, sep, d = v.partition("/")
            try:
                out[line[:i]] = float(n) / float(d) if sep else None
            except (ValueError, ZeroDivisionError):
                continue
            if out[line[:i]] is None:
                del out[line[:i]]
    return out


def prob_files(root, skip_omen=True):
    """Every probability list in a ruleset, keyed by its path relative to root."""
    out = {}
    root = Path(root)
    for p in sorted(root.rglob("*.txt")):
        rel = p.relative_to(root)
        if skip_omen and rel.parts[0] == "Omen":
            continue
        if rel.name == "totals.txt":
            continue
        out[rel.as_posix()] = prob_file(p)
    return out


def read_config(root):
    cp = configparser.ConfigParser(interpolation=None)
    cp.read_string(read_text(Path(root) / "config.ini"))
    return cp


def structures(root):
    """The base structures and their probabilities."""
    return prob_file(Path(root) / "Grammar" / "grammar.txt")


def split_structure(s):
    """"A8Y1" -> [("A", 8), ("Y", 1)].  "M" -> [("M", 0)]."""
    out = []
    i = 0
    while i < len(s):
        sym = s[i]
        i += 1
        num = ""
        while i < len(s) and s[i].isdigit():
            num += s[i]
            i += 1
        out.append((sym, int(num) if num else 0))
    return out


def tree_files(root):
    root = Path(root)
    return sorted(p.relative_to(root).as_posix()
                  for p in root.rglob("*") if p.is_file())


def compare_rulesets(a, b, ignore=("config.ini",)):
    """Files that differ between two rulesets, config.ini excluded by default.

    Returns (only_in_a, only_in_b, differing).
    """
    fa, fb = set(tree_files(a)), set(tree_files(b))
    for name in ignore:
        fa.discard(name)
        fb.discard(name)
    differ = []
    for rel in sorted(fa & fb):
        if not filecmp.cmp(Path(a) / rel, Path(b) / rel, shallow=False):
            differ.append(rel)
    return sorted(fa - fb), sorted(fb - fa), differ


def assert_same_ruleset(a, b, what, ignore=("config.ini",)):
    only_a, only_b, differ = compare_rulesets(a, b, ignore)
    check(not only_a and not only_b and not differ,
          "%s\n  only in first : %s\n  only in second: %s\n  differing     : %s"
          % (what, only_a[:8], only_b[:8], differ[:8]))


# ---------------------------------------------------------------------------
# Command line and startup
# ---------------------------------------------------------------------------

@test("cli")
def test_binary_runs(env):
    """--version exits 0 and names the program"""
    _, out, _ = env.run("--version")
    check("hpcfg" in out, "--version did not name hpcfg: %r" % out)


@test("cli")
def test_version_states_ruleset_format(env):
    """--version says which ruleset layout it writes"""
    _, out, _ = env.run("--version")
    low = out.lower()
    check("4.x" in low, "--version does not name the layout: %r" % out)
    check("pcfg-cracker" in low,
          "--version does not mention the compatibility format: %r" % out)


@test("cli")
def test_help_lists_every_section(env):
    """-h prints the option table"""
    _, out, err = env.run("-h")
    # Help that was asked for belongs on stdout, where it can be paged or
    # searched.  Only the help shown because the command line was wrong goes
    # to stderr.
    check(out.strip(), "-h printed nothing on stdout")
    check(not err.strip(), "-h wrote to stderr as well: %r" % err[:200])
    for want in ("Training", "Multiword", "Model", "Ruleset", "General"):
        check("[ %s ]" % want in out, "-h has no %s section" % want)
    for want in ("--train", "--ruleset-save", "--coverage", "--rulesets-merge"):
        check(want in out, "-h does not document %s" % want)
    # Every short option the parser takes has to be shown as one.
    for want in ("-w, --weighted", "-s, --sep", "-t, --train", "-c, --coverage"):
        check(want in out, "-h does not show the short form in %r" % want)


@test("cli")
def test_unknown_format_is_refused(env):
    """--ruleset-format takes only the two names it documents"""
    corpus = make_corpus(env.tmp("c.txt"), 200)
    rc, _, err = env.run("-t", corpus, "-g", env.tmp("rs"),
                         "--ruleset-format", "nonsense", want_ok=False)
    check(rc != 0, "a bogus --ruleset-format was accepted")
    check("nonsense" in err, "the error does not quote what was passed: %r" % err)


# Every option, against every mode it could be typed beside.  The rows mirror hp_use[] in
# src/main.c: "T" is a training run, "I" is --ruleset-info, "M" is --rulesets-merge, and the
# letters are the modes that actually read the option.  The sweep below walks the whole grid
# rather than a sample of it, so a row changed on one side and forgotten on the other fails
# here instead of reaching a caller as an option that quietly does nothing.
#
# --ruleset-info and --rulesets-merge are not rows: they choose the mode rather than sit
# beside one, and each is exercised as a base below.
OPTION_MODES = [
    # option and a value it would take,          modes,  what it needs to be legitimate
    (("--train", "@corpus"),                     "TM",   ()),
    (("--ruleset-save", "@out"),                 "TM",   ()),
    (("--ruleset-diff", "@rs_b"),                "I",    ()),
    (("--rulesets-merge-weights", "1:1"),        "M",    ()),
    (("--ruleset-format", "hashcat"),            "TM",   ()),
    (("--weighted",),                            "TM",   ()),
    (("--sep", ":"),                             "TM",   ("--weighted",)),
    (("--count-min", "2"),                       "TM",   ("--weighted",)),
    (("--df-disable",),                          "TM",   ()),
    (("--sensitive-enable",),                    "TM",   ()),
    (("--terminal-count-min", "2"),              "TM",   ()),
    (("--admission-min", "2"),                   "T",    ()),
    (("--multiword-disable",),                   "T",    ()),
    (("--mw-file", "@corpus"),                   "T",    ()),
    (("--mw-save", "@words"),                    "T",    ()),
    (("--mw-threshold", "5"),                    "T",    ()),
    (("--mw-len-min", "4"),                      "T",    ()),
    (("--mw-len-max", "12"),                     "T",    ()),
    (("--omen-ngram", "4"),                      "T",    ()),
    (("--omen-alphabet", "64"),                  "T",    ()),
    (("--omen-alphabet-save", "@freq_out"),      "T",    ()),
    (("--omen-alphabet-file", "@freq_in"),       "T",    ()),
    (("--omen-level-max", "20"),                 "T",    ()),
    (("--coverage", "0.5"),                      "T",    ()),
    (("--memory-max", "1G"),                     "T",    ()),
    (("--threads", "2"),                         "T",    ()),
    (("--comments", "note"),                     "T",    ()),
    (("--encoding", "utf-8"),                    "T",    ()),
    (("--verbose",),                             "T",    ()),
]

# What a refusal for this reason looks like.  A run may still fail for its own reasons - a
# corpus with no counts under --weighted, say - so the check is the sentence, not the status.
NOT_READ = ("has no effect with", "needs --weighted", "ask for opposite things",
            "says how to read a corpus", "says what to compare")


@test("cli")
def test_an_option_the_run_would_not_read_is_refused(env):
    """every option, against every mode: read where the table says, refused everywhere else"""
    # These were accepted, range checked and then dropped.  --sep without --weighted is the
    # one that showed it: the separator is looked for only between a count and a password, so
    # on a plain corpus it changed nothing and the run looked like it had honoured it.
    # --ruleset-info and --rulesets-merge were worse, returning before the training options
    # are ever looked at - 33 of them went through in silence, --comments and --encoding on a
    # merge among them, which write a config.ini the merge fills with nothing.
    # The grid is only complete while it names every option there is.  --help is the list the
    # caller reads, so it is the list this is held to: an option documented and left out of
    # OPTION_MODES would otherwise be swept by nothing at all.
    _, help_out, _ = env.run("-h")
    documented = set(re.findall(r"(--[a-z][a-z-]+)", help_out))
    documented -= {"--train", "--ruleset-save"}          # the bases carry these
    documented -= {"--ruleset-info", "--rulesets-merge"}  # these choose the mode
    documented -= {"--version", "--help"}                 # these print and exit
    swept = {row[0][0] for row in OPTION_MODES}
    missing = sorted(documented - swept)
    check(not missing, "--help documents options no row sweeps: %s" % ", ".join(missing))

    corpus = make_corpus(env.tmp("c.txt"), 200)
    rs_a = env.train(corpus, "ra")
    rs_b = env.train(corpus, "rb")

    # A real frequency file, so --omen-alphabet-file fails for its mode and never its content.
    freq_in = env.tmp("freq.txt")
    env.run("-t", corpus, "-g", env.tmp("fr"), "--omen-alphabet-save", freq_in)

    slot = {"@corpus": str(corpus), "@rs_b": str(rs_b), "@freq_in": str(freq_in)}

    bases = {
        "T": lambda n: ("-t", str(corpus), "-g", str(env.tmp("t%d" % n))),
        "I": lambda n: ("-i", str(rs_a)),
        "M": lambda n: ("--rulesets-merge", str(rs_a), "--rulesets-merge", str(rs_b),
                        "-g", str(env.tmp("m%d" % n)), "-t", str(corpus)),
    }
    called = {"T": "--train", "I": "--ruleset-info", "M": "--rulesets-merge"}

    n = 0
    for (opt, modes, needs) in OPTION_MODES:
        for mode in "TIM":
            n += 1
            fill = dict(slot)
            fill["@out"] = str(env.tmp("o%d" % n))
            fill["@words"] = str(env.tmp("w%d.txt" % n))
            fill["@freq_out"] = str(env.tmp("f%d.txt" % n))
            # The companions are there to make the option legitimate where it is read.  In a
            # mode that reads neither, they would be refused first and the run would be
            # refused over the wrong name.
            with_it = tuple(needs) if mode in modes else ()
            argv = bases[mode](n) + with_it + tuple(fill.get(a, a) for a in opt)

            _, _, err = env.run(*argv, want_ok=False)
            said = [p for p in NOT_READ if p in err]

            if mode in modes:
                check(not said,
                      "%s is read by %s, but the run refused it as unread: %r"
                      % (opt[0], called[mode], err[:300]))
            else:
                check(said,
                      "%s reaches nothing under %s and was accepted anyway: %r"
                      % (opt[0], called[mode], err[:300]))
                check(opt[0] in err,
                      "%s was refused under %s without being named: %r"
                      % (opt[0], called[mode], err[:300]))

    # And each mode still does its job when given only what it reads.
    rc, _, err = env.run("-i", rs_a)
    check(rc == 0, "--ruleset-info alone was refused:\n%s" % err[-300:])
    rc, _, err = env.run("-i", rs_a, "--ruleset-diff", rs_b)
    check(rc == 0, "--ruleset-diff with -i was refused:\n%s" % err[-300:])
    rc, _, err = env.run("-t", corpus, "-g", env.tmp("plain"))
    check(rc == 0, "a plain training run was refused:\n%s" % err[-300:])
    rc, _, err = env.run("--rulesets-merge", rs_a, "--rulesets-merge", rs_b,
                         "-g", env.tmp("mm"), "-t", corpus, "-f", "2")
    check(rc == 0, "a merge using only what it reads was refused:\n%s" % err[-300:])


@test("cli")
def test_the_pairs_that_undo_each_other_are_refused(env):
    """two options that cancel out leave the caller a ruleset they did not ask for"""
    # --mw-file with --multiword-disable used to print a line and carry on, which trained a
    # ruleset without the dictionary that was passed and still exited 0.  The rest said
    # nothing at all.
    corpus = make_corpus(env.tmp("c.txt"), 400)

    def refused(args, *wanted):
        rc, _, err = env.run(*args, want_ok=False)
        check(rc != 0, "%r was accepted although the two cancel out" % (args,))
        for w in wanted:
            check(w in err, "the error does not name %s: %r" % (w, err[:300]))

    base = ("-t", corpus, "-g", env.tmp("rs"))

    for opt in (("--mw-file", str(corpus)), ("--mw-save", str(env.tmp("w.txt"))),
                ("--mw-threshold", "9"), ("--mw-len-min", "6"), ("--mw-len-max", "9")):
        refused(base + ("--multiword-disable",) + opt, opt[0], "--multiword-disable")

    # Without a count there is neither a separator to find nor a threshold to compare.
    refused(base + ("--sep", ":"), "--sep", "--weighted")
    refused(base + ("--count-min", "5"), "--count-min", "--weighted")

    # With one, both are read.
    counted = env.tmp("counted.txt")
    lines = ["%d %s" % (1 + (i % 9), w) for i, w in
             enumerate(open(corpus, encoding="utf-8").read().split())]
    write_lines(counted, lines)
    rc, _, err = env.run("-t", counted, "-g", env.tmp("ok"), "-w", "--sep", " ", "--count-min", "2")
    check(rc == 0, "--weighted with its separator and threshold was refused:\n%s" % err[-400:])


def _knob_corpus(env):
    """A corpus built so that every option below actually bites something in it."""
    import itertools
    rng = random.Random(17)
    short = ["red", "sun", "cat", "owl"]                  # three letters
    long_ = ["dragon", "monkey", "thunder", "diamond"]    # six and seven
    rare  = ["copper", "violet"]

    lines = []
    for w in short + long_:
        for _ in range(100):
            lines.append("%d:%s" % (1 + rng.randrange(9), w))
    # Weight 1, so the three lines sum to 3: under the default --mw-threshold of 5 and over 2.
    # With a heavier weight they would already be known words and the threshold would not bite.
    for w in rare:
        for _ in range(3):
            lines.append("1:%s" % w)
    # The compounds have to be rare, or each is a frequent word in its own right and the
    # splitter leaves it whole - which is what made an earlier run of this look inert.
    # Lengths 6 and 12 to 14, so --mw-len-min and --mw-len-max each exclude a side of it.
    for a, b in itertools.product(short + long_ + rare, repeat=2):
        if a != b:
            lines.append("1:%s%s" % (a, b))
    for i in range(40):
        lines.append("%d:user%d@gmail.com" % (1 + rng.randrange(9), i))
    for i in range(30):
        lines.append("%d:www.example%d.com" % (1 + rng.randrange(9), i))
    lines.append("7:d41d8cd98f00b204e9800998ecf8427e")   # taken for a hash unless --df-disable
    rng.shuffle(lines)

    corpus = write_lines(env.tmp("knobs.txt"), lines)
    known  = write_lines(env.tmp("known.txt"), rare)
    # A different corpus, so --omen-alphabet-file brings an alphabet this one would not choose.
    alien  = write_lines(env.tmp("alien.txt"),
                         ["%d:%s" % (1 + rng.randrange(9),
                                     "".join(rng.choice("zqxjkvwy") for _ in range(8)))
                          for _ in range(400)])
    freq = env.tmp("freq.txt")
    env.run("-t", alien, "-g", env.tmp("fr"), "-w", "--omen-alphabet-save", freq)
    return corpus, known, freq


def _ruleset_digest(path):
    """Everything the run wrote, except the uuid, which is new every time."""
    h = hashlib.md5()
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for f in sorted(files):
            data = (Path(root) / f).read_bytes()
            if f == "config.ini":
                data = b"\n".join(l for l in data.split(b"\n") if not l.startswith(b"uuid"))
            h.update(f.encode() + hashlib.md5(data).digest())
    return h.hexdigest()


@test("cli")
def test_every_option_changes_what_it_says_it_changes(env):
    """an option read by this mode has to reach the ruleset, or it is a no-op nobody sees"""
    # The grid above proves an option is refused where the mode never reads it.  It cannot
    # prove the other half: that where the mode does read it, it still arrives.  An option
    # quietly unhooked inside training - a field dropped in a refactor, a flag that stops
    # being passed down - leaves every one of those checks green.  So each one is set to a
    # value measured to bite on the corpus above, and the ruleset has to come out different.
    corpus, known, freq = _knob_corpus(env)

    base = env.train(corpus, "base", "-w")
    want = _ruleset_digest(base)

    bites = [
        ("--ruleset-format", "pcfg-cracker"),
        ("--count-min", "3"),
        ("--df-disable",),
        ("--sensitive-enable",),
        ("--terminal-count-min", "3"),
        ("--admission-min", "3"),
        ("--multiword-disable",),
        ("--mw-file", str(known)),
        ("--mw-threshold", "2"),
        ("--mw-len-min", "7"),
        ("--mw-len-max", "8"),
        ("--omen-ngram", "3"),
        ("--omen-alphabet", "20"),
        ("--omen-alphabet-file", str(freq)),
        ("--omen-level-max", "5"),
        ("--coverage", "0.9"),
        ("--comments", "a note"),
        ("--encoding", "latin-1"),
    ]
    for i, opt in enumerate(bites):
        rs = env.train(corpus, "k%d" % i, "-w", *opt)
        check(_ruleset_digest(rs) != want,
              "%s was accepted and the ruleset came out identical to one trained without it"
              % opt[0])

    # The three that are meant to leave it alone.  A ruleset that moved with --threads would
    # be a determinism bug, not a feature.
    for i, opt in enumerate((("--threads", "2"), ("--memory-max", "1G"), ("--verbose",))):
        rs = env.train(corpus, "n%d" % i, "-w", *opt)
        check(_ruleset_digest(rs) == want,
              "%s changed the ruleset, which it is not supposed to touch" % opt[0])

    # Two write a file beside the ruleset rather than changing it.
    for opt, where in (("--mw-save", env.tmp("w.txt")), ("--omen-alphabet-save", env.tmp("a.txt"))):
        env.train(corpus, "s" + opt[2:5], "-w", opt, str(where))
        check(Path(where).is_file() and Path(where).stat().st_size > 0,
              "%s wrote no file" % opt)

    # And the separator is what the count is found by: on a corpus that uses ";" the default
    # finds none, and naming it is the whole difference between a ruleset and an error.
    semi = write_lines(env.tmp("semi.txt"),
                       [l.replace(":", ";", 1) for l in
                        Path(corpus).read_text(encoding="utf-8").splitlines() if l])
    rc, _, err = env.run("-t", semi, "-g", env.tmp("nosep"), "-w", want_ok=False)
    check(rc != 0, "a corpus whose separator was never named still trained")
    rc, _, err = env.run("-t", semi, "-g", env.tmp("withsep"), "-w", "--sep", ";")
    check(rc == 0, "--sep did not reach the reader that looks for the count:\n%s" % err[-300:])


@test("cli")
def test_a_ruleset_that_exists_is_not_written_into(env):
    """a ruleset is something a run produced, and the next run must not walk over it"""
    # hp_mkdir () takes EEXIST for success and the writing only ever adds files, so training
    # into a directory that already held a ruleset left the earlier run's lists beside the new
    # ones.  Nothing loaded them - every reader opens the lists the grammar or config.ini names
    # - so the ruleset stayed correct and the mistake stayed invisible.  Cpcfg's -i is the one
    # reader that counts the directory instead, and on such a pair it reported 110 entries for
    # a ruleset that holds 5.
    a = make_corpus(env.tmp("a.txt"), 400)
    b = make_corpus(env.tmp("b.txt"), 400, seed=99)

    first = Path(env.train(a, "keep"))
    before = sorted(p.name for p in (first / "Alpha").iterdir())

    rc, _, err = env.run("-t", b, "-g", first, want_ok=False)
    check(rc != 0, "a second training wrote into a ruleset that was already there")
    check("exists already" in err, "the refusal does not say why: %r" % err[:300])
    check(str(first) in err, "the refusal does not name the path: %r" % err[:300])
    check(sorted(p.name for p in (first / "Alpha").iterdir()) == before,
          "the ruleset was touched before the run gave up")

    # A merge writes a ruleset too, and is refused on the same ground.
    other = env.train(b, "other")
    rc, _, err = env.run("--rulesets-merge", first, "--rulesets-merge", other,
                         "-g", first, "-t", a, want_ok=False)
    check(rc != 0, "a merge wrote into a ruleset that was already there")
    check("exists already" in err, "the merge refusal does not say why: %r" % err[:300])

    # Anything in the way counts, not only a directory: a file by that name is refused too,
    # because the run would otherwise fail later and less clearly.
    afile = env.tmp("inthway")
    Path(afile).write_text("not a ruleset\n", encoding="utf-8")
    rc, _, err = env.run("-t", a, "-g", afile, want_ok=False)
    check(rc != 0, "a file in the way was accepted as an output directory")

    # And a path that is free still trains.
    rc, _, err = env.run("-t", b, "-g", env.tmp("fresh"))
    check(rc == 0, "a path that was free was refused:\n%s" % err[-300:])

    # An empty directory is not a ruleset, and refusing it made an ordinary retry impossible:
    # a run that stops on "no password was counted" has already created the directory, so the
    # caller who fixed the corpus and ran the same command again was told to move out of the
    # way something hpcfg had just made and left empty.
    retry = env.tmp("retry")
    rc, _, err = env.run("-t", a, "-g", retry, "-w", want_ok=False)
    check(rc != 0, "--weighted on a corpus with no counts was supposed to fail")
    check(Path(retry).is_dir() and not any(Path(retry).iterdir()),
          "the failed run did not leave the empty directory this checks for")
    rc, _, err = env.run("-t", a, "-g", retry)
    check(rc == 0, "the retry after a failed run was refused:\n%s" % err[-300:])

    # A directory somebody made by hand is fine for the same reason.
    byhand = env.tmp("byhand")
    Path(byhand).mkdir()
    rc, _, err = env.run("-t", a, "-g", byhand)
    check(rc == 0, "an empty directory made by hand was refused:\n%s" % err[-300:])

    # But anything in it, ruleset or not, is enough to stop the run.
    notempty = env.tmp("notempty")
    Path(notempty).mkdir()
    (Path(notempty) / "notes.txt").write_text("mine\n", encoding="utf-8")
    rc, _, err = env.run("-t", a, "-g", notempty, want_ok=False)
    check(rc != 0, "a directory holding a file was written into")
    check("exists already" in err, "the refusal does not say why: %r" % err[:300])


@test("cli")
def test_usage_on_a_bad_option_goes_to_stderr(env):
    """the help shown because the command line was wrong is not stdout"""
    rc, out, err = env.run("--no-such-option", want_ok=False)
    check(rc != 0, "an unknown option was accepted")
    check(not out.strip(), "a rejected command line wrote to stdout: %r" % out[:200])
    check(err.strip(), "a rejected command line said nothing on stderr")


@test("cli")
def test_numeric_options_refuse_what_is_not_a_number(env):
    """a mistyped figure is an error, never a silent zero"""
    corpus = make_corpus(env.tmp("c.txt"), 400)
    # -c is the one that mattered: 0 means "OMEN alone", so a coverage that
    # read as zero threw the whole grammar away without saying anything.
    cases = [("--coverage", "O.6"), ("--coverage", "abc"),
             ("--omen-alphabet", "xx"), ("--threads", "two"),
             ("--terminal-count-min", "5x"), ("--admission-min", ""),
             ("--mw-threshold", "-"), ("--count-min", "1e3"),
             ("--mw-len-min", "four"), ("--mw-len-max", "12.5")]
    for opt, bad in cases:
        rc, _, err = env.run("-t", corpus, "-g", env.tmp("rs"), opt, bad,
                             want_ok=False)
        check(rc != 0, "%s %r was accepted" % (opt, bad))
        check(opt in err, "the error for %s %r does not name the option: %r"
              % (opt, bad, err))


@test("cli")
def test_coverage_zero_is_only_reached_on_purpose(env):
    """the grammar is discarded only when a real zero asks for it"""
    corpus = make_corpus(env.tmp("c.txt"), 2000)
    asked = structures(env.train(corpus, "zero", "-c", "0"))
    check_eq(sorted(asked), ["M"], "an explicit -c 0 no longer means OMEN alone")
    rc, _, _ = env.run("-t", corpus, "-g", env.tmp("typo"), "-c", "O",
                       want_ok=False)
    check(rc != 0, "a coverage that is not a number still trained something")

    # --coverage was the one value out of range that was corrected rather than refused: it
    # printed "training at 0.6" and went on, so a script that meant 0.06 and typed 6 got a
    # ruleset built to a coverage nobody asked for.  And "nan" passed every range check,
    # because NaN is neither below a bound nor above one, which left the escape out of the
    # grammar with no word said.
    for bad in ("5", "-1", "1.0001", "nan", "-nan", "inf", "-inf", "1e400"):
        rc, _, err = env.run("-t", corpus, "-g", env.tmp("cov%s" % bad), "-c", bad,
                             want_ok=False)

        check(rc != 0, "--coverage %s was accepted" % bad)
        check("--coverage" in err, "--coverage %s was refused without being named: %r"
              % (bad, err[-200:]))
        check(not Path(env.tmp("cov%s" % bad)).exists() or
              not any(Path(env.tmp("cov%s" % bad)).iterdir()),
              "--coverage %s was refused and a ruleset was written anyway" % bad)

    # The ends of the range are values, not mistakes.
    for good in ("0", "1", "0.6"):
        rc, _, err = env.run("-t", corpus, "-g", env.tmp("ok%s" % good), "-c", good,
                             want_ok=False)

        check(rc == 0, "--coverage %s was refused:\n%s" % (good, err[-200:]))


@test("cli")
def test_missing_corpus_is_refused(env):
    """a corpus that is not there fails, and says so"""
    rc, _, err = env.run("-t", env.tmp("absent.txt"), "-g", env.tmp("rs"),
                         want_ok=False)
    check(rc != 0, "training on a missing file succeeded")
    check("cannot read" in err.lower(), "unhelpful error: %r" % err)


@test("cli")
def test_missing_ruleset_is_refused(env):
    """-i on a directory that is not there fails"""
    rc, _, _ = env.run("-i", env.tmp("absent_dir"), want_ok=False)
    check(rc != 0, "inspecting a missing ruleset succeeded")


# ---------------------------------------------------------------------------
# Ruleset layout
# ---------------------------------------------------------------------------

@test("structure")
def test_ruleset_layout(env):
    """training writes the directories the readers open"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 8000))
    for rel in ("config.ini", "totals.txt", "Grammar/grammar.txt"):
        check((rs / rel).is_file(), "missing %s" % rel)
    for d in ("Alpha", "Digits", "Other", "Capitalization", "Grammar", "Omen"):
        check((rs / d).is_dir(), "missing directory %s" % d)


@test("structure")
def test_config_ini_has_the_required_keys(env):
    """config.ini carries the sections a reader looks for"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 3000))
    cp = read_config(rs)
    for sect in ("TRAINING_PROGRAM_DETAILS", "TRAINING_DATASET_DETAILS", "START"):
        check(cp.has_section(sect), "config.ini has no [%s]" % sect)
    prog = cp["TRAINING_PROGRAM_DETAILS"]
    for key in ("contact", "author", "program", "version"):
        check(key in prog, "[TRAINING_PROGRAM_DETAILS] has no %s" % key)
    check_eq(prog["program"], "hpcfg", "program name in config.ini")
    data = cp["TRAINING_DATASET_DETAILS"]
    for key in ("encoding", "uuid", "number_of_passwords_in_set"):
        check(key in data, "[TRAINING_DATASET_DETAILS] has no %s" % key)
    check_eq(int(data["number_of_passwords_in_set"]), 3000, "passwords counted")


@test("structure")
def test_config_ini_declares_files_that_exist(env):
    """config.ini and the directories it names hold the same files, both ways round"""
    import json

    # Two rulesets, because one of them hides the defect.  make_corpus () holds years and
    # context, so those lists exist whatever config.ini claims about them; a corpus with
    # neither is what showed that BASE_X and BASE_Y promised "1.txt" unconditionally while
    # every other section listed what had been written.  Nothing read the promise - the compat
    # format writes both lists empty rather than not at all, and hashcat never opens
    # config.ini - so it survived as a manifest that named two files that were not there.
    plain = repeat(env.tmp("plain.txt"), ["hunterdragon", "summerwinter"], 200)

    for corpus, name in ((make_corpus(env.tmp("c.txt"), 8000), "rich"),
                         (plain, "no years, no context")):
        _check_manifest(env.train(corpus, "man_" + name.split(",")[0]), name)


def _check_manifest(rs, what):
    import json
    cp = read_config(rs)

    declared = {}
    for sect in cp.sections():
        s = cp[sect]
        if "directory" not in s or "filenames" not in s:
            continue
        for fn in json.loads(s["filenames"]):
            p = rs / s["directory"] / fn
            check(p.is_file(), "[%s] of the %s ruleset promises %s/%s, which is not there"
                  % (sect, what, s["directory"], fn))
            declared.setdefault(s["directory"], set()).add(fn)

    check(declared, "the %s ruleset declared no list at all" % what)

    # And the other way, which nothing checked: a list written and not declared is a list
    # pcfg_cracker and pcfg-go never open, because both load the names config.ini gives them
    # rather than reading the directory.  It would be a terminal the ruleset holds and two of
    # its three readers cannot reach.
    for directory, names in declared.items():
        on_disk = {p.name for p in (rs / directory).iterdir() if p.suffix == ".txt"}
        extra = sorted(on_disk - names)
        check(not extra, "%s/ of the %s ruleset holds %s, which config.ini does not declare"
              % (directory, what, ", ".join(extra)))


@test("structure")
def test_default_format_declares_the_trainer_version(env):
    """the default writes hpcfg's own version, claiming nothing for a reader"""
    _, out, _ = env.run("--version")
    version = out.split()[1]
    rs = env.train(make_corpus(env.tmp("c.txt"), 2000))
    got = read_config(rs)["TRAINING_PROGRAM_DETAILS"]["version"]
    check_eq(got, version, "config.ini version under the default format")


@test("structure")
def test_compat_format_declares_the_layout_version(env):
    """--ruleset-format pcfg-cracker declares 4.x, which is what that reader gates on"""
    corpus = make_corpus(env.tmp("c.txt"), 2000)
    rs = env.train(corpus, "cc", "--ruleset-format", "pcfg-cracker")
    got = read_config(rs)["TRAINING_PROGRAM_DETAILS"]["version"]
    check(got.startswith("4."), "compat config.ini declares %r, not a 4.x layout" % got)


@test("structure")
def test_compat_format_adds_the_reader_files(env):
    """the compat format adds what pcfg_cracker and pcfg-go open, and nothing is lost"""
    corpus = make_corpus(env.tmp("c.txt"), 8000)
    default = env.train(corpus, "default")
    compat = env.train(corpus, "compat", "--ruleset-format", "pcfg-cracker")
    have, extra = set(tree_files(default)), set(tree_files(compat))
    check(not (have - extra),
          "the compat format dropped %s" % sorted(have - extra)[:8])
    added = extra - have
    for rel in ("Emails/email_providers.txt", "Websites/website_hosts.txt",
                "Grammar/raw_grammar.txt", "Omen/EP.level",
                "Omen/alphabet.txt", "Omen/omen_keyspace.txt"):
        check(rel in added, "the compat format does not add %s" % rel)


@test("structure")
def test_totals_file(env):
    """totals.txt counts each terminal type, and the counts are positive"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 8000))
    rows = 0
    for line in read_text(rs / "totals.txt").splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        check_eq(len(parts), 2, "totals.txt line %r" % line)
        check(int(parts[1]) > 0, "totals.txt counts %s at %s" % (parts[0], parts[1]))
        rows += 1
    check(rows > 0, "totals.txt is empty")


# ---------------------------------------------------------------------------
# The numbers in the ruleset
# ---------------------------------------------------------------------------

@test("probability")
def test_every_list_sums_to_one(env):
    """each terminal list is a distribution"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 12000))
    for rel, d in prob_files(rs).items():
        if not d:
            continue
        total = sum(d.values())
        check(abs(total - 1.0) < 1e-6,
              "%s sums to %.12f over %d entries" % (rel, total, len(d)))


@test("probability")
def test_probabilities_are_in_range(env):
    """no probability is zero, negative or above one"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 12000))
    for rel, d in prob_files(rs).items():
        for value, p in d.items():
            check(0.0 < p <= 1.0 + EPS,
                  "%s: %r has probability %r" % (rel, value, p))


@test("probability")
def test_no_empty_terminals(env):
    """a terminal always has a value"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 12000))
    for rel, d in prob_files(rs).items():
        check("" not in d, "%s holds a zero-length terminal" % rel)


@test("probability")
def test_length_lists_hold_values_of_that_length(env):
    """Alpha/8.txt holds eight-character values, and so on"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 12000))
    for group in ("Alpha", "Digits", "Other", "Keyboard"):
        d = Path(rs) / group
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.txt")):
            want = int(p.stem)
            for value in prob_file(p):
                check_eq(len(value), want, "%s/%s holds %r" % (group, p.name, value))


@test("probability")
def test_structures_only_reference_lists_that_exist(env):
    """every base structure can be expanded"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 12000))
    where = {"A": "Alpha", "D": "Digits", "O": "Other", "K": "Keyboard",
             "X": "Context", "Y": "Years"}
    for s in structures(rs):
        for sym, n in split_structure(s):
            if sym == "M":
                continue
            check(sym in where, "structure %r uses the unknown symbol %r" % (s, sym))
            # Context and Years are flat lists: the count is in the structure,
            # the file is always 1.txt.
            name = "1.txt" if sym in ("X", "Y") else "%d.txt" % n
            p = Path(rs) / where[sym] / name
            check(p.is_file(), "structure %r needs %s/%s, which is missing"
                  % (s, where[sym], name))


@test("probability")
def test_capitalization_masks_cover_every_alpha_length(env):
    """an alpha list of length N has a capitalization mask list of length N"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 12000))
    for p in sorted((Path(rs) / "Alpha").glob("*.txt")):
        mask = Path(rs) / "Capitalization" / p.name
        check(mask.is_file(), "Alpha/%s has no Capitalization/%s" % (p.name, p.name))
        for value in prob_file(mask):
            check_eq(len(value), int(p.stem), "mask length in %s" % mask.name)
            check(set(value) <= set("UL"),
                  "mask %r in %s is not made of U and L" % (value, mask.name))


# ---------------------------------------------------------------------------
# Tokenizer regressions
#
# Each of these stands for a defect that was found in the detectors hpcfg
# descends from, and every one of them produced a grammar that loaded without
# an error and generated the wrong thing.
# ---------------------------------------------------------------------------

@test("tokenizer")
def test_consecutive_keyboard_walks_are_kept_apart(env):
    """1qaz2wsx3edc is three common walks, not one rare twelve-character walk"""
    corpus = repeat(env.tmp("kb.txt"), ["1qaz2wsx3edc"], 60)
    rs = env.train(corpus, "kb", "--multiword-disable")
    got = structures(rs)
    check("K4K4K4" in got,
          "expected the structure K4K4K4, got %s" % sorted(got))
    check("K12" not in got, "the three walks were merged into one K12")
    four = prob_file(Path(rs) / "Keyboard" / "4.txt")
    check_eq(set(four), {"1qaz", "2wsx", "3edc"}, "the walks recovered")


@test("tokenizer")
def test_no_keyboard_walk_is_shorter_than_four(env):
    """the year pass must not leave a one- or two-character walk behind"""
    words = ["1qaz2wsx2010", "qwerty2011", "asdfgh1999", "zxcvbn2020",
             "1q2w3e2019", "qazwsx2021"]
    rs = env.train(repeat(env.tmp("y.txt"), words, 40), "kbyear")
    kb = Path(rs) / "Keyboard"
    if not kb.is_dir():
        raise Skip("this corpus produced no keyboard terminals")
    for p in sorted(kb.glob("*.txt")):
        check(int(p.stem) >= 4, "Keyboard/%s: a walk shorter than four" % p.name)
        for value in prob_file(p):
            check(len(value) >= 4, "keyboard terminal %r is too short" % value)


@test("tokenizer")
def test_years_are_detected(env):
    """a four digit year goes to Years, not to Digits"""
    words = ["monkey2010", "dragon2019", "silver2020", "forest2011"]
    rs = env.train(repeat(env.tmp("y.txt"), words, 40), "years")
    years = prob_file(Path(rs) / "Years" / "1.txt")
    check_eq(set(years), {"2010", "2019", "2020", "2011"}, "years recovered")
    for s in structures(rs):
        check("D4" not in s, "a year was filed as a four digit run in %r" % s)


@test("tokenizer")
def test_latin_extended_a_case_parity(env):
    """lowercasing follows Latin Extended-A where its parity changes"""
    # U+0100 and U+0139 and U+0179 sit on the three runs of that block, whose
    # upper and lower halves do not share one parity.
    words = ["ĀBCDEF", "ĹMNOPQ", "ŹXYWVU"]
    rs = env.train(repeat(env.tmp("u.txt"), words, 40), "latin",
                   "--multiword-disable")
    seen = set()
    for p in (Path(rs) / "Alpha").glob("*.txt"):
        seen |= set(prob_file(p))
    for want in ("ābcdef", "ĺmnopq", "źxywvu"):
        check(want in seen, "expected %r among the alpha terminals, got %s"
              % (want, sorted(seen)))


@test("tokenizer")
def test_turkish_dotted_capital_i(env):
    """the dotted capital I lowercases to i, not to the dotless one"""
    rs = env.train(repeat(env.tmp("tr.txt"), ["İSTANBUL"], 40), "turkish",
                   "--multiword-disable")
    seen = set()
    for p in (Path(rs) / "Alpha").glob("*.txt"):
        seen |= set(prob_file(p))
    check("istanbul" in seen,
          "expected 'istanbul' among the alpha terminals, got %s" % sorted(seen))
    check("ıstanbul" not in seen,
          "the dotted capital I was lowercased to the dotless one")


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------

@test("determinism")
def test_training_twice_gives_the_same_ruleset(env):
    """the same corpus trains to the same ruleset, which is what lets a merge be exact"""
    corpus = make_corpus(env.tmp("c.txt"), 12000)
    a = env.train(corpus, "a")
    b = env.train(corpus, "b")
    assert_same_ruleset(a, b, "two runs of one corpus disagree")


@test("determinism")
def test_thread_count_does_not_change_the_ruleset(env):
    """counting on one core and on four gives the same answer"""
    corpus = make_corpus(env.tmp("c.txt"), 12000)
    one = env.train(corpus, "t1", "-T", "1")
    four = env.train(corpus, "t4", "-T", "4")
    assert_same_ruleset(one, four, "the thread count changed the ruleset")


@test("determinism")
def test_config_ini_differs_only_where_it_must(env):
    """two runs of one corpus differ in config.ini by the uuid alone"""
    corpus = make_corpus(env.tmp("c.txt"), 4000)
    a = read_config(env.train(corpus, "a"))
    b = read_config(env.train(corpus, "b"))
    for sect in a.sections():
        for key in a[sect]:
            if key == "uuid":
                check(a[sect][key] != b[sect][key], "the uuid repeated across runs")
                continue
            check_eq(b[sect].get(key), a[sect][key], "[%s] %s" % (sect, key))


# ---------------------------------------------------------------------------
# Coverage and OMEN
# ---------------------------------------------------------------------------

@test("omen")
def test_coverage_one_turns_omen_off(env):
    """--coverage 1 gives the grammar all of the mass"""
    corpus = make_corpus(env.tmp("c.txt"), 4000)
    got = structures(env.train(corpus, "c1", "-c", "1"))
    check("M" not in got, "the omen escape is still in the grammar at coverage 1")
    check(abs(sum(got.values()) - 1.0) < 1e-6, "the structures do not sum to one")


@test("omen")
def test_coverage_zero_is_omen_alone(env):
    """--coverage 0 gives OMEN all of the mass"""
    corpus = make_corpus(env.tmp("c.txt"), 4000)
    got = structures(env.train(corpus, "c0", "-c", "0"))
    check_eq(sorted(got), ["M"], "the grammar at coverage 0")
    check(abs(got["M"] - 1.0) < 1e-6, "the escape takes %r, not all of it" % got["M"])


@test("omen")
def test_coverage_splits_the_mass_as_asked(env):
    """the escape takes what --coverage leaves it"""
    corpus = make_corpus(env.tmp("c.txt"), 20000)
    for c in ("0.25", "0.5", "0.75"):
        got = structures(env.train(corpus, "c" + c.replace(".", ""), "-c", c))
        want = 1.0 - float(c)
        check("M" in got, "no escape in the grammar at coverage %s" % c)
        check(abs(got["M"] - want) < 0.005,
              "coverage %s left the escape %.6f, expected about %.6f"
              % (c, got["M"], want))


@test("omen")
def test_omen_ngram_is_written_through(env):
    """--omen-ngram lands in the OMEN config across the documented range"""
    corpus = make_corpus(env.tmp("c.txt"), 6000)
    for n in (2, 3, 4, 5):
        rs = env.train(corpus, "n%d" % n, "-n", str(n))
        cfg = read_text(rs / "Omen" / "config.txt")
        line = [l for l in cfg.splitlines() if l.startswith("ngram")]
        check(line, "Omen/config.txt declares no ngram for -n %d" % n)
        check_eq(line[0].split("=")[1].strip(), str(n), "ngram for -n %d" % n)


@test("omen")
def test_omen_ngram_outside_the_range_is_refused(env):
    """a figure outside what the model holds is refused, not quietly brought inside it"""
    # --admission-min is here because it did the second thing: hp_store_limit () clamped it to
    # 15, the width of the counting filter's cell, so -A 50 meant -A 15 and the ruleset came
    # out identical to one asked for with a threshold three times lower.  The other three said
    # so all along; this one now says so too.
    corpus = make_corpus(env.tmp("c.txt"), 800)
    cases = [("--omen-ngram", ("1", "9", "99", "0")),
             ("--omen-alphabet", ("1", "256", "999", "0")),
             ("--omen-level-max", ("0", "82", "999")),
             ("--admission-min", ("0", "16", "999"))]
    for i, (opt, values) in enumerate(cases):
        for v in values:
            rc, _, err = env.run("-t", corpus, "-g", env.tmp("r%d_%s" % (i, v)), opt, v,
                                 want_ok=False)
            check(rc != 0, "%s %s was accepted" % (opt, v))
            check(v in err, "the error does not quote what was passed: %r" % err)
            check(opt in err, "the error does not name %s: %r" % (opt, err))

    # The edges of each range are taken, or the bound is off by one.
    for opt, v in (("--omen-ngram", "2"), ("--omen-ngram", "8"),
                   ("--omen-alphabet", "2"), ("--omen-alphabet", "255"),
                   ("--omen-level-max", "1"), ("--omen-level-max", "81"),
                   ("--admission-min", "1"), ("--admission-min", "15")):
        rc, _, err = env.run("-t", corpus, "-g", env.tmp("ok%s%s" % (opt[2:6], v)), opt, v)
        check(rc == 0, "%s %s is inside the range and was refused:\n%s" % (opt, v, err[-200:]))


@test("omen")
def test_omen_alphabet_round_trip(env):
    """an alphabet saved from one corpus can be handed to the next run"""
    corpus = make_corpus(env.tmp("c.txt"), 8000)
    freq = env.tmp("alpha.txt")
    first = env.tmp("first")
    env.run("-t", corpus, "-g", first, "--omen-alphabet-save", freq)
    check(freq.is_file() and freq.stat().st_size > 0, "no alphabet was saved")
    second = env.train(corpus, "second", "--omen-alphabet-file", freq)
    assert_same_ruleset(first, second,
                        "reusing the alphabet of a corpus changed its own ruleset")


# ---------------------------------------------------------------------------
# Merging
# ---------------------------------------------------------------------------

def split_and_merge(env, lines):
    """Train the whole, train each half on shared words and alphabet, merge.

    Returns (whole, merged).  The corpus is handed to the merge because
    without it the OMEN level distribution is the sum of the rulesets' own,
    which is close and not exact - hpcfg says so when it happens.
    """
    corpus = write_lines(env.tmp("c.txt"), lines)
    half = len(lines) // 2
    a_txt = write_lines(env.tmp("a.txt"), lines[:half])
    b_txt = write_lines(env.tmp("b.txt"), lines[half:])

    mw, freq = env.tmp("mw.txt"), env.tmp("alpha.txt")
    whole = env.tmp("whole")
    env.run("-t", corpus, "-g", whole, "--mw-save", mw, "--omen-alphabet-save", freq)

    a = env.train(a_txt, "half_a", "--mw-file", mw, "--omen-alphabet-file", freq)
    b = env.train(b_txt, "half_b", "--mw-file", mw, "--omen-alphabet-file", freq)

    merged = env.tmp("merged")
    env.run("-g", merged, "--rulesets-merge", a, "--rulesets-merge", b, "-t", corpus)
    return whole, merged


@test("merge")
def test_a_list_named_past_the_length_range_is_ignored(env):
    """the names come off someone else's disk, so the length they parse to is bounded"""
    # hp_merge_lens read any digit run in a directory entry and the value indexes a 256 wide
    # array, so a ruleset carrying Digits/9000000.txt read two hundred megabytes past it:
    # exit 139, every time.  The multiply overflowed a signed int on the way there too.
    lines = ["password1", "hello123", "qwerty99"]
    corpus = repeat(env.tmp("mrg.txt"), lines, 20)
    a = env.train(corpus, "mrgA", "-f", "1")
    b = env.train(corpus, "mrgB", "-f", "1")
    src = next((Path(a) / "Digits").glob("*.txt"))
    (Path(a) / "Digits" / "9000000.txt").write_bytes(src.read_bytes())
    rc, _, err = env.run("--rulesets-merge", a, "--rulesets-merge", b,
                         "-g", env.tmp("mrgOut"), "-t", corpus, want_ok=False)
    check(rc == 0, "the merge exited %d on a list named past the range: %s" % (rc, err[-200:]))


@test("merge")
def test_merge_reproduces_training_on_the_union(env):
    """two halves merged with the corpus to hand equal training on the whole"""
    # 30000 lines, so that the escape the coverage asks for divides evenly:
    # the default coverage of 0.6 gives it two thirds of the passwords, and
    # 30000 and its two halves all land on a whole number.  test_merge_rounds
    # below covers the case where they do not.
    corpus = make_corpus(env.tmp("src.txt"), 30000)
    whole, merged = split_and_merge(env, read_text(corpus).splitlines())
    assert_same_ruleset(whole, merged, "the merge did not reproduce the whole")


@test("merge")
def test_merge_rounds_the_escape_but_nothing_else(env):
    """an uneven split moves the escape count by one and no terminal at all"""
    # The escape gets floor(passwords * (1 - coverage) / coverage) slots.  Two
    # halves floor twice and the whole floors once, so a corpus that does not
    # divide evenly leaves the merge one count short in the escape.  That is
    # confined to the grammar and the totals: every terminal list has to come
    # back untouched, and the structure probabilities have to agree closely.
    corpus = make_corpus(env.tmp("src.txt"), 20000)
    whole, merged = split_and_merge(env, read_text(corpus).splitlines())

    soft = ("config.ini", "Grammar/grammar.txt", "totals.txt")
    assert_same_ruleset(whole, merged,
                        "the merge changed a terminal list", ignore=soft)

    a, b = structures(whole), structures(merged)
    check_eq(sorted(b), sorted(a), "the merge changed which structures exist")
    for name in a:
        check(abs(a[name] - b[name]) < 1e-4,
              "structure %s: %.10f whole against %.10f merged"
              % (name, a[name], b[name]))

    ta = dict(l.split("\t") for l in read_text(Path(whole) / "totals.txt").splitlines() if l)
    tb = dict(l.split("\t") for l in read_text(Path(merged) / "totals.txt").splitlines() if l)
    check_eq(sorted(tb), sorted(ta), "the merge changed which totals exist")
    for k in ta:
        check(abs(int(ta[k]) - int(tb[k])) <= 1,
              "total %s: %s whole against %s merged" % (k, ta[k], tb[k]))


@test("merge")
def test_merge_weights_shift_the_mass(env):
    """--rulesets-merge-weights changes the share each ruleset takes"""
    corpus = make_corpus(env.tmp("c.txt"), 6000)
    one = repeat(env.tmp("one.txt"), ["monkeymonkey1"], 200)
    two = repeat(env.tmp("two.txt"), ["dragondragon2"], 200)
    a = env.train(one, "wa")
    b = env.train(two, "wb")

    even = env.tmp("even")
    env.run("-g", even, "--rulesets-merge", a, "--rulesets-merge", b, "-t", corpus)
    tilted = env.tmp("tilted")
    env.run("-g", tilted, "--rulesets-merge", a, "--rulesets-merge", b,
            "--rulesets-merge-weights", "1:9", "-t", corpus)

    _, _, differ = compare_rulesets(even, tilted)
    check(differ, "the merge weights changed nothing in the ruleset")


# ---------------------------------------------------------------------------
# Reading the corpus
# ---------------------------------------------------------------------------

@test("input")
def test_weighted_input(env):
    """--weighted reads count and password off one line"""
    corpus = make_weighted(env.tmp("w.txt"), 2000)
    rs = env.train(corpus, "w", "-w")
    n = int(read_config(rs)["TRAINING_DATASET_DETAILS"]["number_of_passwords_in_set"])
    check(n > 2000, "the counts were not applied: %d passwords for 2000 lines" % n)
    for rel, d in prob_files(rs).items():
        for value in d:
            check(":" not in value,
                  "%s holds %r, so the separator was not stripped" % (rel, value))


@test("input")
def test_custom_separator(env):
    """--sep takes a separator other than the colon"""
    corpus = make_weighted(env.tmp("w.txt"), 1500, sep=" ")
    rs = env.train(corpus, "sep", "-w", "--sep", " ")
    for rel, d in prob_files(rs).items():
        for value in d:
            check(" " not in value, "%s holds %r" % (rel, value))


@test("input")
def test_count_min_filters_by_count(env):
    """--count-min drops the lines counted below it"""
    lines = ["1:rarepassword", "2:rarepassword"] + ["500:commonword"] * 3
    corpus = write_lines(env.tmp("w.txt"), lines)
    kept = env.train(corpus, "all", "-w")
    cut = env.train(corpus, "cut", "-w", "--count-min", "100")
    n_kept = int(read_config(kept)["TRAINING_DATASET_DETAILS"]["number_of_passwords_in_set"])
    n_cut = int(read_config(cut)["TRAINING_DATASET_DETAILS"]["number_of_passwords_in_set"])
    check(n_cut < n_kept, "--count-min dropped nothing (%d vs %d)" % (n_cut, n_kept))


@test("input")
def test_stdin_is_a_corpus(env):
    """-t - reads the corpus from standard input"""
    corpus = make_corpus(env.tmp("c.txt"), 3000)
    from_file = env.train(corpus, "file")
    from_stdin = env.tmp("stdin")
    env.run("-t", "-", "-g", from_stdin, stdin=corpus.read_bytes())
    assert_same_ruleset(from_file, from_stdin,
                        "a corpus on stdin trained differently from the same file")


@test("input")
def test_crlf_line_endings(env):
    """a corpus written on Windows trains to the same ruleset"""
    words = [w + s for w in WORDS[:8] for s in ("1", "12", "2020")]
    unix = repeat(env.tmp("lf.txt"), words, 8, newline="\n")
    dos = repeat(env.tmp("crlf.txt"), words, 8, newline="\r\n")
    a = env.train(unix, "lf")
    b = env.train(dos, "crlf")
    assert_same_ruleset(a, b, "carriage returns changed the ruleset")


@test("input")
def test_blank_lines_are_not_passwords(env):
    """empty lines are not counted"""
    words = ["monkey1", "dragon2", "silver3"]
    plain = write_lines(env.tmp("p.txt"), words * 20)
    padded = write_lines(env.tmp("q.txt"),
                         [x for w in words * 20 for x in (w, "")])
    a = env.train(plain, "plain")
    b = env.train(padded, "padded")
    na = int(read_config(a)["TRAINING_DATASET_DETAILS"]["number_of_passwords_in_set"])
    nb = int(read_config(b)["TRAINING_DATASET_DETAILS"]["number_of_passwords_in_set"])
    check_eq(nb, na, "blank lines were counted as passwords")


# ---------------------------------------------------------------------------
# Multiword
# ---------------------------------------------------------------------------

@test("multiword")
def test_multiword_split_is_shared_through_a_file(env):
    """--mw-save and --mw-file let the chunks of a split run agree"""
    corpus = make_corpus(env.tmp("c.txt"), 12000)
    mw = env.tmp("mw.txt")
    first = env.tmp("first")
    env.run("-t", corpus, "-g", first, "--mw-save", mw)
    check(mw.is_file() and mw.stat().st_size > 0, "no words were saved")
    words = [l for l in read_text(mw).splitlines() if l.strip()]
    check(len(words) > 0, "the saved multiword file is empty")
    second = env.train(corpus, "second", "--mw-file", mw)
    assert_same_ruleset(first, second,
                        "handing a corpus its own words changed its ruleset")


@test("multiword")
def test_multiword_disable_changes_the_terminals(env):
    """--multiword-disable leaves compounds whole"""
    # The parts have to be common and the compound rare.  A run that is itself
    # a word seen at least --mw-threshold times is left whole on purpose, so a
    # frequent compound is not evidence either way.
    lines = (["monkey"] * 80 + ["dragon"] * 80 + ["silver"] * 80 +
             ["forest"] * 80 + ["monkeydragon"] * 2 + ["silverforest"] * 2)
    corpus = write_lines(env.tmp("mw.txt"), lines)
    split = env.train(corpus, "split")
    whole = env.train(corpus, "whole", "--multiword-disable")

    check("A6A6" in structures(split),
          "the compound was not split: %s" % sorted(structures(split)))
    check("A12" not in structures(split),
          "the compound survived whole even with splitting on")
    check("A12" in structures(whole),
          "--multiword-disable still split the compound: %s"
          % sorted(structures(whole)))
    seen = set()
    for p in (Path(whole) / "Alpha").glob("*.txt"):
        seen |= set(prob_file(p))
    check("monkeydragon" in seen,
          "with splitting off the compound is gone: %s" % sorted(seen))


# ---------------------------------------------------------------------------
# Filters and metadata
# ---------------------------------------------------------------------------

@test("filters")
def test_terminal_count_min_drops_rare_terminals(env):
    """--terminal-count-min removes what was barely seen"""
    lines = ["commonword"] * 400 + ["raretermx"] * 2
    corpus = write_lines(env.tmp("c.txt"), lines)
    keep = env.train(corpus, "keep", "--multiword-disable")
    drop = env.train(corpus, "drop", "--multiword-disable", "-f", "10")

    def alphas(rs):
        out = set()
        for p in (Path(rs) / "Alpha").glob("*.txt"):
            out |= set(prob_file(p))
        return out

    check("raretermx" in alphas(keep), "the rare terminal was never there")
    check("raretermx" not in alphas(drop), "--terminal-count-min kept it anyway")
    check("commonword" in alphas(drop), "--terminal-count-min dropped the common one")


@test("filters")
def test_metadata_flags_reach_config_ini(env):
    """--comments and --encoding are recorded"""
    corpus = make_corpus(env.tmp("c.txt"), 1500)
    rs = env.train(corpus, "meta", "--comments", "a note", "-e", "iso-8859-1")
    cp = read_config(rs)
    check_eq(cp["TRAINING_DATASET_DETAILS"]["comments"], "a note",
             "comments in config.ini")
    check_eq(cp["TRAINING_DATASET_DETAILS"]["encoding"], "iso-8859-1",
             "encoding in config.ini")


@test("filters")
def test_memory_ceiling_is_accepted(env):
    """--memory-max takes a suffixed figure and still trains"""
    corpus = make_corpus(env.tmp("c.txt"), 4000)
    rs = env.train(corpus, "mem", "-M", "512M")
    check((rs / "Grammar" / "grammar.txt").is_file(),
          "no grammar was written under a memory ceiling")


# ---------------------------------------------------------------------------
# Reading a ruleset back
# ---------------------------------------------------------------------------

@test("info")
def test_ruleset_info_reads_its_own_output(env):
    """-i reports on a ruleset hpcfg wrote"""
    rs = env.train(make_corpus(env.tmp("c.txt"), 8000), "rs")
    _, out, _ = env.run("-i", rs)
    for want in ("Program", "Structures", "Terminals"):
        check(want in out, "-i does not report %s" % want)
    check("hpcfg" in out, "-i does not name the trainer")
    for bad in ("zero length", "walk shorter than 4"):
        check(bad not in out, "-i found a defect in a fresh ruleset: %s" % bad)


@test("info")
def test_ruleset_diff_compares_two(env):
    """-i with --ruleset-diff reports on a pair"""
    corpus = make_corpus(env.tmp("c.txt"), 6000)
    a = env.train(corpus, "a")
    b = env.train(repeat(env.tmp("o.txt"), ["monkey1", "dragon2"], 200), "b")
    _, same, _ = env.run("-i", a, "--ruleset-diff", a)
    _, other, _ = env.run("-i", a, "--ruleset-diff", b)
    check(same != other,
          "--ruleset-diff reports the same thing against itself and against another")


# ---------------------------------------------------------------------------
# The readers
# ---------------------------------------------------------------------------

def top_lists(root):
    """Every list ranked by probability, for comparing what gets generated first."""
    return {rel: sorted(d, key=lambda k: -d[k])
            for rel, d in prob_files(root).items() if d}


def rank_agreement(a, b, n):
    """Share of each list's top n that two rulesets agree on.

    Exact equality is the wrong measure: two totals that differ slightly make
    every probability differ in its last digits.  What matters is how much of
    each list's top the two share, since that is what gets generated first.
    """
    la, lb = top_lists(a), top_lists(b)
    hits = total = 0
    for rel in set(la) & set(lb):
        sa, sb = la[rel], lb[rel]
        if min(len(sa), len(sb)) < n:
            continue
        hits += len(set(sa[:n]) & set(sb[:n]))
        total += n
    return (hits / total) if total else None


@test("readers", needs="hashcat")
def test_hashcat_reads_the_default_ruleset(env):
    """train, hand the ruleset to hashcat, and look at what comes out first"""
    hashcat = env.tool("hashcat")
    rs = env.train(make_corpus(env.tmp("c.txt"), 8000), "rs")
    p = subprocess.run([str(hashcat), "-a", "4", "--stdout", "--limit", "10", str(rs)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
    got = [l for l in p.stdout.decode("utf-8", "replace").splitlines() if l]
    check(got, "hashcat generated nothing from the ruleset:\n%s"
          % p.stderr.decode("utf-8", "replace")[:800])
    if VERBOSE:
        print("      first candidates: %s" % ", ".join(got[:5]))


@test("readers", needs="pcfg_cracker")
def test_pcfg_cracker_loads_the_compat_format(env):
    """pcfg_cracker reads the format written for it, and refuses the default"""
    guesser = Path(env.tool("pcfg_cracker"))
    rules = guesser.parent / "Rules"
    check(rules.is_dir(), "no Rules directory beside %s" % guesser)
    corpus = make_corpus(env.tmp("c.txt"), 8000)

    made = []
    try:
        for name, extra in (("hpcfg_t_default", []),
                            ("hpcfg_t_compat", ["--ruleset-format", "pcfg-cracker"])):
            rs = env.train(corpus, name, *extra)
            dest = rules / name
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(rs, dest)
            made.append(dest)

        def guess(name, limit="5"):
            p = subprocess.run([sys.executable, str(guesser), "-r", name, "-n", limit],
                               cwd=str(guesser.parent), stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=900)
            return p.stdout.decode("utf-8", "replace")

        compat = guess("hpcfg_t_compat")
        check("not compatible" not in compat,
              "pcfg_cracker refused the format written for it:\n%s" % compat[-800:])

        # And a corpus that puts a raw 0x85 in the level files.  pcfg_cracker reads them with
        # codecs.open (), whose StreamReader breaks a line on every Unicode boundary, so an
        # n-gram holding that byte arrives as two lines and _load_ngrams () raises: "Error
        # parsing .../Omen/IP.level", then "Error reading the OMEN ruleset", then Exiting - the
        # ruleset does not load at all.  The byte is kept out of the alphabet under this format
        # for that reason, and the ASCII corpus above can never show it.
        name = "hpcfg_t_x85"
        words = ["caf\xe9\x85tail", "na\xefve\x85x", "r\xe9sum\x85e", "pi\xf1ata\x85"]
        filler = ["password%02d" % i for i in range(40)]
        latin = env.tmp("l1x85c.txt")
        with open(latin, "w", encoding="latin-1") as fh:
            fh.write("\n".join([w for w in words for _ in range(400)]
                                + [f for f in filler for _ in range(30)]) + "\n")
        rs = env.train(latin, name, "--ruleset-format", "pcfg-cracker", "-f", "1")
        dest = rules / name
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(rs, dest)
        made.append(dest)

        out = guess(name, "200")
        check("Error reading the OMEN ruleset" not in out,
              "pcfg_cracker could not load the OMEN files of a latin-1 corpus:\n%s" % out[-800:])
        check("Error parsing" not in out,
              "pcfg_cracker could not parse a level file:\n%s" % out[-800:])
        # The two messages above are the discriminator - they appear only when a level file
        # failed to parse.  This is the backstop against a silent truncation: the broken
        # ruleset stops at the exception after 21 lines, all of them banner, while this corpus
        # generates about 97.
        lines = [l for l in out.splitlines() if l.strip()]
        check(len(lines) > 40, "the guesser produced %d lines, so it stopped early:\n%s"
              % (len(lines), out[-800:]))

        default = guess("hpcfg_t_default")
        if "not compatible" not in default:
            raise Skip("this pcfg_cracker accepts the default format too, so "
                       "there is nothing here to tell apart")
    finally:
        for d in made:
            shutil.rmtree(d, ignore_errors=True)


@test("readers", needs="pcfg_go")
def test_pcfg_go_loads_the_compat_format(env):
    """pcfg-go reads the format written for it"""
    guesser = env.tool("pcfg_go")
    corpus = make_corpus(env.tmp("c.txt"), 8000)
    home = env.tmp("gohome")
    (home / "Rules").mkdir(parents=True)
    for name, extra in (("hpcfg_default", []),
                        ("hpcfg_compat", ["--ruleset-format", "pcfg-cracker"])):
        shutil.copytree(env.train(corpus, name, *extra), home / "Rules" / name)

    def guess(name, *extra):
        p = subprocess.run([str(guesser), "-r", name, "-n", "5", *extra], cwd=str(home),
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=900)
        return p.returncode, p.stdout.decode("utf-8", "replace")

    rc, out = guess("hpcfg_compat")
    check(rc == 0, "pcfg-go refused the format written for it:\n%s" % out[-800:])

    # What separates the default format from it is one file.  pcfg-go opens config.txt and all
    # four level files with a plain error return, so a missing EP.level stops the load - even
    # though it only ever fills a map it never reads back.  It does not check the ruleset
    # version, unlike pcfg_cracker: it records it and prints it under -d.
    rc, out = guess("hpcfg_default")
    check(rc != 0, "pcfg-go accepted the default format, which does not carry EP.level")
    check("EP.level" in out,
          "pcfg-go refused the default format, but not over EP.level:\n%s" % out[-800:])

    # And with the escape off it never opens Omen/ at all, so the default format loads.
    rc, out = guess("hpcfg_default", "-b")
    check(rc == 0, "pcfg-go refused the default format even with -b:\n%s" % out[-800:])

    # Nothing of the compat format's OMEN side goes unread except the alphabet: pcfg-go never
    # opens Omen/alphabet.txt, which is pcfg_cracker's alone.  It stays because the two readers
    # share this format, and pcfg_cracker stops without it.
    check((home / "Rules" / "hpcfg_compat" / "Omen" / "alphabet.txt").is_file(),
          "the compat format stopped writing the alphabet pcfg_cracker needs")


@test("readers", needs="cpcfg")
def test_agreement_with_the_implementations_it_descends_from(env):
    """how much of each list's top hpcfg and Cpcfg agree on"""
    cpcfg = env.tool("cpcfg")
    corpus = make_corpus(env.tmp("c.txt"), 20000)
    mine = env.train(corpus, "mine")
    theirs = env.tmp("theirs")
    p = subprocess.run([str(cpcfg), "-t", str(corpus), "-g", str(theirs)],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1800)
    check(p.returncode == 0, "Cpcfg failed:\n%s"
          % p.stderr.decode("utf-8", "replace")[-800:])
    measured = 0
    for n in (10, 100):
        share = rank_agreement(mine, theirs, n)
        if share is None:
            continue
        measured += 1
        if VERBOSE:
            print("      top %-4d agreement: %.1f%%" % (n, 100 * share))
        check(share > 0.5,
              "only %.1f%% of the top %d agrees with Cpcfg" % (100 * share, n))

    # Without this the test passes on nothing: a Cpcfg whose lists this parser
    # cannot read, or whose layout no longer meets hpcfg's, leaves no list in
    # common and every comparison above is skipped.
    check(measured > 0,
          "no list was comparable: %d lists here, %d there"
          % (len(top_lists(mine)), len(top_lists(theirs))))


# ---------------------------------------------------------------------------
# The audit fixes
#
# One test per defect the audit confirmed.  Every one of them was written after
# the fix and checked against a binary with the fix taken out: a test that passes
# either way is not a test, and the suite had eight of those.
# ---------------------------------------------------------------------------

@test("structure")
def test_the_alphabet_file_is_one_entry_per_line(env):
    """it is written only for pcfg_cracker, so it is written the way pcfg_cracker writes it"""
    # Its _save_alphabet () does "for item in alphabet: write(item + newline)" and its
    # _load_alphabet () appends one entry per line back.  hpcfg used to put the whole alphabet
    # on one line, which is Cpcfg's convention: Cpcfg demands the file in both -A and -P and
    # takes the first line whole.  The file belongs to the format it is written under, so each
    # format writes its own shape - see the two cpcfg tests below.
    #
    # It is not optional either: pcfg_cracker's guesser opens it before the rest of the escape
    # and stops on FileNotFoundError with "Error reading the OMEN ruleset", then Exiting.
    corpus = repeat(env.tmp("alpha.txt"), ["caff\u00e8", "citt\u00e0", "per\u00f2", "hello123"], 60)
    rs = env.train(corpus, "alphafmt", "--ruleset-format", "pcfg-cracker", "-f", "5")

    path = Path(rs) / "Omen" / "alphabet.txt"
    check(path.is_file(), "the compat format did not write Omen/alphabet.txt")

    raw = path.read_bytes()
    lines = [l for l in raw.split(b"\n") if l]
    check(len(lines) > 1, "the alphabet is on one line, which is not this format's shape: %r" % raw)
    for l in lines:
        check(len(l) == 1, "an entry is %d bytes, so the file is not one entry per line: %r" % (len(l), l))

    size = None
    for line in (Path(rs) / "Omen" / "config.txt").read_text(encoding="latin-1").splitlines():
        if line.startswith("alphabet_size"):
            size = int(line.split("=", 1)[1])
    check(size == len(lines),
          "config.txt says alphabet_size = %s and the file holds %d entries" % (size, len(lines)))

    # And the default format does not write it at all: hashcat never opens it.
    plain = Path(env.train(corpus, "alphafmt_h", "-f", "5")) / "Omen" / "alphabet.txt"
    check(plain.exists() is False, "the default format wrote an alphabet file hashcat never reads")


@test("structure")
def test_the_cpcfg_format_writes_the_alphabet_on_one_line(env):
    """Cpcfg takes one fgets and keeps the line, so the entries go on one line"""
    # Its loader is one fgets into og->alphabet with alpha_len = strlen, indexed by byte, which
    # is what its own trainer writes: fprintf ("%s\n", alphabet).  Fed the one-entry-per-line
    # shape it reports "alphabet=1 chars" and emits noise.  Fed nothing - which is what the
    # default format gives it, since hashcat never opens the file - omen_load () returns NULL:
    # -A refuses the run and -P drops to the grammar alone.
    #
    # Nothing else about the model moves.  The cpcfg format is the hashcat format with this
    # file added, which the rest of this test pins.
    corpus = repeat(env.tmp("cpalpha.txt"), ["caff\u00e8", "citt\u00e0", "per\u00f2", "hello123"], 60)
    cp = Path(env.train(corpus, "cp_fmt", "--ruleset-format", "cpcfg", "-f", "5"))
    hc = Path(env.train(corpus, "cp_hc", "-f", "5"))

    path = cp / "Omen" / "alphabet.txt"
    check(path.is_file(), "the cpcfg format did not write Omen/alphabet.txt")

    raw = path.read_bytes()
    check(raw.endswith(b"\n"), "the alphabet line is not terminated: %r" % raw)
    check(b"\n" not in raw[:-1],
          "the alphabet is split over lines, which Cpcfg reads as a one-byte alphabet: %r" % raw)
    check(len(raw) - 1 > 1, "the alphabet came out %d bytes long" % (len(raw) - 1))

    # Everything Cpcfg does not read stays out: EP.level and omen_keyspace.txt are loaded by
    # pcfg_cracker and pcfg-go, and Cpcfg inserts EP into a Judy array it never looks up again.
    for gone in ("EP.level", "omen_keyspace.txt"):
        check((cp / "Omen" / gone).exists() is False,
              "the cpcfg format wrote %s, which Cpcfg never reads back" % gone)

    # And the model itself is the hashcat one, file for file.
    for f in ("IP.level", "CP.level", "LN.level", "pcfg_omen_prob.txt"):
        check((cp / "Omen" / f).read_bytes() == (hc / "Omen" / f).read_bytes(),
              "%s differs between the hashcat and cpcfg formats" % f)


@test("structure")
def test_the_cpcfg_format_says_ngram_the_way_cpcfg_matches_it(env):
    """Cpcfg does not parse config.txt, it does strncmp (line, "ngram=", 6)"""
    # A space either side of the '=' never matches, so Cpcfg keeps its built-in 4 whatever
    # --omen-ngram asked for, then looks up n-grams of the wrong length and matches none of
    # them.  hashcat trims both halves of the pair and configparser trims too, so dropping the
    # spaces costs the other readers nothing - but it is done only under this format.
    corpus = repeat(env.tmp("cpng.txt"), ["caff\u00e8", "citt\u00e0", "per\u00f2", "hello123"], 60)

    for n in (4, 5):
        cp = Path(env.train(corpus, "cp_ng%d" % n, "--ruleset-format", "cpcfg",
                            "--omen-ngram", str(n), "-f", "5"))
        text = (cp / "Omen" / "config.txt").read_text(encoding="latin-1")
        check("ngram=%d\n" % n in text,
              "config.txt does not carry a line Cpcfg can match for ngram %d:\n%s" % (n, text))

    # The formats Cpcfg does not read keep the spaced shape they have always had.
    for fmt, name in (("hashcat", "ng_hc"), ("pcfg-cracker", "ng_pc")):
        rs = Path(env.train(corpus, name, "--ruleset-format", fmt, "-f", "5"))
        text = (rs / "Omen" / "config.txt").read_text(encoding="latin-1")
        check("ngram = 4\n" in text, "the %s format lost its spacing:\n%s" % (fmt, text))


@test("readers", needs="cpcfg")
def test_cpcfg_loads_the_format_written_for_it(env):
    """-A and -P take the ruleset, and the default format is what leaves them without OMEN"""
    cpcfg = env.tool("cpcfg")
    corpus = make_corpus(env.tmp("cpr.txt"), 20000)
    cp = env.train(corpus, "cpr_cp", "--ruleset-format", "cpcfg")
    hc = env.train(corpus, "cpr_hc")

    def run(mode, rs):
        p = subprocess.run([str(cpcfg), mode, "-g", str(rs), "-n", "20"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        return p.returncode, p.stderr.decode("utf-8", "replace")

    # -A is the mode that refuses outright without the file.
    rc, err = run("-A", cp)
    check(rc == 0, "Cpcfg -A refused the format written for it:\n%s" % err[-800:])
    m = re.search(r"alphabet=(\d+) chars", err)
    check(m is not None, "Cpcfg -A never reported an alphabet:\n%s" % err[-800:])
    check(int(m.group(1)) > 1,
          "Cpcfg read a %s-character alphabet, so it read one line of many" % m.group(1))

    # -P is the mode that degrades quietly, which is how this went unnoticed: it returns 0 and
    # prints candidates either way, and only stderr says the escape is off.
    rc, err = run("-P", cp)
    check(rc == 0, "Cpcfg -P refused the format written for it:\n%s" % err[-800:])
    check("no OMEN data" not in err, "Cpcfg -P still fell back to the grammar:\n%s" % err[-800:])

    rc, err = run("-P", hc)
    check("no OMEN data" in err,
          "the default format no longer identifies itself to -P as the one without the file:\n%s"
          % err[-800:])


@test("encoding")
def test_the_compat_format_declares_one_encoding_and_refuses_what_is_not_it(env):
    """pcfg_cracker reads a ruleset under one encoding, so it must be built under one"""
    # Its trainer settles the encoding with chardet over a sample and then refuses outright
    # every password that does not decode under the answer, counting those in
    # number_of_encoding_errors - the password reaches neither the grammar nor OMEN.  Written
    # any other way, its guesser reads a UTF-8 terminal under a latin-1 label and re-emits it
    # doubled: b'per\xc3\xb2' came back out as b'per\xc3\x83\xc2\xb2', and on the rockyou
    # compat ruleset 10.253 terminals matched nothing at all.
    #
    # hashcat never opens config.ini and takes the terminal bytes literally, so the default
    # format keeps everything.  Measured over four corpora, it is byte-identical either way.
    utf8 = ["caff\u00e8", "citt\u00e0", "per\u00f2"]
    lines = [(w + "%02d" % i).encode("utf-8") for w in utf8 for i in range(20) for _ in range(30)]
    raw = [b"ni\xf1o01", b"caf\xe9x1"]
    lines += [w for w in raw for _ in range(30)]
    corpus = env.tmp("encfmt.txt")
    with open(corpus, "wb") as fh:
        fh.write(b"\n".join(lines) + b"\n")

    def terminals(rs):
        seen = set()
        for f in (Path(rs) / "Alpha").glob("*.txt"):
            for line in f.read_bytes().splitlines():
                seen.add(line.split(b"\t")[0])
        return seen

    compat = env.train(corpus, "encfmt_c", "--ruleset-format", "pcfg-cracker", "-f", "5")
    cfg = (Path(compat) / "config.ini").read_text(encoding="latin-1")
    check("encoding = utf-8" in cfg, "the compat ruleset did not declare utf-8:\n%s" % cfg[:400])
    check("number_of_encoding_errors = 60" in cfg,
          "the 60 refused passwords were not counted:\n%s"
          % [l for l in cfg.splitlines() if "encoding_errors" in l])
    for v in terminals(compat):
        try:
            v.decode("utf-8")
        except UnicodeDecodeError:
            check(False, "%r survived into a ruleset declared utf-8" % v)

    # The default format is hashcat's and keeps them.
    plain = terminals(env.train(corpus, "encfmt_h", "-f", "5"))
    kept = [v for v in plain if any(b >= 0x80 for b in v) and not _is_utf8(v)]
    check(len(kept) == 2, "the default format should keep both raw terminals, it kept %r" % kept)


def _is_utf8(b):
    try:
        b.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


@test("encoding")
def test_the_two_encoding_keys_describe_their_own_reader(env):
    """config.ini speaks for the terminal lists, Omen/config.txt for the level files"""
    # The Weir format carries the key twice and the two are not interchangeable.  pcfg_cracker
    # opens the terminal lists with config.ini's value and errors='surrogateescape', and the
    # level files with Omen/config.txt's and errors='strict' - so the second one raises if it
    # is wrong.  hpcfg writes utf-8 there only when every byte of the alphabet is below 0x80;
    # anything else gets latin-1, which decodes any byte.
    #
    # The two legitimately disagree: a corpus whose terminals are all UTF-8 can still put a
    # byte in the OMEN alphabet that is not, because --terminal-count-min drops a rare value
    # from the lists while OMEN still trains on the password it came from.
    utf8 = ["caff\u00e8", "citt\u00e0", "per\u00f2", "cos\u00ec", "pi\u00f9"]
    lines = [(w + "%02d" % i).encode("utf-8") for w in utf8 for i in range(30) for _ in range(20)]
    lines += [b"caf\xe9x", b"ni\xf1o", b"\xfcber"]      # latin-1, and rare enough for -f 5
    corpus = env.tmp("mixenc.txt")
    with open(corpus, "wb") as fh:
        fh.write(b"\n".join(lines) + b"\n")

    rs = env.train(corpus, "mixenc", "--ruleset-format", "pcfg-cracker", "-f", "5")

    def key(path):
        for line in Path(path).read_text(encoding="latin-1").splitlines():
            if line.startswith("encoding"):
                return line.split("=", 1)[1].strip()
        return None

    omen = key(Path(rs) / "Omen" / "config.txt")
    check(omen in ("utf-8", "latin-1"), "Omen/config.txt declares %r" % omen)

    alphabet = (Path(rs) / "Omen" / "alphabet.txt").read_bytes()
    high = any(b >= 0x80 for b in alphabet.rstrip(b"\n"))
    check(not (high and omen == "utf-8"),
          "the alphabet holds a byte above 0x7f and Omen/config.txt still says utf-8")

    # The level files must decode under the label they were given, or pcfg_cracker's
    # errors='strict' read of them raises.
    for name in ("IP.level", "CP.level"):
        raw = (Path(rs) / "Omen" / name).read_bytes()
        try:
            raw.decode(omen)
        except UnicodeDecodeError as exc:
            check(False, "%s does not decode as the %s that Omen/config.txt declares: %s"
                  % (name, omen, exc))


@test("encoding")
def test_the_compat_format_keeps_0x85_out_of_the_omen_alphabet(env):
    """pcfg_cracker reads with codecs.open, whose StreamReader splits on 0x85"""
    # Six bytes are Unicode line boundaries and codecs.StreamReader breaks on all of them:
    # 0x0b, 0x0c, 0x1c, 0x1d, 0x1e and 0x85.  hashcat's hc_fgets breaks on the newline alone
    # and so does pcfg-go's bufio.ScanLines, so the first five go from the alphabet always -
    # they are below 0x80 and can never be part of a character - while 0x85 goes only where a
    # reader that splits on it will read this, because in UTF-8 it is the continuation byte of
    # Cyrillic x and excluding it always threw those words away.
    #
    # Measured on a latin-1 corpus before this: CP.level held 25 lines and codecs.open saw 33.
    import codecs
    words = ["caf\xe9\x85tail", "na\xefve\x85x", "r\xe9sum\x85e", "hello123", "password1"]
    corpus = env.tmp("l1x85.txt")
    with open(corpus, "w", encoding="latin-1") as fh:
        fh.write("\n".join(w for w in words for _ in range(60)) + "\n")

    for fmt in ("hashcat", "pcfg-cracker"):
        rs = env.train(corpus, "x85" + fmt, "--ruleset-format", fmt, "-f", "1",
                       "--multiword-disable")
        for name in ("CP.level", "IP.level"):
            path = Path(rs) / "Omen" / name
            if not path.is_file():
                continue
            raw = path.read_bytes()
            real = raw.count(b"\n")
            # The same StreamReader codecs.open () hands back, without the deprecated wrapper.
            with open(path, "rb") as fh:
                seen = sum(1 for _ in codecs.getreader("latin-1")(fh))
            if fmt == "pcfg-cracker":
                check(raw.count(b"\x85") == 0,
                      "%s carries a raw 0x85 under the compat format" % name)
                check(seen == real,
                      "%s: %d real lines, codecs.open sees %d" % (name, real, seen))


@test("encoding")
def test_a_continuation_byte_of_0x85_is_not_a_line_break(env):
    """0x85 inside a UTF-8 character does not cost the value its slot"""
    # The byte 0x85 ends the encoding of Cyrillic x, Polish a-ogonek, Greek
    # upsilon and Thai ho nokhuk.  Refusing it as a latin-1 NEL threw those
    # words away, and whole lists with them.
    words = ["хакер", "ząbek", "υπολ"]
    for w in words:
        check(b"\x85" in w.encode("utf-8"), "%r was meant to carry 0x85" % w)
    rs = env.train(repeat(env.tmp("c85.txt"), words, 40), "b85", "--multiword-disable")
    seen = set()
    for f in (Path(rs) / "Alpha").glob("*.txt"):
        seen |= set(prob_file(f))
    for w in words:
        check(w.lower() in seen, "%r was dropped for carrying 0x85" % w)


@test("input")
def test_hex_payloads_keep_their_whitespace(env):
    """$HEX[] is decoded, not trimmed"""
    # The point of encoding a password is the byte a plain line cannot carry.
    lines = ["$HEX[70617373776f726420]"] * 40          # "password "
    rs = env.train(write_lines(env.tmp("hx.txt"), lines), "hex")
    check("A8O1" in structures(rs),
          "the trailing space was trimmed away: %r" % sorted(structures(rs)))
    check_eq(set(prob_file(Path(rs) / "Other" / "1.txt")), {" "}, "the space kept")


@test("input")
def test_an_over_long_line_does_not_become_two_passwords(env):
    """the tail of a chopped line is not read as a password of its own"""
    long_line = "a" * (65536 + 63) + "azzunique"   # PCFG_MAXLINE + 63, where it chops
    lines = ["correct horse"] * 5 + [long_line] + ["battery staple"] * 5
    rs = env.train(write_lines(env.tmp("ovl.txt"), lines), "ovl", "--multiword-disable")
    seen = set()
    for f in (Path(rs) / "Alpha").glob("*.txt"):
        seen |= set(prob_file(f))
    check("azzunique" not in seen,
          "the tail of the over-long line was trained as a terminal")


@test("omen")
def test_omen_is_trained_at_every_ngram_width(env):
    """-n 5 trains a model instead of silently training none"""
    # A dense context index that will not fit was refused without a word, and
    # the M line simply vanished from the grammar.
    # The index is alpha_n ** (ngram - 1) and the ceiling is 16 << 20, so the
    # refusal only shows once the alphabet passes 64 symbols: an ASCII corpus
    # never reaches it, which is why the suite had a test here that could not
    # fail.  Latin Extended gives 80 distinct bytes.
    block = [chr(c) for c in range(0x100, 0x180)]
    wide = ["".join(block[(i * 7 + j) % len(block)] for j in range(4)) + "word%02d" % i
            for i in range(60)]
    corpus = write_lines(env.tmp("wide.txt"), [w for w in wide for _ in range(40)])
    for n in (2, 3, 4, 5):
        rs = env.train(corpus, "n%d" % n, "-n", str(n))
        check("M" in structures(rs), "-n %d left no OMEN escape in the grammar" % n)
        cp = Path(rs) / "Omen" / "CP.level"
        check(cp.is_file() and cp.stat().st_size > 0, "-n %d wrote no CP.level" % n)


def _keyboard_terminals(rs):
    """Every keyboard walk a ruleset holds, whatever its length."""
    out = set()
    for p in (Path(rs) / "Keyboard").glob("*.txt"):
        out |= set(prob_file(p))
    return out


@test("keyboard")
def test_a_walk_is_found_on_every_alphabet_a_layout_carries(env):
    """a keyboard walk is a shape, not an English one"""
    # The layouts were ASCII only, so the Cyrillic home row was not a walk, it was three
    # Alpha runs; and jcuken carried nothing but its digit row, so no Cyrillic walk could
    # be detected at all.  The classifier saw bytes, so a Greek run scored one character
    # class and an accented Latin one scored two - the same shape admitted or refused by
    # the alphabet it was written in.
    walks = ["asdfgh", "qwertz", "azerty", "1qaz", "zaq1",
             "asdfghjklñ",                # Spanish, n-tilde ends the home row
             "asdfghjklöä",          # German, the umlauts do
             "qwertyuıopğ",          # Turkish, dotless i
             "йцукен",  # Russian, the top row
             "фыва",              # Russian, the home row
             "ασδφγη"]  # Greek
    rs = env.train(repeat(env.tmp("kbw.txt"), walks, 40), "kbw", "--multiword-disable")
    got = _keyboard_terminals(rs)
    missing = [w for w in walks if w not in got]
    check(not missing, "walks not found: %r" % missing)


@test("keyboard")
def test_a_word_that_happens_to_be_adjacent_is_not_a_walk(env):
    """the shape tells a walk from a word, in any language"""
    # These were a list of seven English words in the source.  A list cannot speak for the
    # eight other alphabets the layouts carry, and it does not have to: every one of them
    # presses a key twice or turns a corner in four keys, which no walk does.
    words = ["drew", "kiki", "fred", "were", "pop", "amazed", "adzer", "aitchbone"]
    rs = env.train(repeat(env.tmp("kbf.txt"), words, 40), "kbf", "--multiword-disable")
    got = _keyboard_terminals(rs)
    for w in words:
        check(w not in got, "%r was taken for a keyboard walk" % w)


@test("keyboard")
def test_the_shape_is_asked_of_every_layout_that_holds_the_run(env):
    """a walk is judged on the layout it was typed on, not on the first in the table"""
    # The turn count was taken on the lowest-numbered live layout, so "qsdfg" - the AZERTY
    # home row, straight there - was rejected because on qwerty it has a corner, and qwerty
    # is table entry zero.  The verdict followed the order of a generated file.
    walks = ["asdfg", "qsdfg"]   # the QWERTY home row and the AZERTY one
    rs = env.train(repeat(env.tmp("kbl.txt"), walks, 60), "kbl", "--multiword-disable")
    got = _keyboard_terminals(rs)
    for w in walks:
        check(w in got, "%r was judged on the wrong layout: %r" % (w, sorted(got)))


@test("keyboard")
def test_a_layout_keeps_every_key_it_names(env):
    """xkb spells "leave this level alone" two ways, and both have to be honoured"""
    # gen_keyboards.py carried "any" across a redefinition but not NoSymbol, so symbols/gr,
    # which uses the second spelling, lost its epsilon: the key came out as a gap byte and
    # no Greek walk could cross it.
    rs = env.train(repeat(env.tmp("kbg.txt"), ["ερτυθ"], 60), "kbg", "--multiword-disable")
    check("ερτυθ" in _keyboard_terminals(rs),
          "the Greek e key is missing from the table: %r" % sorted(_keyboard_terminals(rs)))


@test("keyboard")
def test_a_key_in_two_places_is_not_two_hands(env):
    """a run through a doubled key follows the place the hand reached, not both of them"""
    # Eleven keys over seven of the thirty-six layouts type one codepoint from two places -
    # colemak's '-' is at (0,11) on the number row and at (3,0) on the LSGT key.  The shape
    # test looked up both places of both keys at every step, so ")-ZX" read as ")" to "-" at
    # (0,11), then "-" at (3,0) to "Z" three rows away, and came out a straight four-key walk
    # with no turns.  Of the 114 four-key runs through a doubled key that the test accepted,
    # 72 had no hand path at all.
    rs = env.train(repeat(env.tmp("kbtel.txt"), [")-ZX"], 60), "kbtel", "--multiword-disable")
    got = _keyboard_terminals(rs)
    check(")-ZX" not in got, "a hand that jumped three rows was recorded as a walk: %r" % sorted(got))


@test("keyboard")
def test_a_zigzag_is_a_walk(env):
    """a hand that alternates between two directions is going somewhere"""
    # "1q2w3e4r" steps down, then right-and-up, then down again: two directions and nothing
    # else.  The length rule cannot admit it - it turns on every key - so it came out as
    # eight one-character sections, where the filter before this one recorded it whole.
    # Wandering is what the alternation refuses: "drew" turns twice but its directions are
    # A then B then B, not A B A B.
    walks = ["1q2w3e4r", "q1w2e3r4", "2w3e4r5t", "1q2w3e"]
    rs = env.train(repeat(env.tmp("zig.txt"), walks, 60), "zig", "--multiword-disable")
    got = _keyboard_terminals(rs)
    for w in walks:
        check(w in got, "%r came apart instead of being a walk: %r" % (w, sorted(got)))
    words = ["drew", "fred", "were", "amazed"]
    rs2 = env.train(repeat(env.tmp("zigf.txt"), words, 60), "zigf", "--multiword-disable")
    got2 = _keyboard_terminals(rs2)
    for w in words:
        check(w not in got2, "%r was let in by the zigzag rule" % w)


@test("keyboard")
def test_a_run_of_only_digits_is_digits(env):
    """the number row is adjacent, which does not make every digit run a walk"""
    # The shape test cannot express what the old filter said with two rules about "123" at
    # either end, and the Digits section models these better anyway: it carries the whole
    # distribution where Keyboard would carry one terminal.
    rs = env.train(repeat(env.tmp("kbd.txt"), ["123456", "password1234"], 60), "kbd",
                   "--multiword-disable")
    got = _keyboard_terminals(rs)
    check("123456" not in got, "a digit run was taken for a keyboard walk")
    check("1234" not in got, "a digit suffix was taken for a keyboard walk")
    check("123456" in prob_file(Path(rs) / "Digits" / "6.txt"),
          "the digit run did not land in Digits/6.txt")


@test("input")
def test_a_line_that_fills_the_buffer_exactly_does_not_eat_the_next(env):
    """the over-long swallow must not fire on a line that ended"""
    # The swallow was entered on the fill alone, but a line whose own newline arrived exactly
    # at the cap is finished: skipping forward to the next newline then discarded a whole
    # password.  One length, and only one, lost it.
    for n in (PCFG_MAXLINE + 61, PCFG_MAXLINE + 62, PCFG_MAXLINE + 63, PCFG_MAXLINE + 64):
        path = env.tmp("long%d.txt" % n)
        with open(path, "wb") as f:
            f.write(b"a" * (n - 1) + b"\n" + b"canarycanary\n" + b"zebrazebra\n")
        rs = env.train(path, "long%d" % n, "--multiword-disable")
        got = set()
        for p in (Path(rs) / "Alpha").glob("*.txt"):
            got |= set(prob_file(p))
        check("canarycanary" in got,
              "a %d byte line ate the password after it" % n)
        check("zebrazebra" in got, "a %d byte line ate two" % n)


@test("probability")
def test_a_heavy_line_keeps_what_the_filter_held_back(env):
    """--admission-min counts occurrences, including the ones it refused"""
    # The filter was consulted only for lines below the threshold, so a line whose own weight
    # cleared it took the slot outright and everything held back before it was discarded.
    lines = ["4:aaaa", "10:aaaa", "14:bbbb"]
    rs = env.train(write_lines(env.tmp("held.txt"), lines), "held",
                   "--weighted", "--multiword-disable", "--admission-min=5")
    got = prob_file(Path(rs) / "Alpha" / "4.txt")
    check_eq(set(got), {"aaaa", "bbbb"}, "both terminals kept")
    check(abs(got["aaaa"] - 0.5) < 1e-9,
          "aaaa occurred 4+10 times and bbbb 14, so both are half: got %r" % got)


@test("probability")
def test_the_password_count_does_not_depend_on_the_thread_count(env):
    """each worker saturates, and so must their sum"""
    # The per-worker counts saturated and were then added with a plain +=, so two saturated
    # workers wrapped negative and the run aborted - on the same corpus that succeeded at
    # -T 1.
    lines = (["9223372036854775807:alpha1"]
             + ["1:filler%06d" % i for i in range(12000)]
             + ["9223372036854775807:beta22"])
    corpus = write_lines(env.tmp("sat.txt"), lines)
    # Exiting 0 is not the property.  The cross-worker sum of byte_freq and the seven OMEN
    # counters of the threaded branch were plain adds where the single-threaded branch beside
    # them saturated, so a byte two workers had both pinned to the ceiling wrapped negative,
    # sorted below the bytes never seen, and left the OMEN alphabet without it: -T 1 counted
    # 1111 OMEN contexts and -T 4 counted none, from one corpus.  The ruleset itself is what
    # must not move.
    seen = {}
    for threads in ("1", "2", "4"):
        out = env.tmp("sat%s" % threads)
        rc, _, err = env.run("-t", corpus, "-g", out, "-w", "-T", threads, want_ok=False)
        check(rc == 0, "-T %s exited %d: %s" % (threads, rc, err[-300:]))
        seen[threads] = {rel: sorted(vals.items())
                         for rel, vals in prob_files(out, skip_omen=False).items()}
    base = seen["1"]
    for threads in ("2", "4"):
        check(seen[threads] == base,
              "-T %s wrote a different ruleset than -T 1: %r"
              % (threads, sorted(set(base) ^ set(seen[threads]))))


@test("keyboard")
def test_a_walk_keeps_its_byte_offsets(env):
    """the run is counted in keys and recorded in bytes"""
    # The tokenizer tags the password by byte.  A walk that reported its length in
    # characters would mark the wrong ones, and the terminal would come out cut.
    word = "йцукен"      # six keys, twelve bytes
    rs = env.train(repeat(env.tmp("kbo.txt"), [word], 40), "kbo", "--multiword-disable")
    six = Path(rs) / "Keyboard" / "6.txt"
    check(six.is_file(), "the six key walk did not land in Keyboard/6.txt: %r"
          % sorted(p.name for p in (Path(rs) / "Keyboard").glob("*.txt")))
    check_eq(set(prob_file(six)), {word}, "the walk as written")


@test("probability")
def test_admission_min_counts_occurrences_not_lines(env):
    """a weighted line is n occurrences at the admission threshold, not one"""
    # The counting filter was bumped once per call, and on a weighted list a call is
    # a line.  Two lines of weight two are four occurrences and were counted as two,
    # so against --admission-min=3 the terminal seen four times was thrown away and
    # the one seen three times was kept - the more frequent of the two.
    lines = ["2:aaaaaaaa", "2:aaaaaaaa", "1:bbbbbbbb", "1:bbbbbbbb", "1:bbbbbbbb"]
    corpus = write_lines(env.tmp("adm.txt"), lines)
    loose = env.train(corpus, "adm_loose", "--weighted", "--multiword-disable")
    tight = env.train(corpus, "adm_tight", "--weighted", "--multiword-disable",
                      "--admission-min=3")
    want = prob_file(Path(loose) / "Alpha" / "8.txt")
    check_eq(set(want), {"aaaaaaaa", "bbbbbbbb"}, "the unfiltered run")
    eight = Path(tight) / "Alpha" / "8.txt"
    check(eight.is_file(), "the threshold dropped every eight character terminal")
    got = prob_file(eight)
    check("aaaaaaaa" in got,
          "the terminal seen four times was dropped at a threshold of three: %r"
          % sorted(got))
    for value, prob in want.items():
        check(abs(got.get(value, 0.0) - prob) < 1e-12,
              "%r is %r with the threshold and %r without"
              % (value, got.get(value), prob))


@test("input")
def test_a_tld_is_the_whole_label_and_comes_from_the_list(env):
    """the label after the last dot is looked up, not the first table entry that matches"""
    # The table held sixty-eight TLDs tried one at a time with strstr(), so ".in" - listed
    # before ".info" - cut mail.info short, and the thirteen hundred delegations it did not
    # know went unrecognised entirely.  The dot is found first now and the label after it is
    # looked up in IANA's whole list.
    hosts = ["mail.info", "party.club", "shop.photography", "a.network", "b.museum"]
    lines = ["user@%s" % h for h in hosts] + ["hello1234"]
    rs = env.train(repeat(env.tmp("tld.txt"), lines, 40), "tld", "-S",
                   "--ruleset-format", "pcfg-cracker", "-f", "1", "--multiword-disable")
    got = prob_file(Path(rs) / "Emails" / "email_providers.txt")
    for h in hosts:
        check(h in got, "%r was not recognised, or was cut short: %r" % (h, sorted(got)))

    # And the half the name promises that nothing asserted: a label that merely STARTS with a
    # delegation is not a TLD.  248 of the 1438 entries are two letters, so walking the length
    # down from the label matched ".sm" in "smithers" and ".com" in "commander", and the byte
    # after the match - the only thing that had rejected those - went with the strstr () loop.
    # Every such password lost its whole grammar contribution: measured on the 169.190 rockyou
    # passwords holding a dot, 24.4 per cent of their base structures.
    words = ["john.smithers", "bob.commander", "hello.world99", "mr.robot2020"]
    rs2 = env.train(repeat(env.tmp("tldneg.txt"), words, 40), "tldneg", "-S",
                    "--ruleset-format", "pcfg-cracker", "-f", "1", "--multiword-disable")
    web = Path(rs2) / "Websites" / "website_hosts.txt"
    check(web.exists() is False or not prob_file(web),
          "a word with a dot in it was read as a host: %r" % (sorted(prob_file(web)) if web.exists() else None))
    gram = (Path(rs2) / "Grammar" / "grammar.txt").read_text(encoding="utf-8", errors="replace")
    check(len(gram.splitlines()) > 1,
          "the grammar collapsed to the escape, so every password was eaten: %r" % gram)


@test("input")
def test_a_url_prefix_is_matched_at_its_own_length(env):
    """https:// and the www. forms are prefixes too"""
    # The prefix was looked for at one fixed offset, seven bytes back, which is only where
    # "http" sits for "http://" plus a host.  Every other form failed the test, and the
    # "www." it should have carried was written out as a prefix of its own.
    urls = ["http://a.com", "https://b.com", "http://www.c.com", "https://www.d.com"]
    rs = env.train(repeat(env.tmp("url.txt"), urls + ["hello1234"], 40), "url", "-S",
                   "--ruleset-format", "pcfg-cracker", "-f", "1", "--multiword-disable")
    got = prob_file(Path(rs) / "Websites" / "website_prefixes.txt")
    for p in ("http://", "https://", "http://www.", "https://www."):
        check(p in got, "%r was not recognised as a prefix: %r" % (p, sorted(got)))


@test("input")
def test_an_address_outranks_a_keyboard_walk_inside_it(env):
    """a walk that lands inside an address is not a walk"""
    # The keyboard pass ran first and tagged the bytes it liked, so "u@host.property" - which
    # holds "erty", the qwerty row - came apart into five fragments because the email pass
    # found its span already taken.
    lines = ["user@mail.property", "user@qwerty.com", "hello1234"]
    rs = env.train(repeat(env.tmp("ovr.txt"), lines, 40), "ovr", "-S",
                   "--ruleset-format", "pcfg-cracker", "-f", "1", "--multiword-disable")
    got = prob_file(Path(rs) / "Emails" / "email_providers.txt")
    for h in ("mail.property", "qwerty.com"):
        check(h in got, "a keyboard walk cut the address up: %r" % sorted(got))


@test("input")
def test_a_corpus_that_trains_nothing_is_an_error(env):
    """no grammar written means the run failed, and says so"""
    # A directory holding config.ini and totals.txt is not a ruleset - hashcat
    # refuses it with "cannot read Grammar/grammar.txt".  Writing that and exiting
    # 0 tells the user the training worked when the corpus is the reason it did not.
    out = env.tmp("nothing")
    corpus = write_lines(env.tmp("blank.txt"), ["", "", "", ""])
    rc, _, err = env.run("-t", corpus, "-g", out, want_ok=False)
    check(rc != 0, "training on a corpus with nothing in it succeeded")
    check("no password was counted" in err, "unhelpful error: %r" % err)
    check(not (Path(out) / "Grammar" / "grammar.txt").is_file(),
          "a grammar was written for a corpus that trained nothing")
    check(not (Path(out) / "config.ini").is_file(),
          "a stub ruleset was left behind: %r" % sorted(Path(out).rglob("*"))
          if Path(out).is_dir() else "")


@test("input")
def test_a_count_that_does_not_fit_is_not_a_count(env):
    """one corrupt count field does not take the whole ruleset with it"""
    # strtoll () saturates at INT64_MAX rather than failing, so a count field of
    # twenty-three digits arrives as nine quintillion.  Added to any other line the
    # per-list total wraps negative, hp_write_one () skips every list it reaches and
    # returns success, and the run exits 0 having written no grammar at all.
    good = {"5000": "password", "3000": "hello123", "2000": "dragon99",
            "1500": "summer20", "1200": "winter11", "900": "monkey12"}
    lines = ["9" * 23 + ":corrupt01"] + ["%s:%s" % kv for kv in good.items()]
    rs = env.train(write_lines(env.tmp("ovfl.txt"), lines), "ovfl", "--weighted")
    g = Path(rs) / "Grammar" / "grammar.txt"
    check(g.is_file(), "the corrupt line took the grammar with it")
    st = structures(rs)
    check(st, "the grammar was written but holds nothing")
    total = sum(st.values())
    check(abs(total - 1.0) < 1e-6,
          "the grammar sums to %.12f over %d structures" % (total, len(st)))


@test("probability")
def test_a_weighted_total_saturates_instead_of_wrapping(env):
    """counts that reach the ceiling of the type stop there"""
    # Two lines at exactly INT64_MAX are a count the type can hold, so nothing
    # rejects them; it is their sum that does not fit.  Wrapping makes the total
    # negative, and a negative total is what silently drops a list.
    top = str(2 ** 63 - 1)
    lines = ["%s:aaaaaaaa" % top, "%s:bbbbbbbb" % top]
    rs = env.train(write_lines(env.tmp("sat.txt"), lines), "sat", "--weighted")
    check((Path(rs) / "Grammar" / "grammar.txt").is_file(),
          "the wrapped total dropped the grammar")
    for rel, d in prob_files(rs).items():
        if not d:
            continue
        total = sum(d.values())
        check(abs(total - 1.0) < 1e-6,
              "%s sums to %.12f over %d entries" % (rel, total, len(d)))
        for value, prob in d.items():
            check(0.0 < prob <= 1.0 + EPS,
                  "%s: %r has probability %r" % (rel, value, prob))


@test("encoding")
def test_a_single_byte_value_is_written_in_the_width_it_arrived_in(env):
    """a latin-1 corpus comes back out as latin-1, not widened to UTF-8"""
    corpus = write_lines(env.tmp("l1.txt"), ["Caf\xe9"] * 40, encoding="latin-1")
    rs = env.train(corpus, "lat1", "-e", "latin-1", "--multiword-disable")
    four = Path(rs) / "Alpha" / "4.txt"
    check(four.is_file(), "the four character word did not land in Alpha/4.txt")
    value = four.read_bytes().split(b"\t")[0]
    check_eq(value, b"caf\xe9", "the terminal as bytes")


@test("tokenizer")
def test_a_letter_run_carries_its_combining_marks(env):
    """decomposed text is one Alpha run, not fragments around every accent"""
    import unicodedata
    words = [unicodedata.normalize("NFD", w) for w in ("r\xe9sum\xe9", "na\xefve")]
    rs = env.train(repeat(env.tmp("nfd.txt"), [w + "123" for w in words], 40),
                   "nfd", "--multiword-disable")
    got = set(structures(rs)) - {"M"}
    check_eq(got, {"A8D3", "A6D3"}, "the runs the marks are part of")


@test("tokenizer")
def test_the_cp1252_letters_are_letters(env):
    """the eight letters windows-1252 keeps where Unicode has C1 controls"""
    corpus = write_lines(env.tmp("cp.txt"),
                         ["Šimon2010", "nataša2010", "cœur2010"] * 40,
                         encoding="cp1252")
    rs = env.train(corpus, "cp1252", "--multiword-disable")
    got = set(structures(rs)) - {"M"}
    check_eq(got, {"A5Y1", "A6Y1", "A4Y1"}, "whole words rather than fragments")
    five = (Path(rs) / "Alpha" / "5.txt").read_bytes()
    check(b"\x9aimon" in five, "the S-caron was not lowered inside its own byte")


@test("multiword")
def test_the_word_file_follows_the_terminal_lists_on_0x85(env):
    """--mw-save writes a word whose bytes include 0x85"""
    words = ["хакер" + "house"] * 40
    out = env.tmp("mw.txt")
    env.run("-t", repeat(env.tmp("w85.txt"), words, 1), "-g", env.tmp("mwrs"),
            "--mw-save", out, "--mw-threshold", "1")
    check(b"\x85" in out.read_bytes(), "every word carrying 0x85 was refused")


@test("info")
def test_the_cost_distribution_counts_what_the_lists_hold(env):
    """--ruleset-info's cost histogram agrees with the files it read"""
    import math
    rs = env.train(make_corpus(env.tmp("c.txt"), 12000), "cost")
    _, out, _ = env.run("-i", rs)
    rows, inside = [], False
    for line in out.splitlines():
        if line.strip() == "--- TERMINAL COST DISTRIBUTION ---":
            inside = True
            continue
        if inside and line.startswith("--- "):
            break
        if inside and re.match(r"^\s*\d+ \|[#\-]+\|", line):
            rows.append(line)
    check(rows, "no cost distribution was printed")
    shown = 0
    for l in rows:
        shown += int(l.split("|")[2].strip().replace(".", ""))
    want = 0
    for rel, lst in prob_files(rs).items():
        if rel.split("/")[0] in ("Grammar", "Prince"):
            continue
        want += sum(1 for p in lst.values() if p > 0.0)
    check_eq(shown, want, "entries in the histogram against entries in the lists")


@test("info")
def test_a_file_a_reader_opens_that_is_not_there_is_an_anomaly(env):
    """the report looked only at the lists the grammar names, and called the rest sound"""
    # A ruleset without config.ini, without totals.txt, or without the escape files hashcat
    # loads came back as "No anomalies" and exit 0, while nothing could use it.  Only a
    # missing terminal list was caught, because the grammar names that one.
    rs = Path(env.train(make_corpus(env.tmp("c.txt"), 2000), "sound"))

    rc, out, _ = env.run("-i", rs)

    check(rc == 0, "a ruleset straight out of a training was reported as broken")
    check("No anomalies" in out, "the healthy ruleset was not called sound")

    for rel in ("config.ini", "totals.txt", "Omen/config.txt", "Omen/IP.level",
                "Omen/CP.level", "Omen/LN.level", "Omen/pcfg_omen_prob.txt"):
        hurt = Path(env.tmp("no_%s" % rel.replace("/", "_")))
        shutil.copytree(rs, hurt)
        (hurt / rel).unlink()

        rc, out, _ = env.run("-i", hurt, want_ok=False)

        check(rc != 0, "%s was missing and the report said the ruleset was sound" % rel)
        check(rel in out, "%s was missing and the report did not name it:\n%s" % (rel, out[-400:]))

    # A coverage of 1 writes no escape at all, and a ruleset without one is not broken.
    plain = env.train(make_corpus(env.tmp("c2.txt"), 2000), "noomen", "-c", "1")

    rc, out, _ = env.run("-i", plain)

    check(rc == 0, "a ruleset trained with --coverage 1 was reported as broken:\n%s" % out[-400:])


@test("merge")
def test_a_merge_that_cannot_write_the_escape_is_not_a_merge(env):
    """a failure inside the escape used to read as "nothing to merge" and exit 0"""
    # omen_merged () answered 1 both for "these rulesets carry no counts, carry an escape
    # across instead" and for "I could not write what I was merging", so hp_merge_rulesets
    # took the second for the first: it copied the first ruleset's escape over the half
    # written one and exited 0, silently. The two answers are now told apart.
    import threading

    corpus = make_corpus(env.tmp("c.txt"), 400)
    a = env.train(corpus, "ma")
    b = env.train(corpus, "mb")

    for rel in ("Omen/counts.txt", "Omen/IP.level"):
        out = Path(env.tmp("mrg%s" % rel.split("/")[-1].split(".")[0]))
        state = {"blocked": False}

        def block():
            deadline = time.time() + 30.0

            while not out.is_dir():
                if time.time() > deadline:
                    return
                time.sleep(0.005)

            target = out / rel

            try:
                if target.exists():
                    return
                target.parent.mkdir(parents=True, exist_ok=True)
                target.mkdir()
                state["blocked"] = True
            except OSError:
                pass

        watcher = threading.Thread(target=block, daemon=True)
        watcher.start()
        rc, _, err = env.run("--rulesets-merge", a, "--rulesets-merge", b,
                             "-g", out, "-t", corpus, want_ok=False)
        watcher.join(timeout=5.0)

        if state["blocked"] is False:
            continue

        check(rc != 0, "%s could not be written and the merge exited 0" % rel)
        check("cannot create" in err, "the merge said nothing about %s: %r" % (rel, err[-400:]))

    # And the corpus a merge is given to take the levels from has to be readable.
    rc, _, err = env.run("--rulesets-merge", a, "--rulesets-merge", b,
                         "-g", env.tmp("mrgc"), "-t", env.tmp("no_such_corpus.txt"),
                         want_ok=False)

    check(rc != 0, "the merge could not read its corpus and exited 0")
    check("cannot read" in err, "the merge did not say which file: %r" % err[-300:])


@test("structure")
def test_a_write_that_cannot_be_made_is_reported(env):
    """a file the run could not write is a failure, and the run says which file and why"""
    # Twelve fopen failures in the OMEN writer returned 1 without a word, so a run that could
    # not write Omen/IP.level exited non-zero having printed only its summary, and the caller
    # was left to guess.  The block is arranged by putting a directory where the file goes:
    # fopen (path, "wb") then fails with EISDIR, whatever the filesystem is.
    import threading

    corpus = make_corpus(env.tmp("c.txt"), 200)
    blocked = []

    for rel in ("Grammar/grammar.txt", "Omen/IP.level"):
        out = Path(env.tmp("blk%s" % rel.split("/")[0]))
        state = {"blocked": False, "late": False}

        def block():
            # Waits for the run to make the directory rather than guessing when: under a
            # sanitizer the binary is several times slower, and a fixed delay would make
            # this directory before hpcfg did, which it would then refuse for existing.
            deadline = time.time() + 30.0

            while not out.is_dir():
                if time.time() > deadline:
                    return
                time.sleep(0.005)

            # Never removes anything: it only takes a name the run has not used yet.
            target = out / rel
            try:
                if target.exists():
                    state["late"] = True
                    return
                target.parent.mkdir(parents=True, exist_ok=True)
                target.mkdir()
                state["blocked"] = True
            except OSError:
                pass

        watcher = threading.Thread(target=block, daemon=True)
        watcher.start()
        rc, _, err = env.run("-t", corpus, "-g", out, want_ok=False)
        watcher.join(timeout=5.0)

        if state["blocked"] is False:
            continue

        blocked.append(rel)
        check(rc != 0, "%s could not be written and the run exited 0" % rel)
        check("cannot create" in err,
              "%s could not be written and the run said nothing about it: %r" % (rel, err[-300:]))
        check(rel.split("/")[-1] in err, "the message does not name the file: %r" % err[-300:])

        # What it had written is debris, not a ruleset: it goes, so that the next attempt is
        # not refused for a directory that exists and no reader is handed half of one.
        left = sorted(q.relative_to(out).as_posix() for q in Path(out).rglob("*")) if Path(out).is_dir() else []

        check(not left, "the unfinished ruleset was left behind: %s" % ", ".join(left[:8]))

        rc, _, err = env.run("-t", corpus, "-g", out, want_ok=False)

        check(rc == 0, "the attempt after a failed write was itself refused:\n%s" % err[-300:])
        check((Path(out) / "Grammar" / "grammar.txt").is_file(), "the retry wrote no grammar")

    if not blocked:
        raise Skip("the writes finished before the block could be arranged")


@test("structure")
def test_a_run_that_keeps_no_structure_is_refused(env):
    """a ruleset with no grammar is one no reader can open, so it is not written"""
    # The writer skips a directory whose list is empty, which is right for Years and wrong
    # for Grammar, and the filters empty that list whenever they take every terminal a
    # structure names.  The run used to exit 0 on a directory holding Omen, Prince,
    # config.ini and totals.txt, with config.ini still declaring filenames = ["grammar.txt"],
    # and every reader then failed on the file that was never there.
    corpus = make_corpus(env.tmp("c.txt"), 200)
    out = env.tmp("nothing")

    rc, _, err = env.run("-t", corpus, "-g", out, "-f", "100000", "-c", "1", want_ok=False)

    check(rc != 0, "a ruleset with no grammar was written and the run exited 0")
    check("no base structure survived" in err, "the run said nothing about why: %r" % err[-300:])
    left = sorted(q.name for q in Path(out).iterdir()) if Path(out).is_dir() else []

    check(not left,
          "what cannot be read was left behind, so the next run is refused for a directory "
          "that exists: %s" % ", ".join(left))

    # And the same command with usable options still writes a ruleset in the same place.
    rc, _, err = env.run("-t", corpus, "-g", out, want_ok=False)

    check(rc == 0, "the retry after the refusal was itself refused:\n%s" % err[-300:])
    check((Path(out) / "Grammar" / "grammar.txt").is_file(), "the retry wrote no grammar")


@test("info")
def test_a_structure_with_a_long_length_is_refused_not_wrapped(env):
    """the length in a base structure is read up to the ceiling, not accumulated past it"""
    # The digits come from Grammar/grammar.txt, so a crafted ruleset decides how many there
    # are.  Accumulating all of them overflowed the int before list_get () bounded it, which
    # is undefined behaviour: the outcome below was right either way, but a build with
    # -fsanitize=undefined reported it on this input.
    rs = Path(env.train(make_corpus(env.tmp("c.txt"), 3000), "ovf"))

    g = rs / "Grammar" / "grammar.txt"
    text = g.read_text(encoding="latin-1").rstrip("\n")
    text += "\nA" + ("9" * 40) + "\t0.0"          # 40 digits, far past what any list holds
    text += "\nA2147483648\t0.0"                  # and exactly 2^31
    g.write_text(text + "\n", encoding="latin-1")

    rc, out, err = env.run("-i", rs, want_ok=False)

    check(rc != 0, "a ruleset naming lists no reader can open was reported as sound")
    check("Structures a reader cannot use" in out,
          "the two crafted structures were not reported:\n%s" % out[-600:])
    # Under a sanitizer build this is where the overflow showed.  A plain build prints nothing.
    check("runtime error" not in err, "the run reported undefined behaviour:\n%s" % err[:600])


@test("info")
def test_every_table_lines_up_whatever_the_script(env):
    """the report is measured in columns, not in bytes"""
    # Counting bytes slid a column by one per two-byte character and by two per
    # ideograph, and cut values mid-codepoint.  The check is the only one that
    # matters: where the separators land once the glyphs are drawn.
    import unicodedata

    def width(text):
        w = 0
        for ch in text:
            if unicodedata.category(ch) in ("Mn", "Me"):
                continue
            w += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        return w

    words = ["密码123456", "파스워드99", "caf\xe9123",
             "สวัสดี2010", "na\xefve99",
             "ｆｕｌｌ1"]
    rs = env.train(repeat(env.tmp("wide.txt"), words, 12), "wide")
    other = env.train(repeat(env.tmp("wide2.txt"), words[:3], 12), "wide2")

    for args in (("-i", rs), ("-i", rs, "--ruleset-diff", other)):
        _, out, _ = env.run(*args)
        section, seen = None, {}
        for line in out.splitlines():
            m = re.match(r"^--- (.+) ---$", line.strip())
            if m:
                section = m.group(1)
                continue
            if section and "|" in line:
                at, col = [], 0
                for ch in line:
                    if ch == "|":
                        at.append(col)
                    col += width(ch)
                seen.setdefault(section, set()).add(tuple(at))
        check(seen, "no table was printed by %r" % (args,))
        for name, shapes in seen.items():
            check_eq(len(shapes), 1,
                     "%s draws its separators in %d different places: %s"
                     % (name, len(shapes), sorted(shapes)))


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

VERBOSE = False


def write_transcript(env, name, err, tb):
    """Everything the failing test ran, beside the files it left behind.

    A failure that cannot be reproduced on the next run is the one worth keeping,
    and three lines of message are not enough to work from.
    """
    path = env.workdir / "transcript.txt"

    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("test    : %s\n" % name)
            f.write("hpcfg   : %s\n" % env.hpcfg)
            f.write("scratch : %s\n" % env.workdir)
            f.write("failure : %s\n\n" % (str(err) if isinstance(err, AssertionError) else tb))
            f.write("%d commands, oldest first\n" % len(env.log))

            for i, c in enumerate(env.log, 1):
                f.write("\n" + "-" * 72 + "\n")
                f.write("[%d] rc=%d in %.2fs\n%s\n" % (i, c["rc"], c["elapsed"], " ".join(c["argv"])))
                if c["stdout"]:
                    f.write("--- stdout ---\n%s\n" % c["stdout"])
                if c["stderr"]:
                    f.write("--- stderr ---\n%s\n" % c["stderr"])
    except OSError as e:
        return "could not be written: %s" % e

    return str(path)


def find_hpcfg(given):
    if given:
        p = Path(given).resolve()
        if not p.is_file():
            sys.exit("hpcfg not found at %s" % p)
        return p
    for name in ("hpcfg.exe", "hpcfg"):
        p = ROOT / name
        if p.is_file():
            return p.resolve()
    sys.exit("hpcfg is not built.  Run make in %s, or pass --hpcfg." % ROOT)


def san_starts(binary):
    """Does a binary built under a sanitizer get as far as printing its version?

    A sanitizer whose shadow mapping the kernel will not give it dies before
    main, the same way in every test, and none of it is about the code.
    """
    try:
        probe = subprocess.run([str(binary), "--version"], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=300)
    except (OSError, subprocess.SubprocessError):
        return False

    return (probe.returncode == 0) and (b"FATAL:" not in probe.stdout)


def san_pass(name, flags, args):
    """Build hpcfg with one sanitizer and run this suite against it.

    Returns 0 when it passed, 1 when it found something, and -1 when this
    compiler does not have the sanitizer or its runtime cannot start here,
    neither of which is a failure.
    """
    work = Path(tempfile.mkdtemp(prefix="hpcfg-san-%s-" % name))
    print("  ...  %-12s building" % name)

    try:
        for item in ("src", "include", "Makefile"):
            src = ROOT / item
            dst = work / item
            shutil.copytree(src, dst) if src.is_dir() else shutil.copy2(src, dst)
        (work / "obj").mkdir(exist_ok=True)

        build = subprocess.run(
            ["make", "-s", "-j", "CFLAGS=-O1 -g -Wall -Wextra " + flags,
             "LDFLAGS=" + flags, "ENABLE_LTO=0"],
            cwd=str(work), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)

        binary = work / ("hpcfg.exe" if os.name == "nt" else "hpcfg")

        if (build.returncode != 0) or (binary.is_file() is False):
            print("  SKIP %-12s %s" % (name, "this compiler cannot build it"))
            if VERBOSE:
                print(build.stdout.decode("utf-8", "replace")[-800:])
            return -1

        # A runtime that cannot get the shadow mapping it wants dies while it starts,
        # before main, and every test then fails the same way for a reason that is not
        # the code's.  gcc 13's thread runtime does that on Ubuntu 24.04.
        if san_starts(binary) is False:
            print("  SKIP %-12s %s" % (name, "its runtime cannot start on this kernel"))
            return -1

        env = dict(os.environ)
        env["HPCFG_FULL_CHILD"] = "1"
        # Leaks are a question of their own, and LeakSanitizer does not exist on
        # macOS at all.  Threads report and carry on, so one race does not hide
        # the next.
        env["ASAN_OPTIONS"] = "detect_leaks=0"
        env["TSAN_OPTIONS"] = "halt_on_error=0"

        argv = [sys.executable, str(HERE / "hpcfg_test.py"), "--hpcfg", str(binary)]
        if args.filter:
            argv += ["-k", args.filter]
        if args.section:
            argv += ["-s", args.section]

        print("  ...  %-12s running the suite against it" % name)

        run = subprocess.run(argv, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=7200)
        text = run.stdout.decode("utf-8", "replace")
        last = [l for l in text.splitlines() if " passed," in l]

        print("  %-4s %-12s %s" % ("ok" if run.returncode == 0 else "FAIL", name,
                                   last[-1] if last else "no summary"))

        if run.returncode != 0:
            for line in text.splitlines():
                if line.startswith("FAIL ") or line.strip().startswith(SAN_MARKS):
                    print("       %s" % line.strip()[:110])

        return 0 if run.returncode == 0 else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    global VERBOSE
    # Line by line even when the output is a file or a pipe, which is how a long run
    # is watched.  Python blocks buffering by 8 KB there, and a run that prints nothing
    # for two minutes looks like a run that has hung.
    sys.stdout.reconfigure(line_buffering=True)
    ap = argparse.ArgumentParser(
        description="hpcfg functional tests",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("The exit status")[0].strip())
    ap.add_argument("--hpcfg", help="the binary under test (default: ./hpcfg)")
    ap.add_argument("--hashcat", help="hashcat binary, for the reader test")
    ap.add_argument("--pcfg-cracker", dest="pcfg_cracker",
                    help="path to pcfg_guesser.py")
    ap.add_argument("--pcfg-go", dest="pcfg_go", help="pcfg-go guesser binary")
    ap.add_argument("--cpcfg", help="Cpcfg trainer binary")
    ap.add_argument("-k", "--filter", help="run only tests whose name contains this")
    ap.add_argument("-s", "--section", help="run only this section")
    ap.add_argument("-l", "--list", action="store_true", help="list the tests and exit")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--keep", action="store_true",
                    help="keep the scratch directory and print where it is")
    ap.add_argument("--full", action="store_true",
                    help="after the run, build hpcfg under each sanitizer and run the suite again "
                         "against every one of them (slow, needs a compiler)")
    args = ap.parse_args()
    VERBOSE = args.verbose

    selected = TESTS
    if args.section:
        selected = [t for t in selected if t["section"] == args.section]
    if args.filter:
        selected = [t for t in selected if args.filter.lower() in t["name"].lower()]

    if args.list:
        for t in selected:
            print("%-13s %-46s %s" % (t["section"], t["name"], t["doc"]))
        print("\n%d tests in %d sections"
              % (len(selected), len(set(t["section"] for t in selected))))
        return 0

    if not selected:
        sys.exit("no test matched")

    hpcfg = find_hpcfg(args.hpcfg)
    tools = {k: v for k, v in (("hashcat", args.hashcat),
                               ("pcfg_cracker", args.pcfg_cracker),
                               ("pcfg_go", args.pcfg_go),
                               ("cpcfg", args.cpcfg)) if v}

    print("hpcfg    : %s" % hpcfg)
    print("python   : %s on %s" % (sys.version.split()[0], sys.platform))
    print("tests    : %d\n" % len(selected))

    workdir = Path(tempfile.mkdtemp(prefix="hpcfg-test-"))
    passed, failed, skipped, kept = [], [], [], []
    section = None
    t0 = time.perf_counter()

    try:
        for t in selected:
            # Nothing inside this suite removes the root, so if it is gone something outside
            # did, and every test after it would fail for a reason that is not hpcfg's. The
            # macOS per-user temp directory is shared, and tools that clear a GPU cache empty
            # it wholesale; TMPDIR chooses somewhere else.
            if not workdir.is_dir():
                print("\n  the scratch root %s is gone: something outside this suite removed it,"
                      "\n  so what follows would be about that and not about hpcfg."
                      "\n  Set TMPDIR to a directory of your own and run it again." % workdir)
                break

            if t["section"] != section:
                section = t["section"]
                print("- [ %s ]" % section)
            env = Env(hpcfg, tools, workdir / t["name"])
            env.workdir.mkdir(parents=True, exist_ok=True)
            started = time.perf_counter()
            try:
                t["fn"](env)
            except Skip as e:
                skipped.append((t["name"], str(e)))
                print("  SKIP %-52s %s" % (t["name"], e))
            except Exception as e:
                tb = traceback.format_exc()
                kept.append(write_transcript(env, t["name"], e, tb))
                failed.append((t["name"], e, tb))
                print("  FAIL %-52s" % t["name"])
            else:
                passed.append(t["name"])
                print("  ok   %-52s %5.2fs" % (t["name"], time.perf_counter() - started))
            # A directory is kept when its test failed, whatever --keep says: it holds
            # the ruleset the run was looking at and the transcript beside it.
            if (not args.keep) and (t["name"] not in [f[0] for f in failed]):
                shutil.rmtree(env.workdir, ignore_errors=True)
    finally:
        if args.keep:
            print("\nscratch kept in %s" % workdir)
        elif not failed:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print("\nscratch of the failing tests kept in %s" % workdir)

    if failed:
        print("\n" + "=" * 72)
        for name, err, tb in failed:
            print("FAIL %s" % name)
            text = str(err) if isinstance(err, AssertionError) else tb
            for line in text.rstrip().split("\n"):
                print("     %s" % line)
            for path in kept:
                if name in path:
                    print("     every command it ran: %s" % path)
            print()

    print("=" * 72)
    print("%d passed, %d failed, %d skipped in %.1fs"
          % (len(passed), len(failed), len(skipped), time.perf_counter() - t0))
    if skipped:
        print("\nskipped, and why:")
        for name, why in skipped:
            print("  %-52s %s" % (name, why))

    rc = 1 if failed else 0

    # Not in a child: --full re-enters this file once per sanitizer, and the child
    # is an ordinary run whose every command is checked for their output.
    if args.full and (os.environ.get("HPCFG_FULL_CHILD") != "1"):
        print("\n- [ sanitizers ]")
        for name, flags in SANITIZERS:
            if san_pass(name, flags, args) > 0:
                rc = 1

    return rc


if __name__ == "__main__":
    sys.exit(main())
