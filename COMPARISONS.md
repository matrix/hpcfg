# hpcfg against the implementations it descends from

One section per tag, newest first. A measurement belongs to the versions it was taken against, so nothing in an older section is revised.

---

## v2.0 (2026-09-29)

Compared against:

| | commit | source |
|---|---|---|
| Cpcfg | `bf7f616` | <https://github.com/Cynosureprime/Cpcfg> |
| pcfg-go | `8fb59c2` | <https://github.com/cyclone-github/pcfg-go> |
| pcfg_cracker | `b04bbda` | <https://github.com/lakiw/pcfg_cracker> |

Each built from a fresh clone of its default branch and run with its own defaults, upstream in every case. Two revisions of hashcat read the rulesets: master at `e4df80905` (v7.1.2-725) for the reader checks, and master at `8f76903d2` (v7.1.2-775) for the agreement figures, measured six days after them.

Cpcfg is twelve commits past the `7fc67d2` the section below measures, and those commits change the keyboard and OMEN code those numbers are about. pcfg_cracker and pcfg-go are at the commits v1.0 used.

The throughput and agreement figures were measured on 2026-09-25, on the machine the v1.0 section used, on the same corpora, with the same scripts: one idle machine, 20 cores and 64 GB, gcc 13.3 with `-O3 -flto`, one trainer at a time. Peaks are GiB throughout, here and in the section below, where they are labelled GB.

### What each reader accepts

2.0 writes three formats where 1.0 wrote two. What every reader demands of a ruleset, file by file, is the table in section 1 of `MANUAL.md`. Five tests in the suite hand each reader the format meant for it and ask it to generate. All five green against the revisions above.

`--ruleset-format cpcfg` came out of those checks: what Cpcfg insists on is `Omen/config.txt` and `Omen/alphabet.txt` in a shape of its own, and the format writes those two and leaves the rest as the default has it.

### Agreement on the candidates a ruleset generates

Trained on the same million lines of rockyou, then read by one guesser so that the guessers are not what is being measured: hashcat master at `8f76903d2` (v7.1.2-775), asked for the first 600.000 candidates of each ruleset.

| | shared | of the first | of the second |
|---|---|---|---|
| hpcfg and pcfg_cracker | 597.323 | 99.59% | 99.74% |
| pcfg-go and pcfg_cracker | 597.073 | 99.70% | 99.70% |
| hpcfg and pcfg-go | 596.796 | 99.50% | 99.65% |

The three agree more closely than at v1.0, and the change is where the distance was: hpcfg against pcfg_cracker was 97.2 per cent and is now 99.59. The first ten candidates are the same ten from all three, in the same order: `123456 12345 princess ilove teamo monkey nicole daniel soccer purple`.

What no longer holds is the claim beside it. At v1.0 the three produced the same directory and the same length levels. They do not now: pcfg-go and pcfg_cracker write a `Masks/` directory hpcfg does not, and of the length lists, 133 against 132, they carry `Digits/44.txt` where hpcfg does not while hpcfg carries `Keyboard/19.txt` and `Keyboard/26.txt` where they do not. Both differences are the 2.0 tokenizer, which reads a long run as a keyboard walk on one of its 36 layouts where the others see digits.

Against Cpcfg the comparison has to be a different one, because Cpcfg writes a ruleset no reader here can open - see the defects below. On a generated corpus of 20.000 lines, **96.2 per cent** of the top ten of every list the two have in common is the same value.

### Throughput and memory

**hashmob.net combined founds, 2.453.669.782 lines, 29.24 GiB** - `hashmob.net_2026-09-06.official.found`, the file the v1.0 section used, byte for byte. One run each, default options:

| | | time | peak |
|---|---|---|---|
| **hpcfg 2.0** | **finished, 13 GB ruleset** | **18m 54s** | **43.71** |
| Cpcfg | killed by the kernel, `rc=137` | 5m 56s | 58.24 |
| pcfg-go | killed by the kernel, `rc=137` | 2m 43s | 60.53 |

Eighteen days and twelve Cpcfg commits later the outcome is the same: both still ask for more memory than the machine has and are killed, at 5m 56s and 2m 43s against v1.0's 5m 35s and 2m 50s. hpcfg finished because it spills, five times here against four at v1.0, and the ruleset it wrote passes `--ruleset-info` with no anomalies: 20.4M structures, 366.5M terminals in 903 lists, the grammar summing to 1.000000.

Two numbers moved for hpcfg, and both are the 2.0 changes doing what they were written to do. The escape is cut at level 21 rather than the fixed 18, which is 1.56e+15 guesses and 5.73 GB of tables in hashcat. And the corpus yields 2.436.310.660 passwords where 1.0 run beside it yields 2.436.660.355, 349.695 fewer, which is the tokenizer refusing what it used to take: 3.668.536 lines read as not passwords against 3.309.642.

**Weighted rockyou, 14.344.391 lines**, `<count> <password>`. Three runs each, median wall clock and highest peak:

| | time | peak |
|---|---|---|
| pcfg-go | 10.84s | 4.94 |
| **hpcfg 2.0** | **11.43s** | **1.65** |
| Cpcfg | 16.16s | 16.45 |

hpcfg is no longer the fastest of the three on this corpus: pcfg-go takes it by six tenths of a second, in three times the memory. Against 1.0 rebuilt and re-run today hpcfg has lost ground, 11.43s against 9.62s, which is measured rather than inferred - see below.

### Reading this section against the one below

The two hpcfg rows are comparable, because the machine was checked rather than assumed: hpcfg 1.0 was rebuilt from `1ddb0a9` and run alternately with 2.0 on the same corpus in the same minute, and it gave 9.62s where v1.0 published 10.12s. The machine is a little quicker than it was. 1.0 was re-run on the large corpus too, and took 17m 57s at 44.75 against v1.0's published 18m 06s and 44.9, so the machine has gained about one per cent there. Against those controls 2.0 is 19 per cent slower on rockyou and 5.3 per cent on the large corpus, and it holds 1 GiB less while doing it, 43.71 against 44.75. What the time buys is in section 4.3 of `MANUAL.md`.

### Defects the comparison found in the implementations it descends from

Five.

**pcfg_cracker loads a wrong OMEN alphabet without saying so.** `_load_alphabet` reads the file with `codecs.open`, whose line iterator breaks on every Unicode line boundary, `0x85` among them. An `Omen/alphabet.txt` of 54 entries, one of which is the byte `0x85` and with `Omen/config.txt` declaring latin-1, comes back as 55 entries with the fourth empty: the symbol is gone, every index after it has moved, and the guesser generates from that alphabet without a word. Declare the encoding wrongly instead and it does stop - `Error reading the OMEN ruleset` - but exits 0 having generated nothing. `--ruleset-format pcfg-cracker` keeps `0x85` out of the alphabet for this reason. The default format keeps it in, because hashcat reads the line whole.

**pcfg-go expands a weighted line instead of weighting it.** `-p` reads `<count> <password>`, and `trainer/file_input.go` ends with `for i := 0; i < n; i++ { callback(cleanPassword) }`: a line counted a million times is handed to the trainer a million times, so cost follows the sum of the counts and not the number of distinct passwords. Measured on 100 distinct passwords, changing only the weight: at a total of 1.000.000 it takes 75,7 MB and 0,85s of CPU, at 10.000.000 it takes 554,7 MB and 7,54s. hpcfg on the same two files stays at 278 MB and under 0,02s. Cpcfg carries the count into every counter and is flat too.

**Cpcfg writes a ruleset no other reader can use.** A probability is the fraction it came from, `LLLLLLLL\t5640/5816`, where every other writer of this layout puts a decimal. hashcat `e4df80905` refuses a directory Cpcfg trained - `nothing to enumerate, no structures and no escape to carry` - and pcfg-go `8fb59c2`, whose `ParseFloat` drops every line it cannot read, exits 0 having generated nothing. The same invocation on an hpcfg compat ruleset generates. Rewriting only the fractions as decimals, in the same directory, makes hashcat generate from it - `love1`, `1q2w3e007`, `1q2w3e123` - so the notation is the whole of it. No option changes it: `format_prob`, the decimal writer its own source calls "for compatibility with pcfg-go", has no caller, and `pcfg_save.c` writes the ratio unconditionally. Cpcfg's README states the opposite - "Grammars trained with Cpcfg can be loaded by pcfg-go's guesser, and vice versa".

**Cpcfg's `-P` exits 0 having failed to load the escape.** `omen_load_sample` returning NULL prints `pcfg: sample: no OMEN data, alpha fallback disabled` and sampling goes on without it (`pcfg_sample.c:301`), so the exit status says the ruleset loaded and the model generating is not the one on disk.

**pcfg-go shortens an n-gram that ends in a space.** `guesser/omen/grammar.go` applies `strings.TrimSpace` to a level line before splitting the gram off it. hashcat strips only `\n` and `\r`, and pcfg_cracker does `rstrip('\n\r')`. Measured on a 1.5M-line weighted list at alphabet 100, 0.27 per cent of `CP.level` rows and 0.51 per cent of `IP.level` rows end in a space, and such a row is not dropped but mis-keyed: `aan ` is read as `aan`, giving context `aa` and next character `n`, an entry the model never wrote.

### Reproducing it

```sh
python3 tests/hpcfg_test.py \
  --hashcat /path/to/hashcat \
  --pcfg-cracker /path/to/pcfg_cracker/pcfg_guesser.py \
  --pcfg-go /path/to/pcfg_guesser \
  --cpcfg /path/to/Cpcfg/pcfg
```

runs the five reader tests.

---

## v1.0 (2026-09-07)

Compared against:

| | commit | source |
|---|---|---|
| Cpcfg | `7fc67d2` | <https://github.com/Cynosureprime/Cpcfg> |
| pcfg-go | `8fb59c2` | <https://github.com/cyclone-github/pcfg-go> |
| pcfg_cracker | `b04bbda` | <https://github.com/lakiw/pcfg_cracker> |

Each built from a fresh clone of its default branch and run with its own defaults. hashcat opened the rulesets for the agreement figures below. Which revision of it was used was not recorded at the time.

Everything below was measured on one idle machine, 20 cores and 64 GB, gcc 13.3 with `-O3 -flto`, one trainer at a time.

### Throughput and memory

Three runs each, median wall clock and highest peak RSS.

**hashmob.net combined founds, 2.453.669.782 lines, 29.2 GiB** - the whole public archive, `hashmob.net_2026-09-06.official.found` out of `cdn.hashmob.net/combined_founds/`:

| | | time | peak |
|---|---|---|---|
| **hpcfg** | **finished, 13 GB ruleset** | **18m 06s** | **44.9 GB** |
| Cpcfg | killed at ~5% of the corpus | 5m 35s | 58.3 GB |
| pcfg-go | killed while still loading | 2m 50s | 60.6 GB |

Both of the others were killed by the kernel, `rc=137`, having asked for more memory than the machine has. hpcfg finished because it spills: four spills of about 105 million terminals each, merged at the end. The ruleset it wrote passes `--ruleset-info` with no anomalies - 21.7M structures, 369.8M terminals in 921 lists, the grammar summing to 1.000000.

**Weighted rockyou, 14.344.391 lines**, `<count> <password>`:

| | time | peak |
|---|---|---|
| **hpcfg** | **10.12s** | **1.65 GB** |
| pcfg-go | 11.09s | 5.09 GB |
| Cpcfg | 14.16s | 14.95 GB |

Fastest on both, in a ninth of Cpcfg's memory on rockyou and a third of pcfg-go's. The gap that matters is the first table's: a corpus large enough that the other two do not finish at all.

### Agreement on the candidates a ruleset generates

Trained on the same million lines of rockyou, hpcfg, pcfg-go and pcfg_cracker produce the same directory and the same length levels, and hashcat opens all three with the same ten candidates.

Over half a million candidates hpcfg agrees with pcfg-go on **99.7%** and with pcfg_cracker on **97.2%** - and the two of them agree with each other on **97.2%**, so what is left is the distance between those two implementations rather than hpcfg's distance from either. Handed hpcfg's ruleset, pcfg_cracker generates what it generates from its own.

### Defects the comparison found in the implementations it descends from

Three, found by refusing to call a residual difference "known". They are the reason hpcfg's tokenizer does what it does, and two of them were wrong for hashcat too:

* the year pass checked one byte was free and wrote four, overwriting the keyboard pass and leaving one- and two-character "keyboard walks" behind, which the minimum of four says cannot exist;
* consecutive keyboard walks are contiguous in a password, and collecting a run of one tag merged them: `1qaz2wsx3edc` became a single rare K12 instead of the three common terminals `1qaz`, `2wsx`, `3edc`;
* `utf8_to_lower` assumed one parity across all of Latin Extended-A, where it changes twice, and lowercased the Turkish dotted capital I to the dotless one.

### Reproducing it

```sh
python3 tests/hpcfg_test.py --cpcfg /path/to/Cpcfg/pcfg
```

runs the agreement comparison. With `--hashcat` it trains and asks hashcat what it generates first. The throughput tables above are not in the suite: they need the corpora named at the top of this section and a machine with nothing else on it.
