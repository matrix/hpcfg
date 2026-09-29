# hpcfg in detail

This document describes **v2.0**.

The README is enough to train a ruleset. This is the rest: what the trainer decides and why, what the defaults were measured against, what bounds the memory on both sides of the handoff, and how the generated tables are kept honest.

Everything numbered here was measured rather than estimated, and each figure says what it was measured on. Where a number would go stale the moment something moves, it is written as the formula instead.

## 1. What a ruleset is

A ruleset is a directory. `Grammar/grammar.txt` holds the base structures - `A5D2` is five alphabetic characters then two digits - each with the share of the corpus it accounted for. Every letter in a structure names a list: `Alpha/5.txt` holds the five-character words, `Digits/2.txt` the two-digit runs, and so on, each line a value and its probability within that list. `Capitalization/5.txt` holds the masks that case a five-character word. `Omen/` holds the Markov escape, described in section 4. `config.ini` and `totals.txt` describe what the run was and what it counted.

Three formats come out of the same training:

| `--ruleset-format` | what it adds | who reads it |
|---|---|---|
| `hashcat` (default) | declares hpcfg's own version, and writes `Omen/counts.txt`, which a later `--rulesets-merge` reads back | hashcat |
| `pcfg-cracker` | declares layout version 4.7, and adds `Omen/EP.level`, `Omen/alphabet.txt`, `Omen/omen_keyspace.txt`, `Emails/`, `Websites/` and `Prince/`, and writes the `Alpha/` and `Capitalization/` files those loaders open whether or not they hold anything | pcfg_cracker, pcfg-go, and hashcat |
| `cpcfg` | the default, plus `Omen/alphabet.txt` and an `Omen/config.txt` Cpcfg can match, and nothing else moves | Cpcfg, and hashcat |

The default is not a subset of the other two: it carries `Omen/counts.txt`, which the compat format does not, because pcfg_cracker's loader rejects files it does not know. A ruleset written for hashcat and then handed to pcfg_cracker fails on the version line before it reads anything else.

### Who demands what

Each reader was read rather than assumed, and each row below was checked by handing it a ruleset without the file:

| | hashcat | pcfg_cracker | pcfg-go | Cpcfg |
|---|---|---|---|---|
| `config.ini` | never opens it | required, and the version is checked | required, version recorded but never checked | never opens it |
| `Grammar/grammar.txt` and the lists | required | required | required | required |
| `Omen/config.txt` | required | required | required | required by `-A` and `-P` |
| `Omen/IP.level`, `CP.level`, `LN.level` | required | required | required | optional |
| `Omen/EP.level` | never opens it | required | required, then never read back | opened, loaded into a map, never read back |
| `Omen/alphabet.txt` | never opens it | required | never opens it | required by `-A` and `-P`, first line whole |
| `Omen/pcfg_omen_prob.txt` | required | required | optional | never opens it |
| `Omen/omen_keyspace.txt` | never opens it | required | optional | never opens it |
| `Omen/counts.txt` | never opens it (hpcfg's own, for `--rulesets-merge`) | never | never | never |
| `Emails/`, `Websites/` | never opens them | required | optional | never opens them |
| `Prince/` | never | only `prince_ling.py`, not the guesser | never | never |

Two of those rows are the reason the default format is not enough for the other three. pcfg_cracker refuses it on the version line before reading anything else. pcfg-go does not check the version at all, and stops on the one file instead: `Error loading OMEN grammar: open .../Omen/EP.level: no such file or directory`. With `-b`, which turns the escape off and stops it opening `Omen/` at all, pcfg-go reads the default format happily.

`cpcfg` is the narrowest of the three, because Cpcfg reads the least. It never opens `config.ini`, so the version line and the encoding label do not reach it. It loads `EP.level` into a lookup table it then never queries, and it opens `Leet/`, `Dates/`, `Repeats/` and `Sem/` only to count them in `-i`. What it does insist on is `Omen/config.txt` and `Omen/alphabet.txt`, both of which it refuses to do without in `-A` and `-P`. So the format writes those two in the shape Cpcfg reads and leaves the rest exactly as the default has it - the model, file for file, is the hashcat one.

## 2. What the tokenizer decides

Training turns a password into a base structure and a set of terminals. The decisions that are not obvious:

**A word with a dot in it is a website only when the label after the last dot is a delegated top level domain in full.** Not a prefix of one. 248 of IANA's 1438 entries are two letters, so accepting a prefix makes `.sm` out of `smithers` and `.com` out of `commander`. Measured on the 169.190 rockyou passwords that hold a dot, accepting prefixes cost 24.4 per cent of their base structures: the whole password was tagged as a URL and contributed nothing to the grammar. The label is read from the rightmost dot, so `342053.com.pe` is one host and not `342053.com` with `.pe` left over.

**A keyboard walk is a run whose steps are adjacent on one layout and whose shape is a hand going somewhere.** Adjacency alone is not enough: `drew` is adjacent on qwerty and is a word. The shape test admits a run that turns rarely for its length - `(turns * 2) <= (keys - 4)` - or one that strictly alternates between two directions, which is what `1q2w3e4r` does and what the length rule can never admit. A run of four keys is the shortest recorded.

Eleven keys across seven of the thirty-six layouts type one codepoint from two places - colemak's `-` is on the number row and on the LSGT key, three rows down. The walk follows the place the hand actually reached, so `)-ZX` is not a walk: it needs the hand at (0,11) for one step and (3,0) for the next. Both places of the *first* key are tried, since the hand has not committed yet.

**A multiword split cuts on characters, not bytes.** `--mw-len-min` and `--mw-len-max` count characters, and so does the splitter, so a Cyrillic compound of eleven characters is bounded at eleven and not at its twenty-two bytes. The two lengths are 1 to 128, which is what the cut table the splitter walks holds.

**The word set is complete before any password is parsed against it.** This is one of the two deliberate departures from the implementations hpcfg descends from, and it is what makes training deterministic: a split that depended on which words had been seen so far would depend on the order the threads got there.

## 3. Encoding

hpcfg does not convert. `-e/--encoding` labels the values in `config.ini` for a reader that wants to know. It does not transcode them, and a corpus of mixed encodings comes out mixed.

What it does do is decide, per value, whether that value is strictly UTF-8 - overlong forms, surrogates and anything past U+10FFFF are not - and case it accordingly. A latin-1 or windows-1252 word is cased one byte at a time. A UTF-8 word is cased by codepoint. The question is asked once, of the value as it arrived, because lowering moves 0xC0-0xDE to 0xE0-0xFE and a word can answer it one way before and the other way after.

`Omen/config.txt` carries the encoding too, and hashcat reads it from there and nowhere else, and only for the escape.

One byte is handled by format rather than by encoding. Six bytes are Unicode line boundaries - 0x0b, 0x0c, 0x1c, 0x1d, 0x1e and 0x85 - and a reader that breaks a line on one of them cannot be given a level file holding it, because the n-grams are one per line. Which bytes those are is the reader's business, not the corpus's:

| reader | breaks a line on |
|---|---|
| hashcat, `hc_fgets ()` | the newline alone, on all five of its input paths |
| pcfg-go, `bufio.ScanLines` | the newline alone |
| pcfg_cracker, `codecs.open ()` | every Unicode line boundary, 0x85 included |

Five of the six are below 0x80 and can never be part of a character, so they are kept out of the OMEN alphabet whatever the ruleset is for. 0x85 is the exception: in UTF-8 it is the continuation byte of Cyrillic x, Polish a-ogonek, Greek upsilon and the rest, and excluding it always took every password holding one of those letters out of the model. So it is kept out only under `--ruleset-format pcfg-cracker`, which is the one format read by the one reader that splits on it.

Measured against pcfg_cracker 4.8 itself, on a latin-1 corpus holding raw 0x85 bytes. Without the exclusion its loader does not degrade, it stops:

```
Error parsing Rules/<name>/Omen/IP.level
This indicates there was a problem with the training program or the file was corrupted somehow
Error reading the OMEN ruleset
Exception ... input_file_io.py line 203, in _load_ngrams
Exiting
```

With it, the same corpus loads and guesses: 220 candidates against the 21 lines of banner the broken one stops after. `Omen/CP.level` holds no raw 0x85 and the lines `codecs.open ()` counts match the lines the file has.

`IP.level` is the loud half. `Omen/alphabet.txt` is the quiet one, and it is the reason the exclusion covers the alphabet and not only the level files. There a 0x85 is a whole entry rather than part of a line, so nothing fails to parse: the reader simply gets one entry more than the file holds, and one of them empty. Measured on a 54 entry alphabet with one entry the byte 0x85 and `Omen/config.txt` declaring latin-1, `codecs.open ()` returns 55, entry four being the empty string. The symbol is gone, every index after it has moved by one, and the guesser generates from that alphabet without a word of complaint. Declare an encoding the file does not match and it does stop, with `Error reading the OMEN ruleset` - and exits 0 having generated nothing, so the exit status does not carry it either.

### 3.1 One encoding, under the compat format

pcfg_cracker reads a whole ruleset under a single encoding. Its own trainer settles that with chardet over a sample of the corpus, overrides `ascii` to `utf-8`, and then refuses outright every password that does not decode under the answer - the password reaches neither the grammar nor OMEN, and the count goes into `number_of_encoding_errors`.

A ruleset written for it has to be built the same way. Written any other way, a single non-UTF-8 password in the corpus makes the label `latin-1` for every list, and its guesser then reads a UTF-8 terminal as two latin-1 characters and re-emits them as UTF-8: `per\xc3\xb2` comes back out as `per\xc3\x83\xc2\xb2`. Measured on the rockyou compat ruleset, 10.253 terminals came back with bytes that match nothing, to keep 216.

So under `--ruleset-format pcfg-cracker` hpcfg declares one encoding and leaves out what is not it:

```
hpcfg: the corpus is utf-8, and pcfg-cracker reads one encoding for the whole ruleset, so the
passwords that are not will be left out
hpcfg: 60 lines not counted: 60 not utf-8, which is the one encoding the compat format declares
```

The label is taken from the passwords that carry a byte above 0x7f, since an ASCII one is valid under either: `utf-8` when the ones that decode are at least as many as the ones that do not, and when there are none of either - which is what chardet's ascii-to-utf-8 override amounts to. Checked against chardet on four corpora, and the two agree:

| corpus | decode as UTF-8 | do not | label |
|---|---|---|---|
| rockyou | 12.835 | 204 | `utf-8`, chardet at confidence 0.99 |
| mixed | 1.800 | 60 | `utf-8` |
| latin-1 | 0 | 180 | `latin-1` |
| UTF-8 | all | 0 | `utf-8` |

Under `latin-1` nothing is ever refused, because every byte decodes.

**The default format keeps everything.** hashcat never opens `config.ini` and takes the terminal bytes literally, so there is nothing for a label to get wrong. Measured over four corpora, a default-format ruleset is byte-identical with and without this rule.

One thing the word set does not follow. It is built in the pass that counts the byte frequencies, which is the pass the label is decided at the end of, so a password the ruleset goes on to refuse can still have contributed a word to the splitter. pcfg_cracker refuses it before anything sees it.

### 3.2 `Omen/alphabet.txt`

Written only under `--ruleset-format pcfg-cracker`, so it is written the way that reader writes it: one entry per line. Its `_save_alphabet ()` does `for item in alphabet: write(item + newline)` and its `_load_alphabet ()` appends one entry per line back.

It is not optional. pcfg_cracker's guesser opens it before the rest of the escape and stops if it is missing:

```
Could not open the config file for the ruleset specified
Filename: .../Omen/alphabet.txt
Error reading the OMEN ruleset
FileNotFoundError ... input_file_io.py line 147, in _load_alphabet
Exiting
```

The entries are bytes, where pcfg_cracker's are codepoints, because this is a byte model throughout - the level files hold byte n-grams and `Omen/config.txt` says `latin-1` whenever any of them is above 0x7f. Each side's alphabet matches its own level files.

Cpcfg demands this file too, but one entry per line is not its convention: it takes `fgets` of the first line as the whole alphabet and indexes it by byte, which is what its own trainer writes. So the compat shape gives it a one-character alphabet, and that is what `--ruleset-format cpcfg` exists for - the same entries on one line:

```
Filename: .../Omen/alphabet.txt
compat:  one entry per line, 0xc3\n c\n f\n t\n 0\n 1\n ...
cpcfg:   0xc3 c f t 0 1 a e i p r ... \n
```

Which mode notices is worth separating, because only one of them says so. `-A` refuses the run outright: `pcfg: AHF requires OMEN training data in grammar`. `-P` returns 0 and prints its candidates either way, and only stderr carries `pcfg: sample: no OMEN data, alpha fallback disabled` - so on a default-format ruleset its escape is off and the exit code does not mention it. `-G` never opens `Omen/` at all and is unaffected by any of this.

## 4. The OMEN escape

`Grammar/grammar.txt` carries a line `M` whose probability is the share of the guessing that goes to the Markov model rather than to the structures. `-c/--coverage` sets it: `-c 0.6` gives the grammar 60 per cent and the escape 40, `-c 0` is the escape alone, `-c 1` turns it off.

The escape is an OMEN model: an n-gram Markov chain over a reduced alphabet, where every transition, every initial prefix and every length carries a *level* rather than a probability, and a candidate's level is the sum of the levels along it. A reader enumerates level 0 first, then level 1, and so on.

### 4.1 The three parameters

| flag | range | default | what it sets |
|---|---|---|---|
| `-n, --omen-ngram` | 2 to 8 | 4 | how many characters of context a transition sees |
| `-a, --omen-alphabet` | 2 to 255 | 100 | how many of the corpus's bytes the model can spell |
| `--omen-level-max` | 1 to 81 | chosen per ruleset | the deepest total level written |

The alphabet is the n most frequent bytes of the corpus. A password holding a byte outside it cannot be generated at all, so the alphabet sets a ceiling on what the escape can ever reach.

How much of the held-out set each width can spell, with the alphabet chosen from the training split - once counting each distinct password once, and once weighting it by how often rockyou holds it:

| alphabet | distinct | weighted | deepest n-gram that still fits the index |
|---|---|---|---|
| 27 | 46.48% | 52.27% | 6 |
| 32 | 73.19% | 80.61% | 5 |
| 48 | 88.00% | 92.96% | 5 |
| 64 | 96.57% | 98.13% | 5 |
| 80 | 99.27% | 99.64% | 4 |
| 100 | 99.90% | 99.96% | 4 |
| 128 | 99.96% | 99.98% | 4 |
| 214 | 100.00% | 100.00% | 4 |

The n-gram and the alphabet are not independent. The context index is dense - one slot per possible prefix of `ngram - 1` symbols - so it holds `alphabet^(ngram-1)` entries, and `OMEN_MAX_INDEX` caps that at 16.777.216. The alphabet is what gives way: at an n-gram of 5 it is cut to 64, at 6 to 27, at 7 to 15, at 8 to 10. An n-gram of 4 or less fits any alphabet.

### 4.2 Which of the two to spend on

What the figures in this section and the next were measured against, because a number without that is a number about nothing:

| | |
|---|---|
| hpcfg | v2.0 |
| hashcat | `52592a432` plus PR 4862, and the four decisive cells re-run on `e6a7f642c` (v7.1.2-676) after that PR was merged, with identical counts |
| machine | Apple M4 Pro, Mac16,8, macOS 15.7.9, Apple clang 17.0.0, one GPU |
| corpus | `rockyou-withcount.txt`, 14.344.390 distinct passwords, 32.603.048 occurrences, 214 distinct bytes, of which the training split holds 211 |
| runs | one per cell, autotune pinned, never two at a time |

The split is by `md5(password) % 10` rather than by position, so the two halves carry the same distribution of counts: rockyou is sorted by count, and cutting it anywhere hands the common passwords to one side and the rare ones to the other. 12.888.098 lines train, 1.456.292 are held out, and 20.000 of those, sampled at a constant stride over the count-sorted list, are the md5 hashes every run is asked to crack.

Every ruleset was trained with `-c 0` so that all the guessing is the escape, and every run was `hashcat -m 0 -a 4 -d 1 --potfile-disable --force -n 711 -u 1 -T 64 --limit <budget>`, each reporting the whole budget consumed and nothing rejected. The level cap was held at 20 everywhere, so no model ran out of candidates inside the budget - which is the one way to make this comparison say the wrong thing, and section 4.3 shows what it costs.

Cracked out of 20.000:

| budget | n3 a209 | n4 a64 | n4 a100 | n5 a32 | n5 a40 | n5 a64 |
|---|---|---|---|---|---|---|
| 1e6 | 434 | 469 | 475 | 640 | 655 | 672 |
| 1e7 | 1631 | 1940 | 1959 | 2377 | 2458 | 2496 |
| 1e8 | 3811 | 4775 | 4787 | 4952 | 5240 | 5382 |
| 1e9 | 6801 | 8129 | 8155 | 7494 | 8125 | 8626 |
| tables in hashcat | 0.11 GB | 1.72 GB | 2.95 GB | 6.75 GB | 9.51 GB | 18.46 GB |

At a fixed n-gram of 4, widening the alphabet from 64 to 100 buys 1.0 per cent more cracks at 1e7 and costs 71 per cent more memory. From 100 to 209 it buys 0.15 per cent. At a fixed alphabet of 64, going from an n-gram of 4 to 5 buys 28.7 per cent.

So the depth is worth roughly thirty times the width, and when the index cannot hold both it is the alphabet that should give way - which is what the trainer does. Depth past 5 does not pay: an n-gram of 6 is held to 27 symbols, and at 1e6 it cracks 579 against the 672 of an n-gram of 5 over 64 and the 640 of one over 32.

The margin narrows as the budget grows - 41, 27, 12 and 6 per cent at 1e6, 1e7, 1e8 and 1e9 - because a deeper model reaches fewer of the held-out passwords at all. The ceiling each model can ever reach, and where the rest is lost:

| config | length | outside alphabet | n-gram never seen | reachable | weighted |
|---|---|---|---|---|---|
| n2 a209 | 0.01% | 0.00% | 0.01% | 99.97% | 99.98% |
| n3 a209 | 0.01% | 0.00% | 0.59% | 99.39% | 99.73% |
| n4 a64 | 0.03% | 3.43% | 4.12% | 92.42% | 96.23% |
| n4 a100 | 0.03% | 0.09% | 5.50% | 94.38% | 97.44% |
| n5 a64 | 0.16% | 3.43% | 19.16% | 77.26% | 89.06% |
| n6 a27 | 1.96% | 52.58% | 14.74% | 30.73% | 40.78% |

"Never seen" is sparsity, not a cap: the deeper the context, the more held-out n-grams the corpus never showed, and there is no row to walk for one that was not. It is inherent to the format - a row would have to exist for every unseen n-gram, and there are `alphabet^ngram` of them.

A lower ceiling does not mean worse guessing. At 1e7 the n-gram 5 model reaches 77 per cent of the set and still cracks 27 per cent more than the n-gram 4 one, because it orders the common passwords better and gives up the tail.

**The default is an n-gram of 4 over 100 symbols** because the deeper model costs six to seven times the memory on the reader's side and that cost scales with the corpus, which makes it a choice to take on purpose rather than a default to inherit. The figure hpcfg prints at the end of training is what lets you take it.

### 4.3 The level cap, and why it is not a quality knob

`--omen-level-max` truncates the ladder: a candidate whose total level is past the cap is never generated. Cutting low is not a saving, it is a model that runs out. For an n-gram of 4 over 100 symbols on rockyou:

| cap | candidates reachable | tables in hashcat |
|---|---|---|
| 10 | 191.958.625 | 1.54 GB |
| 12 | 1.278.749.591 | 1.82 GB |
| 14 | 18.824.409.853 | 2.10 GB |
| 16 | 11.814.592.673.881 | 2.38 GB |
| 18 | 9.463.915.976.749.737 | 2.66 GB |
| 20 | 2.972.380.472.175.606.025 | 2.95 GB |

The candidate counts are hashcat's own: it prints the total for the cap it was given, and the walk that produces them was checked against it level by level.

The memory grows linearly with the cap and the candidates grow exponentially, so the cap is not a lever on quality: within the range where anything is reachable at all, the cracks are identical. Measured at caps 10, 18, 20, 30, 40 and 81, the same corpus cracked the same count at every budget the model did not exhaust. The one way to get it wrong is to cut so low that the model exhausts itself: at cap 10 an n-gram of 5 over 64 symbols has 54.490.143 candidates in total, and a hundred-million-guess budget runs it dry at 54 million - which is the only comparison that model loses.

Left alone, the cap is chosen per ruleset: the first level whose ladder reaches 1e15 guesses. On rockyou that is level 18 at an n-gram of 4 over 100 symbols, 19 at an n-gram of 3 over 209, and 19 at an n-gram of 5 over 64. A corpus whose ladder never reaches that target gets the deepest level it has, which is what a small corpus does.

**What choosing it costs.** The ladder is a dynamic program over every level the walk is sized for, and the walk is sized at 25 before the cut is known. On rockyou it then cuts at 18, which is where 1.0 cut by decree, with the same 7.45e+15 guesses: seven of those planes are walked and thrown away. Measured against 1.0 built from its own commit and run alternately on one machine, weighted rockyou, three runs each:

| | |
|---|---|
| 1.0, its fixed cap of 18 | 9.62s |
| 2.0, the cap it chooses | 11.43s |
| 2.0, held to `--omen-level-max 18` | 10.27s |

`perf` puts the difference where the walk is: `omen_ks_worker` goes from 4.6 to 15.6 per cent of the run, and the whole run executes 28 per cent more instructions. The third row is the part the walk owns, 1.16s of the 1.81s. The rest is the tokenizer that 2.0 made richer, 36 keyboard layouts where there were 5 and 1438 top level domains where there were 68.

On a large corpus the walk is a much smaller share of the run, because there the time goes to reading the corpus and counting it: on hashmob's 29.24 GiB, 1.0 and 2.0 run beside each other take 17m 57s and 18m 54s, 5.3 per cent apart, and 2.0 holds a gigabyte less while doing it. The walk is sized for the cut a large corpus needs, not the one a small corpus needs, and lowering it would make a large corpus walk twice: there the ladder reaches the target at 21.

### 4.4 What hashcat holds for it

hashcat's PCFG feed walks the escape with a trellis of one `u64` per length, per level and per context:

```
bytes = (kmax + 1) * (bmax + 1) * contexts * 8
```

`kmax` is the longest length in `Omen/LN.level`, capped at `PCFG_OMEN_MAXK` (56). `bmax` is the deepest level in `Omen/pcfg_omen_prob.txt`, capped at 81 by the array the feed sizes as `PCFG_OMEN_MAXLVL * 8 + 2`. `contexts` is what hpcfg prints as "OMEN contexts": the distinct prefixes of `ngram - 1` symbols the corpus actually showed, which is far fewer than the index holds.

hpcfg computes that figure at the end of training and prints it:

```
hpcfg: OMEN cut at level 18, 9.46e+15 guesses, 2.66 GB of tables in hashcat
```

hashcat prints its own at load, as `N MiB of tables`, and the two agree: 2728 MiB against 2.66 GB for an n-gram of 4 over 100 symbols, and 18006 MiB against 17.58 GB for an n-gram of 5 over 64.

This is the figure to look at before choosing a deeper n-gram. `OMEN_MAX_INDEX` bounds the trainer's own index and protects nothing downstream: an n-gram of 5 over 64 symbols fits it exactly, at 64^4 = 16.777.216, and asks hashcat for 72 GB at the full cap.

Three further limits hashcat applies while reading, which hpcfg writes inside:

- every CP, IP and LN level is clamped at 10, so none is dropped on the way in;
- a length past `PCFG_OMEN_MAXK + ngram - 1` is not walked, which is 59 at an n-gram of 4;
- a level with no positive probability in `pcfg_omen_prob.txt` is not enumerated at all.

## 5. Memory

`-M/--memory-max` is a ceiling on everything that grows with the corpus: the terminal store, the counting tables, the OMEN contexts, and the two transient layers the keyspace walk needs. Without it, a figure read off free memory decides when the counters spill.

It bounds memory, never the model. When the counters reach it, terminals and contexts are refused and the run says how many:

```
hpcfg: the memory ceiling refused 6.754 occurrences of terminals and 16.307 OMEN contexts;
what was counted is less than the corpus holds. Raise --memory-max for all of it
```

When the keyspace walk does not fit, the run stops rather than writing a shallower escape:

```
hpcfg: the OMEN keyspace walk needs 0.03 GB on top of what is counted and --memory-max does
not hold it. Raise it, or lower --omen-ngram
```

The walk itself needs `2 * contexts * levels * 8` bytes. It runs at 25 levels and is repeated deeper only when the ladder did not reach the target, which is the case a small corpus makes - and a small corpus is where a level costs least. So the deep walk is only ever asked for where it is cheap.

`-A/--admission-min` is the other bound: a terminal earns a slot only once it has been seen n times, counted through a counting Bloom filter so that the ones below the threshold cost four bits instead of an entry. The count a terminal is admitted with is what the filter counted, which is a floor: the cells are nibbles, so anything past fifteen is pinned there, and a rare terminal that collides into saturated cells starts higher than it should. Fifteen is also where the option stops - a threshold the cell cannot hold would never be met, so a larger one is refused rather than quietly read as fifteen.

Both bounds make training non-reproducible, which matters for merging - see the next section.

### 5.1 Two thresholds that read alike

`-A/--admission-min` and `-f/--terminal-count-min` are both "seen n times", and they are not the same knob. The difference is not what they keep, it is when they decide and what the decision costs.

Over a corpus holding `rarissima` 3 times, `rara` 12, `media` 40, `comune` 200 and `frequente` 900:

| | terminals kept | `totals.txt` |
|---|---|---|
| `-A 1` | all five | `A4 12  A5 40  A6 200  A9 903` |
| `-A 2` | all five | `A4 12  A5 40  A6 200  A9 903` |
| `-A 15` | media, comune, frequente | `A5 40  A6 200  A9 900` |
| `-f 15` | media, comune, frequente | `A5 40  A6 200  A9 900` |

The last two rulesets are identical, file for file. What separates the options is the run that produced them.

**`-f` counts everything and then drops.** Every distinct terminal holds an entry for the whole of the training, including the ones seen once, and the rare ones are dropped when the lists are written. The count behind each surviving terminal is exact, and the threshold has no ceiling: `-f 300` is as good as `-f 3`. On a corpus with tens of millions of distinct terminals, that is tens of millions of entries held in order to be thrown away at the end.

**`-A` drops while counting.** A terminal under the threshold never takes an entry at all. Its occurrences live in the filter, which costs a fixed 64 MiB rather than a slot per key. That is the difference between a training that finishes and one that swaps. What it costs back is exactness: the filter's cells are shared, so two unrelated keys can raise the same counters, and a terminal can be admitted earlier than it earned and credited with occurrences that were not its own.

So `-A` is chosen against the size of the corpus, not against the quality of the ruleset, and `-f` is the one that decides what deserves to be in it. They compose: `-A` to reach the end of a corpus that would not otherwise fit, `-f` to say what the result should hold.

## 6. Determinism and merging

The same corpus trains to the same ruleset, byte for byte, at any thread count. Two things make that true: the multiword set is complete before any password is parsed against it, and the terminal store is a flat table rather than a trie. Every counter that can reach its type's ceiling saturates rather than wrapping, on every path - a worker's own counters, the sum across workers, and the shared totals, which need an atomic compare-and-exchange rather than an add followed by a clamp.

Determinism is what lets `--rulesets-merge` reproduce a ruleset from its parts. A corpus too large for one run is trained in pieces that share the word set and the byte frequencies, then folded:

```sh
./hpcfg -t all.txt --mw-save words.txt --omen-alphabet-save bytes.txt

./hpcfg -t part1.txt -g rules.1 -m words.txt --omen-alphabet-file bytes.txt
./hpcfg -t part2.txt -g rules.2 -m words.txt --omen-alphabet-file bytes.txt

./hpcfg --rulesets-merge rules.1 --rulesets-merge rules.2 -g rules.all -t all.txt
```

The merge takes `-t` because the escape's level distribution is the one thing the rulesets cannot carry between them.

The result is identical to training on the union in every file but `config.ini`, which carries a fresh uuid and the names this run was given. Two conditions:

**The counters must not have been bounded.** A run that reached its `-M` budget, or that admitted through `--admission-min` with a filter small enough to collide, keeps whichever terminals its threads reached first, and two such runs of one input need not agree.

**The escape must divide evenly.** It takes `floor(passwords * (1 - coverage) / coverage)` slots, so two halves round down twice where the whole rounds once. A corpus that does not divide leaves the merge one count short, which moves every probability in `Grammar/grammar.txt` by about 1e-5 and one figure in `totals.txt` by one. No terminal list changes.

## 7. The generated tables

Three tables under `src/` are generated and committed, so building needs neither Go nor Python.

**`src/pcfg_unicode_tables.c`** decides what counts as a letter, a digit and an uppercase one. It is generated from Go's own tables, which are what pcfg-go asks through `unicode.IsLetter`, so the two agree by construction at the version the tables were generated at:

```sh
cd tools && go run gen_unicode_tables.go > ../src/pcfg_unicode_tables.c
```

The file names the Unicode version it carries. Go's tables move with its releases, so regenerating against a newer toolchain reclassifies codepoints and changes what the trainer counts: 15.0.0 to 17.0.0 moved 9.658 of them, none below U+0500 and sixteen inside the BMP. It is a decision, not a refresh.

**`src/pcfg_keyboard_tables.c`** holds the layouts the walk detector knows, read out of xkeyboard-config's own symbol files rather than typed in:

```sh
python3 tools/gen_keyboards.py /usr/share/X11/xkb/symbols /usr/include/X11/keysymdef.h > src/pcfg_keyboard_tables.c
```

It carries 36 layouts and 324 distinct keys. The consumer reads that key count back and complains if what it decodes does not match, because the table is C string literals with escapes in them and a change to how the generator splits those would shorten a row there and nowhere else. The live layout set is a `uint64_t` mask, so a table past 64 layouts is truncated - and says so.

**`src/pcfg_tld_table.c`** holds IANA's top level domains, which is what tells a website from a word with a dot in it:

```sh
python3 tools/gen_tlds.py tlds-alpha-by-domain.txt > src/pcfg_tld_table.c
```

The workflow regenerates the Unicode and keyboard tables and diffs them against what is committed, so a hand edit to either fails the build. Go is pinned by version. xkb-data is not, because pinning to a version that later leaves the archive fails every build for a different reason - so the version installed is printed into the log, and the day the runner image moves, the diff fails on a commit that changed nothing and the message says what to do.

IANA's list cannot be pinned at all, because it moves when a domain is delegated or retired rather than when this repository changes. What is checked there instead is that the committed table is the shape the lookup needs - sorted, unique, and counted by its own constants, since a table out of order is one whose binary search misses entries in silence:

```sh
python3 tools/check_tld_table.py src/pcfg_tld_table.c
```

A separate step reports when IANA has moved without failing the build, so the table is refreshed on purpose rather than discovered by someone whose `.quest` address went unrecognised.

## 8. The tests

`tests/hpcfg_test.py` needs Python and nothing else, builds every corpus it uses, and runs the same on Windows.

```sh
python tests/hpcfg_test.py                 # 101 tests, five of them skipped
python tests/hpcfg_test.py --list          # what each one checks
python tests/hpcfg_test.py -s omen -v      # one section, naming every test
python tests/hpcfg_test.py -k merge        # only tests whose name contains this
```

Five of them ask another implementation to open a ruleset hpcfg wrote, and are skipped until it is given. They are the ones worth running before a release, because they are the only ones that check hpcfg against something other than itself:

```sh
python tests/hpcfg_test.py \
  --hashcat /path/to/hashcat \
  --pcfg-cracker /path/to/pcfg_cracker/pcfg_guesser.py \
  --pcfg-go /path/to/pcfg_guesser \
  --cpcfg /path/to/Cpcfg/pcfg
```

`--hpcfg <path>` tests a binary other than `./hpcfg`, and `--keep` leaves the scratch directory behind and says where it is.

The suite writes its scratch under `TMPDIR`, and on macOS that defaults to the per-user temp directory every tool shares. Anything that empties it - a GPU cache cleaner, `tools/test_edge.sh` in a hashcat clone, which calls `find $temp_dir -mindepth 1 -exec rm -rf {} +` - takes the running suite's rulesets with it, and the failure that follows names hpcfg rather than the sweep. Point `TMPDIR` at a directory of your own before a long run. The suite notices its own root disappearing and says so rather than reporting what comes next.

`--full` adds a pass under the sanitizers. It builds hpcfg three times, with `-fsanitize=address`, `-fsanitize=thread` and `-fsanitize=undefined`, and runs the whole suite against each, which takes about ten minutes:

```sh
python tests/hpcfg_test.py --full
```

```
- [ sanitizers ]
  ok   address      96 passed, 0 failed, 5 skipped
  ok   thread       96 passed, 0 failed, 5 skipped
  ok   undefined    96 passed, 0 failed, 5 skipped
```

The five are the reader tests: `--full` does not pass the other implementations down to the runs it starts.

A sanitizer this compiler cannot build is reported as skipped, not as a failure. The pass is not in CI on purpose: it needs a compiler per sanitizer and triples the time, and a sanitizer that a toolchain update starts reporting differently would stop a release for a reason that is not the release's.

A sanitizer that builds and then cannot start is the same kind of thing, and it does happen: gcc 13's ThreadSanitizer on Ubuntu 24.04 wants a shadow mapping that kernel 6.8 will not give it, and dies on `FATAL: ThreadSanitizer: unexpected memory mapping` before reaching `main`. Every test fails identically, and none of it is about the code. The pass tries the binary once before running anything against it, and skips a sanitizer that cannot start with that as the reason. Building with clang is the other way out: its thread runtime starts on the same kernel.

Every run checks for their output whatever binary it was given, so `--hpcfg` pointed at a build of your own under a sanitizer is checked the same way. That check is what catches UndefinedBehaviorSanitizer, which reports and then exits 0: without it the suite would pass on a run that found undefined behaviour in every test.

A test that guards a defect is written so that it fails against the code that had it. Several here were added after a defect shipped past a test whose name already claimed to cover it: the one asserting that a TLD is the whole label used only labels that were TLDs in full, so it passed either way.

## 9. What a run refuses

Three things are refused before any work starts, because each of them used to be carried out in silence and the caller had no way to tell the difference from a run that had done what they asked.

**An option the chosen mode never reads.** A run does one of three things - train a ruleset, read one back with `--ruleset-info`, or fold several together with `--rulesets-merge` - and most options only reach one of them. `--ruleset-info` and `--rulesets-merge` return before the training options are ever looked at, so all of them were parsed, range checked and then dropped: 33 of them, `--comments` and `--encoding` on a merge among them, which write a `config.ini` the merge fills with nothing. Each option now says where it is read, and a run names the first one that would reach nothing:

```
hpcfg: --omen-ngram has no effect with --rulesets-merge, which folds rulesets that were
trained already
```

**An option whose switch is missing, or contradicted.** `--sep` is looked for only between a count and a password, so without `--weighted` it changed nothing. `--mw-file` and the rest of the multiword knobs describe a pass that `--multiword-disable` has already turned off, and `--mw-file` used to say so and carry on, which left the caller a ruleset trained without the dictionary they had passed:

```
hpcfg: --sep needs --weighted, there is no count to separate without it
hpcfg: --mw-file and --multiword-disable ask for opposite things: the splitting pass does
not run, so --mw-file reaches nothing
```

**An output path that already exists.** A run adds files to the directory `--ruleset-save` names. It never clears it, because `hp_mkdir ()` takes `EEXIST` for success. Training twice into the same directory therefore left the first run's lists beside the second's. Nothing loaded them - hashcat opens the lists the grammar names, pcfg_cracker and pcfg-go the ones `config.ini` names, and `--ruleset-info` reads the grammar - so the ruleset stayed correct and the mistake stayed invisible. Cpcfg's `-i` is the one reader that counts the directory instead, and on such a pair it reported 110 entries for a ruleset holding 5. A ruleset is something a run produced, so the next run is not allowed to walk over it:

```
hpcfg: --ruleset-save "rules/rockyou" exists already, and a run adds files to the directory
it is given rather than replacing what is there, so what an earlier run wrote would be left
inside this one. Name a path that does not exist, or move that one out of the way
```

There is no flag to force any of the three. Moving a ruleset out of the way is one command, and a run that did not mean to overwrite gets its mistake back rather than a ruleset that is half of one corpus and half of another.

A fourth is refused at the end rather than at the start, because only the writing knows it.

**A ruleset that would carry no grammar.** The writer skips a directory whose list came out empty, which is what `Years` or `Context` should do and never what `Grammar` should: `Grammar/grammar.txt` is the first file every reader opens. The list empties when the filters take every terminal a structure names, since a structure that names nothing is dropped with them - `-f 100000` on a small corpus does it, and so does a corpus of one password. The run used to exit 0 on a directory holding `Omen/`, `Prince/`, `config.ini` and `totals.txt`, with `config.ini` declaring `filenames = ["grammar.txt"]`, and every reader then failed on the file that had never been written:

```
hpcfg: no base structure survived, so "rules/small" would carry no grammar and no reader
could open it, and what had been written was removed. --terminal-count-min and
--admission-min drop the terminals a structure names, and a structure that names none is
dropped with them
```

What it had begun to write is removed, so the next attempt is not refused for a directory that exists. The check is a `stat` of the file on disk rather than a look at the counters, which also catches the case where the directory was taken away while the run was writing into it.
