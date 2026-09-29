# Changelog

## [2.0] - 2026-09-29

Mostly correctness, with a good deal of behaviour changed along the way, and an option that reaches nothing now refused rather than ignored. A third ruleset format, the keyboard and top level domain tables generated from upstream data rather than written by hand, and every option alias removed.

[2.0]: https://github.com/matrix/hpcfg/compare/v1.0...v2.0

### Added

- `--ruleset-format cpcfg`, a third ruleset format, for Cpcfg.
- Keyboard walks are detected on 36 layouts from xkeyboard-config, not just US.
- Top level domains come from IANA's list, 1438 of them.
- `TERMINAL COST DISTRIBUTION` in `--ruleset-info` and `--ruleset-diff`.
- `MANUAL.md` and `COMPARISONS.md`.
- CI checks the formatting before building, and the generated tables against their generators.

### Changed

- The OMEN level cap is chosen per ruleset instead of fixed at 18. Choosing it walks 25 levels of the keyspace ladder, which against 1.0 measured beside it costs a fifth of the run on rockyou and 5 per cent on a 29 GiB corpus.
- The escape models passwords up to 63 characters, was 24.
- `--omen-level-max` accepts up to 81, was 40.
- An alphabet too wide for the n-gram is cut to fit instead of training no model at all.
- `--memory-max` bounds the keyspace walk too.
- `--admission-min` is limited to 1 to 15.
- `--ruleset-format pcfg-cracker` writes `Omen/alphabet.txt` one entry per line.
- `--ruleset-format pcfg-cracker` drops passwords that are not the declared encoding. The default format keeps them.
- `--ruleset-format pcfg-cracker` keeps `0x85` out of the OMEN alphabet. The default format keeps it in.
- `config.ini` lists the files the run wrote.
- A default format ruleset declares `version = 2.0` in `config.ini`, was `1.0`. The `pcfg-cracker` format still declares `4.7`.
- Sources are formatted for clang-format 18 and later.
- The help table lines up and its last section is `General`.
- An option the chosen mode does not read is refused, not ignored.
- `--sep` and `--count-min` require `--weighted`.
- The `--mw-*` options are refused with `--multiword-disable`.
- `--ruleset-save` refuses a path that already exists, unless it is an empty directory.
- `--admission-min`, `--mw-len-min`, `--mw-len-max` and `--rulesets-merge-weights` refuse a value out of range.
- `--coverage` refuses a value out of range too, where it used to warn and train at 0.6, and refuses `nan` and `inf`, which passed every range check.
- A run that counts no password fails instead of writing an unusable ruleset.
- A run whose filters leave no base structure fails too, and takes back the directory it had begun to write.
- A merge refuses a source whose `config.ini` does not say what it was trained on.

### Removed

- Every option alias. Each option has one spelling now, the one `--help` prints:

  | gone | use | gone | use |
  |---|---|---|---|
  | `--training` | `--train` | `--admit`, `--af-threshold` | `--admission-min` |
  | `--ruleset` | `--ruleset-save` | `--ngram` | `--omen-ngram` |
  | `--inspect` | `--ruleset-info` | `--alphabet` | `--omen-alphabet` |
  | `--diff` | `--ruleset-diff` | `--save-alphabet` | `--omen-alphabet-save` |
  | `--format` | `--ruleset-format` | `--use-alphabet` | `--omen-alphabet-file` |
  | `--merge` | `--rulesets-merge` | `--memory` | `--memory-max` |
  | `--weights` | `--rulesets-merge-weights` | `--keep-junk` | `--df-disable` |
  | `--min` | `--count-min` | `--save-sensitive` | `--sensitive-enable` |
  | `--min-count` | `--terminal-count-min` | `--no-multiword` | `--multiword-disable` |
  | `--multiword` | `--mw-file` | `--save-multiword` | `--mw-save` |
  | `--mw-min-len` | `--mw-len-min` | `--mw-max-len` | `--mw-len-max` |

### Fixed

- A top level domain is matched as a whole label, not as a prefix.
- A URL prefix is matched at its own length, so `https://` and the `www.` forms are recognised.
- An email or URL outranks a keyboard walk inside it.
- A keyboard walk is judged on every layout that holds it, not on the first in the table.
- A keyboard walk through a key that a layout types from two places.
- Greek keyboard walks, which lost the epsilon key.
- A keyboard section is as long as the keys it holds, not the bytes.
- A run of nothing but digits is a digit run, not a keyboard walk.
- Keyboard walks longer than 64 keys.
- An over-long line no longer swallows the password after it.
- Counters saturate instead of wrapping, so the ruleset no longer depends on the thread count.
- `--admission-min` counts occurrences rather than lines, and keeps what the filter held back.
- The level distribution in `pcfg_omen_prob.txt` was inflated.
- `config.ini` no longer names `Context/1.txt` and `Years/1.txt` when the corpus produced neither.
- A base structure no longer names a list `--terminal-count-min` removed.
- A base structure naming a length of forty digits no longer overflows the length `--ruleset-info` parses.
- A file that cannot be read says why, so a missing ruleset is told apart from one that cannot be opened.
- A file the OMEN writer cannot create says so, where twelve of its paths used to fail without a word.
- A training that cannot finish writing takes back what it had written, so the next attempt is not refused for a directory that exists.
- `--ruleset-info` counts the files a reader opens that are not there, where a ruleset without `config.ini`, `totals.txt` or the escape files came back sound.
- A merge that cannot write the escape fails, where it used to read the failure as "nothing to merge", copy the first ruleset's escape over it and exit 0.
- A merge whose corpus cannot be read fails, rather than carrying an escape across and exiting 0.
- The four files the compat format writes empty are checked: the directory that could not be made and the file that did not close were both ignored.
- A thread that finds an OMEN context another thread has just published is ordered against it.
- The progress line reads the counters the workers write, rather than racing them.
- The level counts are summed the way they are counted, saturating, so a corpus that reaches the ceiling no longer overflows the total.
- A list whose counts reach the ceiling of the type no longer comes out at probability 1.
- A corrupt count under `--weighted` no longer poisons the ruleset.
- A terminal holding `0x85` inside a UTF-8 character is kept.
- Overlong UTF-8 forms, surrogates and codepoints past U+10FFFF are refused on the way in.
- Report columns line up when a value is not ASCII.
- Windows wrote probabilities in a format no other platform matches.
- Files past 2 GiB are read correctly on Windows.
- `--mw-len-min` and `--mw-len-max` count characters, not bytes.
- The shortest run offered to the multiword splitter follows the word set, not a fixed eight.
- `$HEX[]` payloads keep their leading and trailing whitespace.
- Combining marks stay inside a letter run.
- The eight cp1252 letters in `0x80`-`0x9F` are letters.
- A latin-1 value is written back as latin-1, not widened.
- `--mw-save` follows the same `0x85` rule as the terminal lists.
- `--omen-ngram 5` trains a model instead of silently training none.
- A training that cannot finish gives back what it is holding, where seventeen of its error paths walked away from the counting table, the base structures, the word set and the OMEN model.
- The two duration columns hold a value that is not a number, or one past a hundred thousand hours, before the cast rather than after it.
- `--full` skips a sanitizer whose runtime cannot start, where gcc 13's ThreadSanitizer on Ubuntu 24.04 died before `main` and was reported as 88 failures of the code.

### Security

- `--rulesets-merge` read far past the end of an array on a crafted list filename in a source ruleset.

## [1.0] - 2026-09-07

First release.

[1.0]: https://github.com/matrix/hpcfg/releases/tag/v1.0
