/**
 * Author......: Gabriele "matrix" Gristina
 * License.....: MIT
 *
 * Hpcfg, a high-performance PCFG trainer.
 */

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pcfg_platform.h"
#include "pcfg_common.h"
#include "pcfg_ruleset.h"
#include "pcfg_ruleset_inspect.h"
#include "pcfg_trainer.h"
#include "pcfg_trainer_omen.h"

/* An option that has no short form takes a value above any character, the way hashcat's
 * IDX_ enum does, so the table and the switch cannot be read as promising a -x that the
 * option string does not carry. A short option is its own character, and that character is
 * in the string passed to getopt_long () below. */

enum
{
  HP_OPT_TRAIN = 't',
  HP_OPT_RULESET_SAVE = 'g',
  HP_OPT_RULESET_INFO = 'i',
  HP_OPT_RULESET_DIFF = 0xff00,
  HP_OPT_RULESET_FORMAT = 0xff01,
  HP_OPT_RULESETS_MERGE = 0xff02,
  HP_OPT_RULESETS_MERGE_WEIGHTS = 0xff03,

  HP_OPT_WEIGHTED = 'w',
  HP_OPT_SEP = 's',
  HP_OPT_COUNT_MIN = 0xff04,
  HP_OPT_ADMISSION_MIN = 'A',
  HP_OPT_DF_DISABLE = 'J',
  HP_OPT_SENSITIVE_ENABLE = 'S',
  HP_OPT_MULTIWORD_DISABLE = 0xff05,
  HP_OPT_MW_FILE = 'm',
  HP_OPT_MW_SAVE = 0xff06,
  HP_OPT_MW_THRESHOLD = 0xff07,
  HP_OPT_MW_LEN_MIN = 0xff08,
  HP_OPT_MW_LEN_MAX = 0xff09,

  HP_OPT_TERMINAL_COUNT_MIN = 'f',

  HP_OPT_OMEN_NGRAM = 'n',
  HP_OPT_OMEN_ALPHABET = 'a',
  HP_OPT_OMEN_ALPHABET_SAVE = 0xff0a,
  HP_OPT_OMEN_ALPHABET_FILE = 0xff0b,
  HP_OPT_OMEN_LEVEL_MAX = 0xff0c,

  HP_OPT_COVERAGE = 'c',
  HP_OPT_MEMORY_MAX = 'M',
  HP_OPT_THREADS = 'T',
  HP_OPT_COMMENTS = 'C',
  HP_OPT_ENCODING = 'e',
  HP_OPT_VERBOSE = 'v',
  HP_OPT_VERSION = 0xff0d,
  HP_OPT_HELP = 'h',
};

static const struct option hp_long[] = {
  { "train",                  required_argument, NULL, HP_OPT_TRAIN                  },
  { "ruleset-save",           required_argument, NULL, HP_OPT_RULESET_SAVE           },
  { "ruleset-info",           required_argument, NULL, HP_OPT_RULESET_INFO           },
  { "ruleset-diff",           required_argument, NULL, HP_OPT_RULESET_DIFF           },
  { "ruleset-format",         required_argument, NULL, HP_OPT_RULESET_FORMAT         },
  { "rulesets-merge",         required_argument, NULL, HP_OPT_RULESETS_MERGE         },
  { "rulesets-merge-weights", required_argument, NULL, HP_OPT_RULESETS_MERGE_WEIGHTS },

  { "weighted",               no_argument,       NULL, HP_OPT_WEIGHTED               },
  { "sep",                    required_argument, NULL, HP_OPT_SEP                    },
  { "count-min",              required_argument, NULL, HP_OPT_COUNT_MIN              },
  { "admission-min",          required_argument, NULL, HP_OPT_ADMISSION_MIN          },
  { "df-disable",             no_argument,       NULL, HP_OPT_DF_DISABLE             },
  { "sensitive-enable",       no_argument,       NULL, HP_OPT_SENSITIVE_ENABLE       },
  { "multiword-disable",      no_argument,       NULL, HP_OPT_MULTIWORD_DISABLE      },
  { "mw-file",                required_argument, NULL, HP_OPT_MW_FILE                },
  { "mw-save",                required_argument, NULL, HP_OPT_MW_SAVE                },
  { "mw-threshold",           required_argument, NULL, HP_OPT_MW_THRESHOLD           },
  { "mw-len-min",             required_argument, NULL, HP_OPT_MW_LEN_MIN             },
  { "mw-len-max",             required_argument, NULL, HP_OPT_MW_LEN_MAX             },

  { "terminal-count-min",     required_argument, NULL, HP_OPT_TERMINAL_COUNT_MIN     },

  { "omen-ngram",             required_argument, NULL, HP_OPT_OMEN_NGRAM             },
  { "omen-alphabet",          required_argument, NULL, HP_OPT_OMEN_ALPHABET          },
  { "omen-alphabet-save",     required_argument, NULL, HP_OPT_OMEN_ALPHABET_SAVE     },
  { "omen-alphabet-file",     required_argument, NULL, HP_OPT_OMEN_ALPHABET_FILE     },
  { "omen-level-max",         required_argument, NULL, HP_OPT_OMEN_LEVEL_MAX         },

  { "coverage",               required_argument, NULL, HP_OPT_COVERAGE               },
  { "memory-max",             required_argument, NULL, HP_OPT_MEMORY_MAX             },
  { "threads",                required_argument, NULL, HP_OPT_THREADS                },
  { "comments",               required_argument, NULL, HP_OPT_COMMENTS               },
  { "encoding",               required_argument, NULL, HP_OPT_ENCODING               },
  { "verbose",                no_argument,       NULL, HP_OPT_VERBOSE                },
  { "version",                no_argument,       NULL, HP_OPT_VERSION                },
  { "help",                   no_argument,       NULL, HP_OPT_HELP                   },

  { NULL,                     0,                 NULL, 0                             }
};

static void usage (FILE *out)
{
  fprintf (out,
           "hpcfg " HP_VERSION " - High-Performance PCFG trainer\n"
           "\n"
           "Usage: hpcfg --train <wordlist> --ruleset-save <dir> [options]...\n"
           "\n"
           "- [ Training ] -\n"
           "\n"
           " Options Short / Long           | Type | Description                                          | Example\n"
           "================================+======+======================================================+==============================\n"
           " -t, --train                    | File | Wordlist to train on, or - for stdin                 | -t rockyou.txt\n"
           " -w, --weighted                 |      | Every line is <count><sep><password>                 |\n"
           " -s, --sep                      | Char | Bytes between the count and the password (default :) | --sep=\" \"\n"
           "     --count-min                | Num  | With --weighted, skip a line counted below X         | --count-min=5\n"
           " -A, --admission-min            | Num  | A terminal earns a slot once seen X times, 1 to 15   | -A 3\n"
           " -J, --df-disable               |      | Keep the lines the filters take for hashes and keys  |\n"
           " -S, --sensitive-enable         |      | Also write the addresses and the URLs themselves     |\n"
           "\n"
           "- [ Multiword ] -\n"
           "\n"
           " Options Short / Long           | Type | Description                                          | Example\n"
           "================================+======+======================================================+==============================\n"
           " -m, --mw-file                  | File | Words to know before the corpus is read              | -m words.txt\n"
           "     --mw-save                  | File | Write the words this run found, for a split run      | --mw-save=words.txt\n"
           "     --mw-threshold             | Num  | Times a word must be seen to split a run on it (5)   | --mw-threshold=5\n"
           "     --mw-len-min               | Num  | Shortest run the splitting applies to (4)            | --mw-len-min=4\n"
           "     --mw-len-max               | Num  | Longest run the splitting applies to (21)            | --mw-len-max=21\n"
           "     --multiword-disable        |      | Do not split compound runs at all                    |\n"
           "\n"
           "- [ Model ] -\n"
           "\n"
           " Options Short / Long           | Type | Description                                          | Example\n"
           "================================+======+======================================================+==============================\n"
           " -c, --coverage                 | Num  | Share of the guessing the grammar takes (0.6)        | -c 0.6\n"
           " -f, --terminal-count-min       | Num  | Drop terminals seen fewer than X times               | -f 5\n"
           " -n, --omen-ngram               | Num  | OMEN n-gram size, 2 to 8 (default 4)                 | -n 4\n"
           " -a, --omen-alphabet            | Num  | OMEN alphabet size, 2 to 255 (default 100)           | -a 100\n"
           "     --omen-alphabet-save       | File | The byte frequencies the alphabet is chosen from     | --omen-alphabet-save=a.txt\n"
           "     --omen-alphabet-file       | File | Use those frequencies rather than this corpus own    | --omen-alphabet-file=a.txt\n"
           "     --omen-level-max           | Num  | Deepest OMEN keyspace level, 1 to 81 (default: fit)  | --omen-level-max=40\n"
           "\n"
           "- [ Ruleset ] -\n"
           "\n"
           " Options Short / Long           | Type | Description                                          | Example\n"
           "================================+======+======================================================+==============================\n"
           " -g, --ruleset-save             | Dir  | Where to write it, on a path that does not exist yet | -g rules/rockyou\n"
           "     --ruleset-format           | Str  | Who reads it: hashcat (default), pcfg-cracker, cpcfg | --ruleset-format=pcfg-cracker\n"
           " -i, --ruleset-info             | Dir  | Read one back: what it holds and what is wrong       | -i rules/rockyou\n"
           "     --ruleset-diff             | Dir  | With --ruleset-info, the mass two of them share      | --ruleset-diff=rules/other\n"
           "     --rulesets-merge           | Dir  | Fold it into the one --ruleset-save names            | --rulesets-merge=rules/a\n"
           "     --rulesets-merge-weights   | Str  | The share each merged ruleset takes, not its size    | --rulesets-merge-weights=1:2\n"
           " -C, --comments                 | Str  | A note to carry in config.ini                        | -C \"hibp full\"\n"
           " -e, --encoding                 | Str  | What to tell a reader the values are in              | -e utf-8\n"
           "\n"
           "- [ General ] -\n"
           "\n"
           " Options Short / Long           | Type | Description                                          | Example\n"
           "================================+======+======================================================+==============================\n"
           " -M, --memory-max               | Num  | A ceiling on all that grows with the corpus          | -M 8G\n"
           " -T, --threads                  | Num  | Threads counting (default: the machine cores)        | -T 20\n"
           " -v, --verbose                  |      | Report what each pass costs                          |\n"
           "     --version                  |      | Print version and the ruleset format it writes       |\n"
           " -h, --help                     |      | Print help                                           |\n"
           "\n"
           "- [ Notes ] -\n"
           "\n"
           "The ruleset is the directory hashcat, pcfg_cracker, pcfg-go and Cpcfg all read: the grammar, its terminals, and the OMEN\n"
           "escape that covers what the grammar does not.\n"
           "\n"
           "Without --memory-max, a figure taken from free memory decides only when the counters spill to disk, which loses nothing.\n"
           "Given, it is a ceiling: past it the tables that cannot spill refuse new keys, and the run says what that cost.\n");
}

/* atoi and atof answer 0 for a string that is no number at all. For --coverage
 * that was silent: 0 means "OMEN alone", so a mistyped 0.6 threw the grammar out. */
static bool hp_read_int (const char *s, const char *opt, long long *out)
{
  char *end = NULL;

  errno = 0;

  const long long v = strtoll (s, &end, 10);

  if ((end == s) || (*end != '\0') || (errno == ERANGE))
  {
    fprintf (stderr, "hpcfg: %s %s is not a number\n", opt, s);

    return false;
  }

  *out = v;

  return true;
}

static bool hp_read_dbl (const char *s, const char *opt, double *out)
{
  char *end = NULL;

  errno = 0;

  const double v = strtod (s, &end);

  if ((end == s) || (*end != '\0'))
  {
    fprintf (stderr, "hpcfg: %s %s is not a number\n", opt, s);

    return false;
  }

  /* "nan" parses, and NaN is neither below a bound nor above it, so every range check
   * that follows says yes. "inf" is what a literal too large for a double becomes, and
   * ERANGE is the only way to know. Neither is a number anybody meant to type. */
  if ((v != v) || (v > 1e308) || (v < -1e308) || (errno == ERANGE))
  {
    fprintf (stderr, "hpcfg: %s %s is not a number\n", opt, s);

    return false;
  }

  *out = v;

  return true;
}

/*
 * A run does one of three things: train a ruleset, read one back, or fold several into one.
 * Most options only reach one of them, and an option the chosen one never reads used to be
 * accepted and then quietly dropped - --sep without --weighted changed nothing, and every
 * training option passed beside --ruleset-info was parsed, checked for range, and ignored.
 * The caller had no way to tell that from a run that had honoured it.
 *
 * So each option says where it is read, and a run refuses the ones that would do nothing.
 * The table is the place to correct if an option later starts reaching further. The check
 * below is only as true as this is.
 */

#define HP_USE_TRAIN (1u << 0)
#define HP_USE_INSPECT (1u << 1)
#define HP_USE_MERGE (1u << 2)

typedef struct
{
  int opt;
  const char *name;
  unsigned use;
} hp_use_t;

static const hp_use_t hp_use[] = {
  { HP_OPT_TRAIN,                  "--train",                  HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_RULESET_SAVE,           "--ruleset-save",           HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_RULESET_FORMAT,         "--ruleset-format",         HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_RULESET_INFO,           "--ruleset-info",           HP_USE_INSPECT              },
  { HP_OPT_RULESET_DIFF,           "--ruleset-diff",           HP_USE_INSPECT              },
  { HP_OPT_RULESETS_MERGE,         "--rulesets-merge",         HP_USE_MERGE                },
  { HP_OPT_RULESETS_MERGE_WEIGHTS, "--rulesets-merge-weights", HP_USE_MERGE                },

  /* The corpus is read again by a merge, to count the level distribution exactly. */
  { HP_OPT_WEIGHTED,               "--weighted",               HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_SEP,                    "--sep",                    HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_COUNT_MIN,              "--count-min",              HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_DF_DISABLE,             "--df-disable",             HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_SENSITIVE_ENABLE,       "--sensitive-enable",       HP_USE_TRAIN | HP_USE_MERGE },
  { HP_OPT_TERMINAL_COUNT_MIN,     "--terminal-count-min",     HP_USE_TRAIN | HP_USE_MERGE },

  { HP_OPT_ADMISSION_MIN,          "--admission-min",          HP_USE_TRAIN                },
  { HP_OPT_MULTIWORD_DISABLE,      "--multiword-disable",      HP_USE_TRAIN                },
  { HP_OPT_MW_FILE,                "--mw-file",                HP_USE_TRAIN                },
  { HP_OPT_MW_SAVE,                "--mw-save",                HP_USE_TRAIN                },
  { HP_OPT_MW_THRESHOLD,           "--mw-threshold",           HP_USE_TRAIN                },
  { HP_OPT_MW_LEN_MIN,             "--mw-len-min",             HP_USE_TRAIN                },
  { HP_OPT_MW_LEN_MAX,             "--mw-len-max",             HP_USE_TRAIN                },
  { HP_OPT_OMEN_NGRAM,             "--omen-ngram",             HP_USE_TRAIN                },
  { HP_OPT_OMEN_ALPHABET,          "--omen-alphabet",          HP_USE_TRAIN                },
  { HP_OPT_OMEN_ALPHABET_SAVE,     "--omen-alphabet-save",     HP_USE_TRAIN                },
  { HP_OPT_OMEN_ALPHABET_FILE,     "--omen-alphabet-file",     HP_USE_TRAIN                },
  { HP_OPT_OMEN_LEVEL_MAX,         "--omen-level-max",         HP_USE_TRAIN                },
  { HP_OPT_COVERAGE,               "--coverage",               HP_USE_TRAIN                },
  { HP_OPT_MEMORY_MAX,             "--memory-max",             HP_USE_TRAIN                },
  { HP_OPT_THREADS,                "--threads",                HP_USE_TRAIN                },
  { HP_OPT_COMMENTS,               "--comments",               HP_USE_TRAIN                },
  { HP_OPT_ENCODING,               "--encoding",               HP_USE_TRAIN                },
  { HP_OPT_VERBOSE,                "--verbose",                HP_USE_TRAIN                },

  { 0,                             NULL,                       0                           },
};

/* The option codes are either a character or a value above them, so one array holds both. */
#define HP_SEEN_N 288

static int hp_seen_at (int opt)
{
  return (opt < 0x100) ? opt : (0x100 + (opt - 0xff00));
}

static void hp_seen_mark (bool *seen, int opt)
{
  const int at = hp_seen_at (opt);

  if ((at >= 0) && (at < HP_SEEN_N)) seen[at] = true;
}

static bool hp_was_given (const bool *seen, int opt)
{
  const int at = hp_seen_at (opt);

  return ((at >= 0) && (at < HP_SEEN_N)) ? seen[at] : false;
}

/* Names the first option the chosen mode does not read, and stops. */
static int hp_refuse_unread (const bool *seen, unsigned mode, const char *chosen, const char *does)
{
  for (int i = 0; hp_use[i].name != NULL; i++)
  {
    if (hp_was_given (seen, hp_use[i].opt) == false) continue;
    if ((hp_use[i].use & mode) != 0) continue;

    fprintf (stderr, "hpcfg: %s has no effect with %s, which %s\n", hp_use[i].name, chosen, does);

    return 1;
  }

  return 0;
}

/*
 * A ruleset is something a run produced, and a later run must not be able to walk over it by
 * accident. hp_mkdir () takes EEXIST for success, and the writing that follows only ever adds
 * files, so training into a directory that already holds a ruleset left the earlier run's
 * lists beside the new ones. Nothing loads them - hashcat opens the lists the grammar names,
 * pcfg_cracker and pcfg-go the ones config.ini names, and --ruleset-info reads the grammar -
 * so the ruleset stayed correct and the mistake stayed invisible. Cpcfg's -i is the one reader
 * that counts the directory instead, and it reported 110 entries for a ruleset holding 5.
 *
 * Refusing is the whole fix. A run that meant to replace a ruleset can move the old one away
 * in one command, and a run that did not mean to gets its mistake back instead of a ruleset
 * that is half of one corpus and half of another.
 */
static int hp_outdir_taken (const char *path)
{
  struct stat sb;

  if (path == NULL) return 0;
  if (stat (path, &sb) != 0) return 0;

  /* An empty directory holds nothing to walk over, and refusing it turns an ordinary retry
   * into a puzzle: a run that stops on "no password was counted" has already created the
   * directory, so the caller who fixes the corpus and runs the same command again was told
   * to move out of the way something hpcfg had just made and left empty. What is protected
   * is a ruleset, and an empty directory is not one. */

  if (S_ISDIR (sb.st_mode) == true)
  {
    DIR *dp = opendir (path);

    if (dp != NULL)
    {
      bool empty = true;

      const struct dirent *e;

      while ((e = readdir (dp)) != NULL)
      {
        if ((strcmp (e->d_name, ".") == 0) || (strcmp (e->d_name, "..") == 0)) continue;

        empty = false;
        break;
      }

      closedir (dp);

      if (empty == true) return 0;
    }
  }

  fprintf (stderr, "hpcfg: --ruleset-save \"%s\" exists already, and a run adds files to the "
                   "directory it is given rather than replacing what is there, so what an "
                   "earlier run wrote would be left inside this one. Name a path that does "
                   "not exist, or move that one out of the way\n",
           path);

  return 1;
}

int main (int argc, char **argv)
{
  hp_opts_t o;

  memset (&o, 0, sizeof (o));

  o.sep = ":";
  o.ngram = 4;
  o.alpha = 100;
  o.coverage = 0.6;
  o.format = HP_FMT_HASHCAT;
  o.budget_set = false;

  const char *inspect = NULL;
  const char *diff = NULL;
  const char *wspec = NULL;

  char *merge[64];
  int nmerge = 0;

  int c;

  long long nv = 0;
  double dv = 0.0;

  bool seen[HP_SEEN_N];

  memset (seen, 0, sizeof (seen));

  while ((c = getopt_long (argc, argv, "t:g:i:m:ws:f:n:a:c:C:M:T:e:A:vSJh", hp_long, NULL)) != -1)
  {
    hp_seen_mark (seen, c);

    switch (c)
    {
      case HP_OPT_TRAIN: o.infile = optarg; break;
      case HP_OPT_RULESET_SAVE: o.outdir = optarg; break;
      case HP_OPT_WEIGHTED: o.weighted = true; break;
      case HP_OPT_SEP: o.sep = optarg; break;
      case HP_OPT_TERMINAL_COUNT_MIN:
        if (hp_read_int (optarg, "--terminal-count-min", &nv) == false) return 1;
        o.admit = nv;
        break;
      case HP_OPT_OMEN_NGRAM:
        if (hp_read_int (optarg, "--omen-ngram", &nv) == false) return 1;
        o.ngram = (int) nv;
        if ((o.ngram < OMEN_NGRAM_MIN) || (o.ngram > OMEN_NGRAM_MAX))
        {
          fprintf (stderr, "hpcfg: --omen-ngram %s is outside %d to %d\n", optarg, OMEN_NGRAM_MIN,
                   OMEN_NGRAM_MAX);

          return 1;
        }
        break;
      case HP_OPT_OMEN_ALPHABET:
        if (hp_read_int (optarg, "--omen-alphabet", &nv) == false) return 1;
        if ((nv < OMEN_ALPHA_MIN) || (nv > OMEN_ALPHA_MAX))
        {
          fprintf (stderr, "hpcfg: --omen-alphabet %s is outside %d to %d\n", optarg, OMEN_ALPHA_MIN,
                   OMEN_ALPHA_MAX);

          return 1;
        }
        o.alpha = (int) nv;
        break;
      case HP_OPT_OMEN_LEVEL_MAX:
        if (hp_read_int (optarg, "--omen-level-max", &nv) == false) return 1;
        if ((nv < 1) || (nv > OMEN_KS_MAXLEVEL))
        {
          fprintf (stderr, "hpcfg: --omen-level-max %s is outside 1 to %d\n", optarg,
                   OMEN_KS_MAXLEVEL);

          return 1;
        }
        o.ks_max = (int) nv;
        break;
      case HP_OPT_COVERAGE:
        if (hp_read_dbl (optarg, "--coverage", &dv) == false) return 1;
        if ((dv < 0.0) || (dv > 1.0))
        {
          fprintf (stderr, "hpcfg: --coverage %s is outside 0 to 1\n", optarg);

          return 1;
        }
        o.coverage = dv;
        break;
      case HP_OPT_RULESET_FORMAT:
        if (strcmp (optarg, "hashcat") == 0)
          o.format = HP_FMT_HASHCAT;
        else if (strcmp (optarg, "pcfg-cracker") == 0)
          o.format = HP_FMT_CRACKER;
        else if (strcmp (optarg, "cpcfg") == 0)
          o.format = HP_FMT_CPCFG;
        else
        {
          fprintf (stderr, "hpcfg: --ruleset-format %s is none of \"hashcat\", \"pcfg-cracker\" or \"cpcfg\"\n", optarg);

          return 1;
        }
        break;
      case HP_OPT_MEMORY_MAX:
      {
        char *end = NULL;

        const double v = strtod (optarg, &end);

        /* A size that cannot be read is not a size. It used to fall through as
         * zero, so "-M abc" quietly trained with whatever the machine had. */
        if ((end == optarg) || (v < 0.0))
        {
          fprintf (stderr, "hpcfg: --memory-max %s is not a size; give bytes, or a number with K, M or G\n", optarg);

          return 1;
        }

        double bytes = v;

        if ((*end == 'G') || (*end == 'g'))
          bytes *= 1024.0 * 1024.0 * 1024.0;
        else if ((*end == 'M') || (*end == 'm'))
          bytes *= 1024.0 * 1024.0;
        else if ((*end == 'K') || (*end == 'k'))
          bytes *= 1024.0;
        else if (*end != 0)
        {
          fprintf (stderr, "hpcfg: --memory-max %s ends in \"%s\", which is not K, M or G\n", optarg, end);

          return 1;
        }

        o.budget = (size_t) bytes;
        o.budget_set = true;

        break;
      }
      case HP_OPT_ADMISSION_MIN:
        if (hp_read_int (optarg, "--admission-min", &nv) == false) return 1;
        if ((nv < 1) || (nv > HP_ADMIT_MAX))
        {
          fprintf (stderr, "hpcfg: --admission-min %s is outside 1 to %d\n", optarg, HP_ADMIT_MAX);

          return 1;
        }
        o.seen = (int) nv;
        break;
      case HP_OPT_THREADS:
        if (hp_read_int (optarg, "--threads", &nv) == false) return 1;
        o.threads = (int) nv;
        break;
      case HP_OPT_VERBOSE: o.verbose = true; break;
      case HP_OPT_RULESET_INFO: inspect = optarg; break;
      case HP_OPT_MW_FILE: o.dict = optarg; break;
      case HP_OPT_COMMENTS: o.comments = optarg; break;
      case HP_OPT_MW_SAVE: o.dict_out = optarg; break;
      case HP_OPT_OMEN_ALPHABET_SAVE: o.freq_out = optarg; break;
      case HP_OPT_MW_THRESHOLD:
        if (hp_read_int (optarg, "--mw-threshold", &nv) == false) return 1;
        o.mw_thr = (int) nv;
        break;
      case HP_OPT_MW_LEN_MIN:
        if (hp_read_int (optarg, "--mw-len-min", &nv) == false) return 1;
        if ((nv < 1) || (nv > PCFG_MW_MAXCP))
        {
          fprintf (stderr, "hpcfg: --mw-len-min %s is outside 1 to %d\n", optarg, PCFG_MW_MAXCP);

          return 1;
        }
        o.mw_min = (int) nv;
        break;
      case HP_OPT_MW_LEN_MAX:
        if (hp_read_int (optarg, "--mw-len-max", &nv) == false) return 1;
        if ((nv < 1) || (nv > PCFG_MW_MAXCP))
        {
          fprintf (stderr, "hpcfg: --mw-len-max %s is outside 1 to %d\n", optarg, PCFG_MW_MAXCP);

          return 1;
        }
        o.mw_max = (int) nv;
        break;
      case HP_OPT_MULTIWORD_DISABLE: o.mw_off = true; break;
      case HP_OPT_RULESET_DIFF: diff = optarg; break;
      case HP_OPT_ENCODING: o.encoding = optarg; break;

      case HP_OPT_VERSION:
        /* The layout is the 4.x one whatever the format. Only config.ini differs. */
        printf ("hpcfg %s - High-Performance PCFG trainer\n", HP_VERSION);
        printf ("writes the Weir 4.x ruleset layout; --ruleset-format pcfg-cracker "
                "declares version 4.7 in config.ini\n");
        return 0;
      case HP_OPT_OMEN_ALPHABET_FILE: o.freq_in = optarg; break;
      case HP_OPT_COUNT_MIN:
        if (hp_read_int (optarg, "--count-min", &nv) == false) return 1;
        o.mincount = nv;
        break;
      case HP_OPT_SENSITIVE_ENABLE: o.sensitive = true; break;

      case HP_OPT_RULESETS_MERGE:
        if (nmerge < 64)
          merge[nmerge++] = optarg;
        else
        {
          fprintf (stderr, "hpcfg: at most 64 rulesets can be merged at once\n");

          return 1;
        }
        break;

      case HP_OPT_RULESETS_MERGE_WEIGHTS: wspec = optarg; break;
      case HP_OPT_DF_DISABLE: o.keep_junk = true; break;
      case HP_OPT_HELP: usage (stdout); return 0;
      default: usage (stderr); return 1;
    }
  }

  /* Reading a ruleset back needs no corpus and trains nothing, so it ends here. */
  if (inspect != NULL)
  {
    if (hp_refuse_unread (seen, HP_USE_INSPECT, "--ruleset-info",
                          "reads a ruleset back and trains nothing") != 0) return 1;

    if (diff != NULL) return hp_diff (inspect, diff);

    return hp_inspect (inspect);
  }

  if (diff != NULL)
  {
    fprintf (stderr, "hpcfg: --ruleset-diff says what to compare against; -i says what to compare\n");

    return 1;
  }

  if (nmerge > 0)
  {
    if (hp_outdir_taken (o.outdir) != 0) return 1;

    if (hp_refuse_unread (seen, HP_USE_MERGE, "--rulesets-merge",
                          "folds rulesets that were trained already") != 0) return 1;

    /* The four below are read only where the corpus is, and a merge reads it only to count
     * the level distribution. Without --train they describe a file nobody opens. */
    if (o.infile == NULL)
    {
      static const int corpus_only[] = { HP_OPT_WEIGHTED, HP_OPT_SEP, HP_OPT_COUNT_MIN,
                                         HP_OPT_DF_DISABLE, 0 };

      static const char *corpus_name[] = { "--weighted", "--sep", "--count-min", "--df-disable" };

      for (int i = 0; corpus_only[i] != 0; i++)
      {
        if (hp_was_given (seen, corpus_only[i]) == false) continue;

        fprintf (stderr, "hpcfg: %s says how to read a corpus, and this merge was given none; "
                         "pass --train <corpus> or drop it\n",
                 corpus_name[i]);

        return 1;
      }
    }

    return pcfg_merge (merge, nmerge, wspec, &o);
  }

  if ((o.mw_min > 0) && (o.mw_max > 0) && (o.mw_min > o.mw_max))
  {
    fprintf (stderr, "hpcfg: --mw-len-min %d is above --mw-len-max %d\n", o.mw_min, o.mw_max);

    return 1;
  }

  if (hp_refuse_unread (seen, HP_USE_TRAIN, "--train", "builds a ruleset from a corpus") != 0) return 1;

  /* Without a count there is nothing to compare, so the option would silently do
   * nothing. Say so rather than train something the caller did not ask for. */
  if ((hp_was_given (seen, HP_OPT_COUNT_MIN) == true) && (o.weighted == false))
  {
    fprintf (stderr, "hpcfg: --count-min needs --weighted, there is no count to compare without it\n");

    return 1;
  }

  /* The same for the separator: it is looked for only between a count and a password. */
  if ((hp_was_given (seen, HP_OPT_SEP) == true) && (o.weighted == false))
  {
    fprintf (stderr, "hpcfg: --sep needs --weighted, there is no count to separate without it\n");

    return 1;
  }

  /* Nothing splits compound runs once the splitting is off, so everything that tunes it,
   * names the words, or asks for them back describes a pass that will not run. --mw-file
   * used to say so and carry on, which left the caller a ruleset trained without the
   * dictionary they had passed. */
  if (o.mw_off == true)
  {
    static const int mw_only[] = { HP_OPT_MW_FILE, HP_OPT_MW_SAVE, HP_OPT_MW_THRESHOLD,
                                   HP_OPT_MW_LEN_MIN, HP_OPT_MW_LEN_MAX, 0 };

    static const char *mw_name[] = { "--mw-file", "--mw-save", "--mw-threshold",
                                     "--mw-len-min", "--mw-len-max" };

    for (int i = 0; mw_only[i] != 0; i++)
    {
      if (hp_was_given (seen, mw_only[i]) == false) continue;

      fprintf (stderr, "hpcfg: %s and --multiword-disable ask for opposite things: "
                       "the splitting pass does not run, so %s reaches nothing\n",
               mw_name[i], mw_name[i]);

      return 1;
    }
  }

  if ((nmerge == 0) && ((o.infile == NULL) || ((o.outdir == NULL) && (o.dict_out == NULL) && (o.freq_out == NULL))))
  {
    usage (stderr);
    return 1;
  }

  if (hp_outdir_taken (o.outdir) != 0) return 1;

  return pcfg_train (&o);
}
