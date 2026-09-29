/**
 * Author......: Gabriele "matrix" Gristina
 * License.....: MIT
 *
 * The character-level Markov escape.
 */

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pcfg_common.h"
#include "pcfg_platform.h"
#include "pcfg_trainer_omen.h"

#define OMEN_MAX_LEVEL 10
#define OMEN_MIN_LEN 4
#define OMEN_MAX_INDEX (16u << 20) /* pointers; beyond this the ngram is too wide */

/* A guess pays a level per item, so it costs well past the cap on any one of
 * them. Above the ceiling a model generates nothing and says nothing about why:
 * eighteen, where pcfg-go stops, does that to long passwords.
 *
 * The ceiling itself is OMEN_KS_MAXLEVEL, in the header, because main.c range-checks
 * --omen-level-max against it. */

#define OMEN_KS_LEVELS (OMEN_KS_MAXLEVEL + 1)

/* What the walk goes to unless --omen-level-max says otherwise: as deep as hashcat reads,
 * because stopping earlier throws candidates away and buys nothing back.
 *
 * Measured over the whole of rockyou, 14.344.391 lines: a depth of 18, which is where pcfg-go
 * stops, leaves 10.89 per cent of the corpus at a level the escape never reaches. At 40 that is
 * 0.16 per cent and at 60 it is none, though the levels themselves run to 149. The whole of the
 * cost is in the trainer and is paid once - 3.9 seconds and 0.1 GB more over that corpus - while
 * hashcat's own footprint came out the same, 1.37 GB at 18 against 1.33 at 81, because it walks
 * the levels in order and only touches the depth a run actually reaches.
 *
 * A two million line sample put the loss at 2.92 per cent, which is why the figures above are
 * the whole file: the mass that a shallow cap strands sits in the tail, and a sample cuts the
 * tail before it can be counted. */
/*
 * The guesses the escape is built to answer when nothing says otherwise. At the
 * 70 MH/s this machine runs md5 at, 1e15 is half a year of one GPU. For a hash
 * that is not md5 it is longer than anyone will run. The level that reaches it
 * is chosen per ruleset, because the same level reaches wildly different counts
 * at different n-grams.
 */
#define OMEN_KS_TARGET 1000000000000000LL

#ifndef OMEN_KS_DEFAULT
#define OMEN_KS_DEFAULT OMEN_KS_MAXLEVEL
#endif
#define OMEN_KS_ENOUGH 10000000000LL

/* Kept switchable for benchmark builds: the default is the fast single-edge
 * path in omen_ks_worker below. */
#ifndef HP_OMEN_SINGLE_FAST
#define HP_OMEN_SINGLE_FAST 1
#endif

#ifndef HP_OMEN_DOUBLE_FAST
#define HP_OMEN_DOUBLE_FAST 1
#endif

typedef struct
{
  int64_t ip_count;
  int64_t ep_count;
  int64_t cp_count;
  int64_t next_count[256];
  int ip_level;
  int ep_level;
  uint8_t next_level[256];
} omen_ctx_t;

struct omen
{
  bool threaded;   /* set once more than one worker may train */
  bool compat;     /* count and write what only pcfg_cracker and pcfg-go read */
  bool cpcfg;      /* write the two files Cpcfg reads in the shape it reads them */
  int nw;          /* workers the keyspace walk may spread over */
  hp_mem_t *mem;   /* the ceiling shared with the counting tables */
  int64_t refused; /* contexts the ceiling would not make room for */
  int ngram;
  int ks_max; /* deepest keyspace level to compute and write */
  int alpha_size;
  char alphabet[256];
  int alpha_n;
  int alpha_map[256]; /* byte -> alphabet index, -1 if outside */

  omen_ctx_t **index; /* prefix number -> context, NULL where unseen */
  size_t index_n;

  int64_t byte_freq[256]; /* the raw counts the alphabet was chosen from */
  int64_t ln_count[OMEN_MAX_LEN + 1];
  int ln_level[OMEN_MAX_LEN + 1];
  int64_t total_ip;
  int64_t total_ep;
  int64_t ctx_cnt;
};

typedef struct
{
  unsigned char c;
  int64_t n;
} freq_t;

static int freq_desc (const void *a, const void *b)
{
  const freq_t *x = (const freq_t *) a;
  const freq_t *y = (const freq_t *) b;

  if (x->n != y->n) return (y->n > x->n) ? 1 : -1;

  return (int) x->c - (int) y->c;
}

omen_t *omen_new (int ngram, int alpha_size)
{
  omen_t *o = (omen_t *) calloc (1, sizeof (omen_t));

  if (o == NULL) return NULL;

  o->ngram = (ngram < 2) ? 2 : ngram;
  o->alpha_size = (alpha_size < OMEN_ALPHA_MIN)
                      ? OMEN_ALPHA_MIN
                      : ((alpha_size > OMEN_ALPHA_MAX) ? OMEN_ALPHA_MAX : alpha_size);

  for (int i = 0; i < 256; i++) o->alpha_map[i] = -1;

  return o;
}

void omen_free (omen_t *o)
{
  if (o != NULL) hp_mem_give (o->mem, (size_t) o->ctx_cnt * sizeof (omen_ctx_t));

  if (o == NULL) return;

  for (size_t i = 0; i < o->index_n; i++) free (o->index[i]);

  free (o->index);
  free (o);
}

/* The alphabet must exist before any n-gram can be counted. */
int omen_build_alphabet (omen_t *o, const int64_t *byte_freq)
{
  freq_t f[256];

  /* Kept, because a merge makes this same choice over the sum of the corpora and
   * cannot make it from the n-grams: those were counted after the alphabet
   * existed, so a byte that just missed the cut leaves no trace in them. */
  memcpy (o->byte_freq, byte_freq, sizeof (o->byte_freq));

  for (int i = 0; i < 256; i++)
  {
    f[i].c = (unsigned char) i;
    f[i].n = byte_freq[i];
  }

  qsort (f, 256, sizeof (freq_t), freq_desc);

  o->alpha_n = 0;

  for (int i = 0; (i < 256) && (o->alpha_n < o->alpha_size); i++)
  {
    if (f[i].n == 0) break;

    /*
     * A byte a reader breaks a line on cannot be in the alphabet: the n-grams are one per
     * line in the level files. Only pcfg_cracker breaks on more than the newline, splitting
     * on every Unicode line boundary - MANUAL.md section 3 has the three readers side by
     * side. Five of those bytes are below 0x80 and can never be anything else, so they go
     * whatever the ruleset is for. 0x85 is the exception: in UTF-8 it is the continuation
     * byte of Cyrillic x, Polish a-ogonek, Greek upsilon and the rest, so it goes only for
     * the one format the one reader that splits on it will read.
     */
    {
      const unsigned char c = f[i].c;

      if ((c == 0x0b) || (c == 0x0c) || ((c >= 0x1c) && (c <= 0x1e))) continue;

      if ((c == 0x85) && (o->compat == true)) continue;
    }

    o->alphabet[o->alpha_n] = (char) f[i].c;
    o->alpha_map[f[i].c] = o->alpha_n;
    o->alpha_n++;
  }

  if (o->alpha_n < 2) return 1;

  /*
   * The prefix is ngram-1 alphabet symbols and the index is dense, so it holds
   * alpha_n to that power pointers. The default alphabet of 100 asks for a
   * hundred million of them at an ngram of 5, and refusing there left the run
   * with no Markov model at all: the M line vanished from the grammar, the 40%
   * of the guessing mass that coverage gives to the escape folded back into
   * the structures, and the exit status stayed 0. The alphabet is cut to the
   * widest that fits instead - which is what the refusal used to ask the
   * caller to do by hand - and the cut is said out loud.
   */
  int fits = o->alpha_n;

  while (fits >= 2)
  {
    size_t want = 1;
    bool ok = true;

    for (int i = 1; i < o->ngram; i++)
    {
      if (want > (OMEN_MAX_INDEX / (size_t) fits))
      {
        ok = false;
        break;
      }

      want *= (size_t) fits;
    }

    if (ok == true) break;

    fits--;
  }

  if (fits < 2)
  {
    fprintf (stderr, "hpcfg: an ngram of %d needs a context index no alphabet fits in\n", o->ngram);

    return 1;
  }

  if (fits < o->alpha_n)
  {
    fprintf (stderr,
             "hpcfg: an ngram of %d over %d symbols needs a context index this build does not "
             "hold; the alphabet is cut to the %d most frequent bytes\n",
             o->ngram, o->alpha_n, fits);

    for (int i = fits; i < o->alpha_n; i++) o->alpha_map[(unsigned char) o->alphabet[i]] = -1;

    o->alpha_n = fits;
  }

  size_t n = 1;

  for (int i = 1; i < o->ngram; i++) n *= (size_t) o->alpha_n;

  o->index = (omen_ctx_t **) calloc (n, sizeof (omen_ctx_t *));

  if (o->index == NULL) return 1;

  o->index_n = n;

  return 0;
}

/* The frequencies this run saw, where the alphabet came from someone else's:
 * counts.txt has to describe this corpus, or a merge counts the shared ones twice. */
void omen_note_freq (omen_t *o, const int64_t *byte_freq)
{
  if ((o != NULL) && (byte_freq != NULL)) memcpy (o->byte_freq, byte_freq, sizeof (o->byte_freq));
}

/* The prefix's number, or -1 if any of its bytes is outside the alphabet. */
static inline int64_t omen_prefix (const omen_t *o, const char *s)
{
  int64_t k = 0;

  for (int i = 0; i < o->ngram - 1; i++)
  {
    const int a = o->alpha_map[(unsigned char) s[i]];

    if (a < 0) return -1;

    k = (k * (int64_t) o->alpha_n) + (int64_t) a;
  }

  return k;
}

static omen_ctx_t *omen_at (omen_t *o, int64_t k, int create)
{
  if ((k < 0) || ((size_t) k >= o->index_n)) return NULL;

  /* Acquire, to pair with the release below: the slot is published by one thread and
   * followed by another, and only the pairing orders the two kilobytes behind it. */
  omen_ctx_t *c = (o->threaded == true) ? __atomic_load_n (&o->index[k], __ATOMIC_ACQUIRE) : o->index[k];

  if ((c != NULL) || (create == 0)) return c;

  /* A context is two kilobytes of counters, one per prefix the corpus shows: on a
   * large list the largest thing here after the terminals. Past the ceiling the
   * n-gram is not counted, the answer the terminal table gives when it is full. */
  if (hp_mem_take (o->mem, sizeof (omen_ctx_t)) == false)
  {
    __atomic_fetch_add (&o->refused, (int64_t) 1, __ATOMIC_RELAXED);

    return NULL;
  }

  omen_ctx_t *fresh = (omen_ctx_t *) calloc (1, sizeof (omen_ctx_t));

  if (fresh == NULL) return NULL;

  if (o->threaded == false)
  {
    o->index[k] = fresh;
    o->ctx_cnt++;

    return fresh;
  }

  omen_ctx_t *expect = NULL;

  if (__atomic_compare_exchange_n (&o->index[k], &expect, fresh, false,
                                   __ATOMIC_RELEASE, __ATOMIC_ACQUIRE) == true)
  {
    __atomic_fetch_add (&o->ctx_cnt, 1, __ATOMIC_RELAXED);

    return fresh;
  }

  free (fresh);

  return expect;
}

void omen_compat (omen_t *o, bool on)
{
  if (o != NULL) o->compat = on;
}

void omen_cpcfg (omen_t *o, bool on)
{
  if (o != NULL) o->cpcfg = on;
}

int64_t omen_refused (const omen_t *o)
{
  if (o == NULL) return 0;

  return __atomic_load_n (&o->refused, __ATOMIC_RELAXED);
}

void omen_account (omen_t *o, hp_mem_t *m)
{
  if (o != NULL) o->mem = m;
}

void omen_workers (omen_t *o, int nw)
{
  if (o != NULL) o->nw = (nw > 0) ? nw : 1;
}

void omen_ks_max (omen_t *o, int m)
{
  if (o == NULL) return;

  /* Nothing asked for leaves the choice to the save, which is the first place
   * the ladder exists: the depth that answers the budget cannot be named before
   * the keyspace walk has counted what each level reaches. */
  if (m <= 0)
  {
    o->ks_max = 0;

    return;
  }

  if (m > OMEN_KS_MAXLEVEL) m = OMEN_KS_MAXLEVEL;

  o->ks_max = m;
}

void omen_threaded (omen_t *o, bool on)
{
  if (o != NULL) o->threaded = on;
}

static int in_alphabet (const omen_t *o, const char *s, int len)
{
  for (int i = 0; i < len; i++)
    if (o->alpha_map[(unsigned char) s[i]] < 0) return 0;

  return 1;
}

static inline int omen_min_len (const omen_t *o)
{
  return (o->ngram > OMEN_MIN_LEN) ? o->ngram : OMEN_MIN_LEN;
}

/* hashcat walks a length as k = length - clen and drops it once k passes OMEN_K_MAX, so
 * the longest one it will read back is OMEN_K_MAX + clen. Counting past that would put
 * rows in LN.level that its feed skips without saying so. */

int omen_max_len (const omen_t *o)
{
  if (o == NULL) return OMEN_MAX_LEN;

  const int lim = OMEN_K_MAX + o->ngram - 1;

  return (lim < OMEN_MAX_LEN) ? lim : OMEN_MAX_LEN;
}

void omen_train (omen_t *o, const char *pw, int pwlen, int64_t n)
{
  if ((pwlen < omen_min_len (o)) || (pwlen > omen_max_len (o))) return;
  if (o->index == NULL) return;
  if (in_alphabet (o, pw, pwlen) == 0) return;

  const int plen = o->ngram - 1;

  if (o->threaded == true)
    hp_sat_add_atomic (&o->ln_count[pwlen], n);
  else
    o->ln_count[pwlen] = hp_sat_add (o->ln_count[pwlen], n);

  for (int i = 0; i <= pwlen - plen; i++)
  {
    omen_ctx_t *c = omen_at (o, omen_prefix (o, pw + i), 1);

    if (c == NULL) continue;

    const bool th = o->threaded;

    if (i == 0)
    {
      if (th)
      {
        hp_sat_add_atomic (&c->ip_count, n);
        hp_sat_add_atomic (&o->total_ip, n);
      }
      else
      {
        c->ip_count = hp_sat_add (c->ip_count, n);
        o->total_ip = hp_sat_add (o->total_ip, n);
      }
    }

    if ((i + plen) < pwlen)
    {
      const unsigned char nx = (unsigned char) pw[i + plen];

      if (o->alpha_map[nx] >= 0)
      {
        if (th)
        {
          hp_sat_add_atomic (&c->next_count[nx], n);
          hp_sat_add_atomic (&c->cp_count, n);
        }
        else
        {
          c->next_count[nx] = hp_sat_add (c->next_count[nx], n);
          c->cp_count = hp_sat_add (c->cp_count, n);
        }
      }
    }
    else
    {
      if (th)
      {
        hp_sat_add_atomic (&c->ep_count, n);
        hp_sat_add_atomic (&o->total_ep, n);
      }
      else
      {
        c->ep_count = hp_sat_add (c->ep_count, n);
        o->total_ep = hp_sat_add (o->total_ep, n);
      }
    }
  }
}

/*
 * One context per seen prefix with a 256-wide count row, plus the flat index.
 * Neither is in the counting table, so neither was in the budget.
 */
size_t omen_bytes (const omen_t *o)
{
  if (o == NULL) return 0;

  return sizeof (omen_t) + ((size_t) o->ctx_cnt * sizeof (omen_ctx_t)) + (o->index_n * sizeof (omen_ctx_t *));
}

/*
 * What hashcat allocates to walk this model. Its feed keeps one u64 per length,
 * per level and per context, and it reads all three bounds out of the files
 * written here: the longest length LN.level names, the deepest level
 * pcfg_omen_prob.txt names, and the contexts IP.level names. So the trainer is
 * the only side that can say what a ruleset will cost before anyone tries to
 * load it, and until it does the first sign of a model too large for the
 * machine is the machine swapping.
 *
 * Measured against hashcat's own report on rockyou: ngram 4 over 100 symbols
 * cut at level 81 is 11.50 GiB, ngram 5 over 64 cut at 10 is 9.72 GiB, and
 * ngram 5 over 64 cut at 81 is 72.10 GiB, which is what it printed.
 */
size_t omen_hashcat_bytes (const omen_t *o, int ksmax)
{
  if (o == NULL) return 0;

  /* hashcat indexes the walk by k, the characters past the first context, and
   * sizes its state by the largest k any length in LN.level gives it. */
  int kmax = 0;

  for (int i = o->ngram; i <= OMEN_MAX_LEN; i++)
  {
    if (o->ln_level[i] > OMEN_MAX_LEVEL) continue;

    const int k = i - (o->ngram - 1);

    if (k > OMEN_K_MAX) continue;
    if (k > kmax) kmax = k;
  }

  const int bmax = (ksmax > 0) ? ksmax : OMEN_KS_MAXLEVEL;

  /* The trellis, one u64 per length, level and context. */
  const size_t w = (size_t) (kmax + 1) * (size_t) (bmax + 1) * (size_t) o->ctx_cnt * sizeof (uint64_t);

  /* And the sum it carries beside it, one u64 per initial level, length and level. Under half a
   * megabyte, but hashcat counts it in the figure it prints, so this counts it too. */
  const size_t ipsum = (size_t) (OMEN_MAX_LEVEL + 1) * (size_t) (kmax + 1) * (size_t) (bmax + 1) * sizeof (uint64_t);

  return w + ipsum;
}

static int calc_level (int64_t base, int64_t total, double adjust)
{
  if ((total == 0) || (base == 0)) return OMEN_MAX_LEVEL;

  const double p = (((double) base / (double) total) * adjust) + 1e-11;

  int lvl = (int) floor (-log (p));

  if (lvl < 0) lvl = 0;
  if (lvl > OMEN_MAX_LEVEL) lvl = OMEN_MAX_LEVEL;

  return lvl;
}

/* The three quantities are scaled before they are turned into levels. */
#define OMEN_ADJUST_IP 250.0
#define OMEN_ADJUST_EP 250.0
#define OMEN_ADJUST_CP 2.0

void omen_smooth (omen_t *o)
{
  int64_t ln_total = 0;

  for (int i = 0; i <= OMEN_MAX_LEN; i++) ln_total = hp_sat_add (ln_total, o->ln_count[i]);

  /* Length pays twice, for how rare it is and per character. The scale is then
   * moved so the cheapest length is free, which keeps the sums inside the range
   * the readers enumerate. */
  int min_level = -1; /* no length seen yet, which a level can never be */

  o->ln_level[0] = OMEN_MAX_LEVEL; /* no password is zero characters long */

  for (int i = 1; i <= OMEN_MAX_LEN; i++)
  {
    const int lvl = calc_level (o->ln_count[i], ln_total, 1.0) + (i - 1);

    o->ln_level[i] = lvl;

    if ((o->ln_count[i] > 0) && ((min_level < 0) || (lvl < min_level))) min_level = lvl;
  }

  /* The anchor is the cheapest seen length whatever it costs, and is not bounded
   * by the cap on one item: the per-character term alone can put it past that.
   * Capping it left every length at the maximum, equally unreachable. */
  if (min_level < 0) min_level = 0; /* no length at all: nothing to anchor to */

  for (int i = 1; i <= OMEN_MAX_LEN; i++)
  {
    /* A length the corpus never had is not cheap, it is out of reach. */
    if (o->ln_count[i] == 0)
    {
      o->ln_level[i] = OMEN_MAX_LEVEL;

      continue;
    }

    int lvl = o->ln_level[i] - min_level;

    if (lvl > OMEN_MAX_LEVEL) lvl = OMEN_MAX_LEVEL;
    if (lvl < 0) lvl = 0;

    o->ln_level[i] = lvl;
  }

  for (size_t k = 0; k < o->index_n; k++)
  {
    omen_ctx_t *c = o->index[k];

    if (c == NULL) continue;

    c->ip_level = calc_level (c->ip_count, o->total_ip, OMEN_ADJUST_IP);
    if (o->compat == true) c->ep_level = calc_level (c->ep_count, o->total_ep, OMEN_ADJUST_EP);

    for (int j = 0; j < 256; j++)
      c->next_level[j] = (uint8_t) calc_level (c->next_count[j], c->cp_count, OMEN_ADJUST_CP);
  }
}

/*
 * The length level, the initial prefix's, and every transition's. That is
 * hashcat's composition, and EP has no part in it.
 */
int omen_level (omen_t *o, const char *pw, int pwlen)
{
  if ((pwlen < omen_min_len (o)) || (pwlen > omen_max_len (o))) return -1;
  if (o->index == NULL) return -1;
  if (in_alphabet (o, pw, pwlen) == 0) return -1;

  const int plen = o->ngram - 1;

  if (pwlen < plen) return -1;

  omen_ctx_t *c = omen_at (o, omen_prefix (o, pw), 0);

  if (c == NULL) return -1;

  int lvl = o->ln_level[pwlen] + c->ip_level;

  for (int i = 0; (i + plen) < pwlen; i++)
  {
    omen_ctx_t *t = omen_at (o, omen_prefix (o, pw + i), 0);

    if (t == NULL) return -1;

    lvl += (int) t->next_level[(unsigned char) pw[i + plen]];
  }

  return lvl;
}

int64_t omen_contexts (const omen_t *o)
{
  return o->ctx_cnt;
}

/* One transition, resolved: which context it lands in and at which level. */
typedef struct
{
  int32_t dst;
  uint8_t lvl;
} omen_ks_tr_t;

/* One slice of the levels for one length of the keyspace walk. */
typedef struct
{
  const omen_ks_tr_t *tr;
  const int64_t *off;
  const int64_t *cur;
  int64_t *nxt;
  int64_t nctx;
  int nlvl;
  int rmax;
  int64_t lo, hi;
} omen_ks_job_t;

static void *omen_ks_worker (void *arg)
{
  omen_ks_job_t *j = (omen_ks_job_t *) arg;

  const int nlvl = j->nlvl;

  /*
   * Contexts outside, levels inside, so one context's transitions are read
   * once and stay in cache down the level loop.
   */
  for (int64_t c = j->lo; c < j->hi; c++)
  {
    const int64_t e0 = j->off[c];
    const int64_t e1 = j->off[c + 1];

    int64_t *row = j->nxt + (c * nlvl);

    if (e0 == e1)
    {
      for (int r = 0; r <= j->rmax; r++) row[r] = 0;

      continue;
    }

    /* A context seen once normally has one continuation, and its row is then the
     * source shifted by that transition's level - a contiguous copy, which
     * cannot saturate with a single term. The leading levels are zero. */
#if HP_OMEN_SINGLE_FAST
    if (e1 == (e0 + 1))
    {
      const int lv = (int) j->tr[e0].lvl;

      if (lv > j->rmax)
      {
        memset (row, 0, ((size_t) j->rmax + 1) * sizeof (*row));
      }
      else
      {
        if (lv > 0) memset (row, 0, (size_t) lv * sizeof (*row));

        const int64_t *src = j->cur + ((int64_t) j->tr[e0].dst * nlvl);

        memcpy (row + lv, src, ((size_t) j->rmax - (size_t) lv + 1) * sizeof (*row));
      }

      continue;
    }
#endif

    for (int r = 0; r <= j->rmax; r++)
    {
      int64_t acc = 0;

      for (int64_t e = e0; e < e1; e++)
      {
        const int lv = (int) j->tr[e].lvl;

        if (lv > r) break;

        acc = hp_sat_add (acc, j->cur[((int64_t) j->tr[e].dst * nlvl) + (r - lv)]);
      }

      row[r] = acc;
    }
  }

  return NULL;
}

/*
 * The deepest level worth writing, when the caller did not name one.
 *
 * Every level past the last costs hashcat one more plane of its walk, a fixed
 * number of bytes, while the candidates it reaches grow by three to twenty-five
 * times: on rockyou at ngram 4 over 100 symbols, level 10 reaches 1.9e8 for
 * 1.54 GB and level 20 reaches 1.1e19 for 2.95 GB. Cutting low is not a saving
 * but a model that runs out, so the cut is made where the escape can still
 * answer the budget it is meant for, and no deeper.
 */
static int omen_pick_level (const int64_t *ks, int deepest)
{
  int64_t reach = 0;

  if (deepest > OMEN_KS_MAXLEVEL) deepest = OMEN_KS_MAXLEVEL;

  for (int i = 0; i <= deepest; i++)
  {
    reach = hp_sat_add (reach, ks[i]);

    if (reach >= OMEN_KS_TARGET) return i;
  }

  /* Never past what the walk filled: the levels above it were not computed, and a cut that
   * named them would promise a ladder the files do not carry. */

  return deepest;
}

/* 0 when the ladder was built, 1 when there is no model to walk, and -1 when there is one
 * and the memory for it could not be had. The caller has to tell those apart: the first two
 * are ordinary and the third is a ruleset that would ship without the file hashcat prices
 * every level from. */

/*
 * How deep the walk below goes, and what it costs.
 *
 * Its two layers are 2 * contexts * levels * 8 bytes, so every level hashcat can read is 82
 * planes whatever the model is - 623 MB at 474.552 contexts. Almost none of that depth is
 * used: the cut lands where the ladder first reaches OMEN_KS_TARGET, which over rockyou is
 * level 17 or 18. So the walk starts here and is run deeper only when the ladder did not
 * reach the target, and the budget bounds the memory rather than the model.
 */

#define OMEN_KS_WALK_BASE 25

static size_t omen_ks_bytes (const omen_t *o, int nlvl)
{
  return (size_t) o->ctx_cnt * (size_t) nlvl * sizeof (int64_t) * 2;
}

static int omen_keyspace (const omen_t *o, int64_t *ks, int nlvl)
{
  const int clen = o->ngram - 1;

  for (int i = 0; i < OMEN_KS_LEVELS; i++) ks[i] = 0;

  if ((o->index == NULL) || (o->ctx_cnt <= 0)) return 1;

  /* The contexts that exist, numbered from zero, so the layers are the size
   * of the model rather than of the index it is spread over. */
  int32_t *id = (int32_t *) malloc (o->index_n * sizeof (int32_t));

  if (id == NULL) return -1;

  int64_t *at = (int64_t *) malloc ((size_t) o->ctx_cnt * sizeof (int64_t));

  if (at == NULL)
  {
    free (id);
    return -1;
  }

  int64_t nctx = 0;

  for (size_t k = 0; k < o->index_n; k++)
  {
    if (o->index[k] == NULL)
    {
      id[k] = -1;
      continue;
    }

    if (nctx >= o->ctx_cnt) break;

    id[k] = (int32_t) nctx;
    at[nctx] = (int64_t) k;
    nctx++;
  }

  int64_t *cur = (int64_t *) calloc ((size_t) nctx * (size_t) nlvl, sizeof (int64_t));
  int64_t *nxt = (int64_t *) calloc ((size_t) nctx * (size_t) nlvl, sizeof (int64_t));

  if ((cur == NULL) || (nxt == NULL))
  {
    free (cur);
    free (nxt);
    free (at);
    free (id);

    return -1;
  }

  /* Appending nothing costs nothing, and there is one way to do it. */
  for (int64_t c = 0; c < nctx; c++) cur[c * nlvl] = 1;

  /* The number the prefix keeps when its first character falls off, which is
   * where the next context's number is built from. */
  int64_t drop = 1;

  for (int i = 1; i < clen; i++) drop *= (int64_t) o->alpha_n;

  /* One length at a time. Inside it the contexts are independent, each writing
   * its own row and reading only the layer before. So they split across workers
   * and the length is the barrier. */
  int64_t *off = (int64_t *) calloc ((size_t) nctx + 1, sizeof (int64_t));

  if (off == NULL)
  {
    free (cur);
    free (nxt);
    free (at);
    free (id);

    return -1;
  }

  for (int64_t c = 0; c < nctx; c++)
  {
    const omen_ctx_t *x = o->index[at[c]];

    int64_t deg = 0;

    if (x->cp_count != 0)
    {
      const int64_t tail = (at[c] % drop) * (int64_t) o->alpha_n;

      for (int b = 0; b < 256; b++)
      {
        if (x->next_count[b] == 0) continue;

        const int a = o->alpha_map[b];

        if (a < 0) continue;

        if (id[tail + a] < 0) continue;

        deg++;
      }
    }

    off[c + 1] = deg;
  }

  for (int64_t c = 0; c < nctx; c++) off[c + 1] += off[c];

  const int64_t ntr = off[nctx];

  omen_ks_tr_t *tr = (omen_ks_tr_t *) malloc ((size_t) ((ntr > 0) ? ntr : 1) * sizeof (omen_ks_tr_t));

  if (tr == NULL)
  {
    free (off);
    free (cur);
    free (nxt);
    free (at);
    free (id);

    return 1;
  }

  for (int64_t c = 0; c < nctx; c++)
  {
    const omen_ctx_t *x = o->index[at[c]];

    if (x->cp_count == 0) continue;

    const int64_t tail = (at[c] % drop) * (int64_t) o->alpha_n;

    int64_t e = off[c];

    for (int b = 0; b < 256; b++)
    {
      if (x->next_count[b] == 0) continue;

      const int a = o->alpha_map[b];

      if (a < 0) continue;

      const int32_t t = id[tail + a];

      if (t < 0) continue;

      tr[e].dst = t;
      tr[e].lvl = x->next_level[b];

      e++;
    }

    /*
     * Sorted by level so the scan stops rather than skips. A counting sort
     * over a small fixed set, and it keeps the byte order inside one level.
     */
    int64_t cnt[256];

    memset (cnt, 0, sizeof (cnt));

    for (int64_t k = off[c]; k < e; k++) cnt[tr[k].lvl]++;

    int64_t run = off[c];

    for (int l = 0; l < 256; l++)
    {
      const int64_t m = cnt[l];

      cnt[l] = run;
      run += m;
    }

    omen_ks_tr_t *tmp = (omen_ks_tr_t *) malloc ((size_t) (e - off[c]) * sizeof (omen_ks_tr_t));

    if (tmp != NULL)
    {
      memcpy (tmp, tr + off[c], (size_t) (e - off[c]) * sizeof (omen_ks_tr_t));

      for (int64_t k = 0; k < (e - off[c]); k++) tr[cnt[tmp[k].lvl]++] = tmp[k];

      free (tmp);
    }
  }

  const int nw = (o->nw > 1) ? o->nw : 1;

  omen_ks_job_t *jobs = (omen_ks_job_t *) calloc ((size_t) nw, sizeof (omen_ks_job_t));

  hp_thread_t **th = (hp_thread_t **) calloc ((size_t) nw, sizeof (hp_thread_t *));

  if ((jobs == NULL) || (th == NULL))
  {
    free (jobs);
    free (th);
    free (tr);
    free (off);
    free (cur);
    free (nxt);
    free (at);
    free (id);

    return 1;
  }

  /*
   * A length reads the layer from base = ln_level[len] + ip_level and stops at
   * nlvl, so nothing above nlvl - ln_level[len] - min_ip is ever read at that
   * length. The window cannot be sized from one length alone: ln_level does
   * not only grow. It falls from the shortest length to the corpus's commonest
   * one and rises after it, so a later length can want a row a shorter one did
   * not write, and what it reads there is whatever the layer held two lengths
   * ago - the buffers alternate. That read inflated the count for the levels
   * around the peak, and pcfg_omen_prob.txt is what hashcat prices a level
   * from. The window is sized from the suffix minimum instead, so every row
   * any later length can read is written here.
   */
  /* Only the lengths the model can actually carry. omen_train () and
   * omen_level () already stop at omen_max_len (), and so does hashcat, which
   * walks k = length - (ngram - 1) characters and has room for
   * PCFG_OMEN_MAXK of them. Counting past it credits the escape with the four
   * longest lengths it was never trained on and no reader will ever enumerate,
   * and because those lengths hold the most positions they dominate the count
   * once their length level becomes affordable: measured against hashcat's own
   * figure at ngram 4 the ladder agreed exactly to level 8, then ran away to
   * 5.85 times its count by level 16. */
  const int lmax = omen_max_len (o);

  int ln_suffix_min[OMEN_MAX_LEN + 2];

  ln_suffix_min[lmax + 1] = OMEN_MAX_LEVEL;

  for (int len = lmax; len >= 0; len--)
    ln_suffix_min[len] = (o->ln_level[len] < ln_suffix_min[len + 1]) ? o->ln_level[len]
                                                                     : ln_suffix_min[len + 1];

  int min_ip = nlvl;

  for (int64_t c = 0; c < nctx; c++)
  {
    const omen_ctx_t *x = o->index[at[c]];

    if (x->ip_level < min_ip) min_ip = x->ip_level;
  }

  if (min_ip < 0) min_ip = 0;

  for (int len = clen + 1; len <= lmax; len++)
  {
    int rmax = nlvl - 1 - ln_suffix_min[len] - min_ip;

    if (rmax < 0) rmax = 0;
    if (rmax > (nlvl - 1)) rmax = nlvl - 1;

    /* No clearing: every level and every context is written below, so the
     * layer is filled rather than accumulated into. */
    for (int i = 0; i < nw; i++)
    {
      jobs[i].tr = tr;
      jobs[i].off = off;
      jobs[i].cur = cur;
      jobs[i].nxt = nxt;
      jobs[i].nlvl = nlvl;
      jobs[i].rmax = rmax;
      jobs[i].lo = (nctx * i) / nw;
      jobs[i].hi = (nctx * (i + 1)) / nw;
    }

    for (int i = 1; i < nw; i++) th[i] = hp_thread_start (omen_ks_worker, &jobs[i]);

    omen_ks_worker (&jobs[0]);

    /* A slice whose thread never started is walked here instead: the contexts
     * are independent, so it does not matter which thread does which. */
    for (int i = 1; i < nw; i++)
      if (th[i] == NULL) omen_ks_worker (&jobs[i]);

    for (int i = 1; i < nw; i++) hp_thread_join (th[i]);

    int64_t *tmp = cur;

    cur = nxt;
    nxt = tmp;

    /* What the initial prefixes reach at this length. */
    for (int64_t c = 0; c < nctx; c++)
    {
      const omen_ctx_t *x = o->index[at[c]];

      const int base = o->ln_level[len] + x->ip_level;

      if (base >= nlvl) continue;

      const int64_t *row = cur + (c * nlvl);

      for (int r = 0; (base + r) < nlvl; r++)
        if (row[r] != 0) ks[base + r] = hp_sat_add (ks[base + r], row[r]);
    }
  }

  free (jobs);
  free (th);
  free (tr);
  free (off);
  free (cur);
  free (nxt);
  free (at);
  free (id);

  return 0;
}

/* Millions of small lines, where fprintf takes a lock, walks a format string and
 * calls the number formatter once each. A letter, a string and an integer are
 * built by hand into one buffer instead: same bytes, a fraction of the work. */
#define OMEN_WBUF (1u << 20)

typedef struct
{
  FILE *f;
  char *buf;
  size_t n;
} omen_w_t;

static void ow_flush (omen_w_t *w)
{
  if (w->n > 0) fwrite (w->buf, 1, w->n, w->f);

  w->n = 0;
}

static inline void ow_room (omen_w_t *w, size_t need)
{
  if ((w->n + need) > OMEN_WBUF) ow_flush (w);
}

static inline void ow_str (omen_w_t *w, const char *s, size_t len)
{
  memcpy (w->buf + w->n, s, len);

  w->n += len;
}

static inline void ow_i64 (omen_w_t *w, int64_t v)
{
  char tmp[24];
  int i = 0;

  if (v == 0) tmp[i++] = '0';

  while (v > 0)
  {
    tmp[i++] = (char) ('0' + (v % 10));
    v /= 10;
  }

  while (i > 0) w->buf[w->n++] = tmp[--i];
}

static void omen_unprefix (const omen_t *o, int64_t k, char *out)
{
  for (int i = o->ngram - 2; i >= 0; i--)
  {
    out[i] = o->alphabet[k % (int64_t) o->alpha_n];
    k /= (int64_t) o->alpha_n;
  }

  out[o->ngram - 1] = '\0';
}

int omen_save (omen_t *o, const char *dir, const int64_t *lvl_counts, int nlevels, int64_t pw_total)
{
  char path[PCFG_MAXPATH];
  char pre[16];
  FILE *f;

  /* Millions of lines, so they are built in a buffer rather than printed one by one. */
  const size_t plen = (size_t) (o->ngram - 1);

  omen_w_t w;

  w.f = NULL;
  w.n = 0;
  w.buf = (char *) malloc (OMEN_WBUF + 64);

  if (w.buf == NULL) return 1;

  snprintf (path, sizeof (path), "%s/config.txt", dir);

  f = fopen (path, "wb");
  if (f == NULL)
  {
    fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

    free (w.buf);

    return 1;
  }

  /* pcfg_cracker's configparser insists on the section header: a bare "ngram=4"
   * is a MissingSectionHeaderError. hashcat skips lines without an '='. */
  bool ascii = true;

  for (int i = 0; i < o->alpha_n; i++)
    if ((unsigned char) o->alphabet[i] >= 0x80) ascii = false;

  fprintf (f, "[training_settings]\n");

  /* Cpcfg does not parse this file, it matches it: strncmp (line, "ngram=", 6).
   * A space either side of the '=' leaves it on its built-in 4 whatever
   * --omen-ngram asked for, and every n-gram it then looks up is the wrong
   * length, so nothing matches and the escape generates noise. It is the one
   * line that has to lose its spaces, and losing them costs nothing elsewhere:
   * hashcat trims both halves of the pair, and configparser trims too. */

  if (o->cpcfg == true)
    fprintf (f, "ngram=%d\n", o->ngram);
  else
    fprintf (f, "ngram = %d\n", o->ngram);

  fprintf (f, "encoding = %s\nalphabet_size = %d\n",
           (ascii == true) ? "utf-8" : "latin-1", o->alpha_n);
  if (hp_fclose_w (f, path) != 0) return 1;

  if (o->compat == true)
  {
    /*
     * One entry per line, which is the shape pcfg_cracker writes and reads: its _save_alphabet ()
     * does "for item in alphabet: write(item + newline)" and its _load_alphabet () appends one
     * entry per line back. This file is only written under --ruleset-format pcfg-cracker, so its
     * format is that reader's, and nobody else's.
     *
     * The entries are bytes, because this model is a byte model: the level files hold byte
     * n-grams and Omen/config.txt says latin-1 whenever any of them is above 0x7f, which is the
     * encoding the reader opens this with. pcfg_cracker's own entries are codepoints, and its
     * level files are codepoint n-grams to match - the two stay consistent within a ruleset.
     *
     * It is not optional. pcfg_cracker's guesser opens it before anything else of the escape and
     * stops on FileNotFoundError: "Error reading the OMEN ruleset", then Exiting.
     */

    snprintf (path, sizeof (path), "%s/alphabet.txt", dir);

    f = fopen (path, "wb");
    if (f == NULL)
    {
      fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

      free (w.buf);

      return 1;
    }

    for (int i = 0; i < o->alpha_n; i++)
    {
      fputc ((unsigned char) o->alphabet[i], f);
      fputc ('\n', f);
    }

    if (hp_fclose_w (f, path) != 0) return 1;
  }
  else if (o->cpcfg == true)
  {
    /*
     * The same entries on a single line, which is the shape Cpcfg writes and
     * reads: its omen_save () does fprintf ("%s\n", alphabet) and its loader
     * takes one fgets and keeps the whole line, then indexes it by byte
     * (alphabet[c], alpha_len = strlen). This model is a byte model as well, so
     * the two agree without converting anything - only the newlines differ.
     *
     * It is not optional. Without it omen_load () returns NULL, which makes -A
     * refuse the run outright and leaves -P generating from the grammar alone,
     * announcing it once on stderr and continuing.
     */

    snprintf (path, sizeof (path), "%s/alphabet.txt", dir);

    f = fopen (path, "wb");
    if (f == NULL)
    {
      fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

      free (w.buf);

      return 1;
    }

    for (int i = 0; i < o->alpha_n; i++) fputc ((unsigned char) o->alphabet[i], f);

    fputc ('\n', f);

    if (hp_fclose_w (f, path) != 0) return 1;
  }

  /* IP and CP and LN are what the reader wants, as "level<TAB>gram". */

  snprintf (path, sizeof (path), "%s/IP.level", dir);

  f = fopen (path, "wb");
  if (f == NULL)
  {
    fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

    free (w.buf);

    return 1;
  }

  w.f = f;
  w.n = 0;

  /* Every context, not only the ones a password started with: a prefix never
   * seen at the start still has the level smoothing floors it at, and
   * pcfg_cracker writes it. Dropping them loses every OMEN guess starting where
   * no password did. */
  for (size_t k = 0; k < o->index_n; k++)
  {
    const omen_ctx_t *c = o->index[k];

    if (c == NULL) continue;

    omen_unprefix (o, (int64_t) k, pre);
    ow_room (&w, plen + 24);
    ow_i64 (&w, c->ip_level);
    w.buf[w.n++] = '\t';
    ow_str (&w, pre, plen);
    w.buf[w.n++] = '\n';
  }

  ow_flush (&w);
  if (hp_fclose_w (f, path) != 0) return 1;

  /* EP is the level of a prefix ending a password. Neither this trainer nor
   * hashcat uses it, but pcfg_cracker and pcfg-go both open EP.level while
   * loading and stop if it is missing. */
  if (o->compat == true)
  {
    snprintf (path, sizeof (path), "%s/EP.level", dir);

    f = fopen (path, "wb");
    if (f == NULL)
    {
      fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

      free (w.buf);

      return 1;
    }

    w.f = f;
    w.n = 0;

    for (size_t k = 0; k < o->index_n; k++)
    {
      const omen_ctx_t *c = o->index[k];

      if (c == NULL) continue;

      omen_unprefix (o, (int64_t) k, pre);
      ow_room (&w, plen + 24);
      ow_i64 (&w, c->ep_level);
      w.buf[w.n++] = '\t';
      ow_str (&w, pre, plen);
      w.buf[w.n++] = '\n';
    }

    ow_flush (&w);
    if (hp_fclose_w (f, path) != 0) return 1;
  }

  snprintf (path, sizeof (path), "%s/CP.level", dir);

  f = fopen (path, "wb");
  if (f == NULL)
  {
    fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

    free (w.buf);

    return 1;
  }

  w.f = f;
  w.n = 0;

  for (size_t k = 0; k < o->index_n; k++)
  {
    const omen_ctx_t *c = o->index[k];

    if (c == NULL) continue;

    omen_unprefix (o, (int64_t) k, pre);

    for (int j = 0; j < 256; j++)
    {
      if (c->next_count[j] == 0) continue;

      ow_room (&w, plen + 26);
      ow_i64 (&w, c->next_level[j]);
      w.buf[w.n++] = '\t';
      ow_str (&w, pre, plen);
      w.buf[w.n++] = (char) j;
      w.buf[w.n++] = '\n';
    }
  }

  ow_flush (&w);
  if (hp_fclose_w (f, path) != 0) return 1;

  snprintf (path, sizeof (path), "%s/LN.level", dir);

  f = fopen (path, "wb");
  if (f == NULL)
  {
    fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

    free (w.buf);

    return 1;
  }

  /* The first line is length 1, not length 0. */
  for (int i = 1; i <= OMEN_MAX_LEN; i++) fprintf (f, "%d\n", o->ln_level[i]);
  if (hp_fclose_w (f, path) != 0) return 1;

  int64_t tot = 0;

  /* The counts saturate rather than wrap, so their sum has to as well: a weighted
   * corpus can leave one level at the ceiling, and a plain add would overflow it. */
  for (int i = 0; i < nlevels; i++) tot = hp_sat_add (tot, lvl_counts[i]);

  if (pw_total <= 0) pw_total = tot;

  /* Both remaining files are shares of the keyspace, so it comes first. */
  int64_t ks[OMEN_KS_LEVELS];

  /* The two files that name levels are cut at the same place, always. */
  const int ks_full = ((o->ks_max > 0) ? o->ks_max : OMEN_KS_MAXLEVEL) + 1;

  int ks_nlvl = (ks_full < OMEN_KS_WALK_BASE) ? ks_full : OMEN_KS_WALK_BASE;

  /* Charged to the budget, and refused rather than shrunk: --memory-max is there so a large
   * corpus finishes, not so the model it finishes with is a smaller one. */

  bool ks_took = false;

  if ((o->mem != NULL) && (o->ctx_cnt > 0))
  {
    if (hp_mem_take (o->mem, omen_ks_bytes (o, ks_nlvl)) == false)
    {
      fprintf (stderr,
               "hpcfg: the OMEN keyspace walk needs %.2f GB on top of what is counted and "
               "--memory-max does not hold it. Raise it, or lower --omen-ngram\n",
               (double) omen_ks_bytes (o, ks_nlvl) / (double) (1u << 30));

      free (w.buf);

      free (w.buf);

      return 1;
    }

    ks_took = true;
  }

  int ks_rc = omen_keyspace (o, ks, ks_nlvl);

  /* Deeper only when the ladder came up short, which is the case a small model makes and a
   * small model is where a level costs least. */

  if ((ks_rc == 0) && (ks_nlvl < ks_full) && (omen_pick_level (ks, ks_nlvl - 1) == (ks_nlvl - 1)))
  {
    bool deeper = true;

    if (o->mem != NULL)
    {
      if (ks_took == true) hp_mem_give (o->mem, omen_ks_bytes (o, ks_nlvl));

      deeper = hp_mem_take (o->mem, omen_ks_bytes (o, ks_full));
      ks_took = deeper;

      if ((deeper == false) && (hp_mem_take (o->mem, omen_ks_bytes (o, ks_nlvl)) == true)) ks_took = true;
    }

    if (deeper == true)
    {
      ks_nlvl = ks_full;
      ks_rc = omen_keyspace (o, ks, ks_nlvl);
    }
  }

  if ((o->mem != NULL) && (ks_took == true)) hp_mem_give (o->mem, omen_ks_bytes (o, ks_nlvl));

  /* A model that exists and could not be walked is not a ruleset. Skipping the file left the
   * grammar with its M line and hashcat with an escape it cannot price a single level of,
   * and the run still exited 0. */

  if (ks_rc < 0)
  {
    fprintf (stderr, "hpcfg: the OMEN keyspace walk ran out of memory, so no level of the "
                     "escape could be priced. Lower --omen-ngram or --omen-alphabet, or "
                     "raise --memory-max\n");

    free (w.buf);

    free (w.buf);

    return 1;
  }

  const bool have_ks = (ks_rc == 0);

  /* Named by --omen-level-max, or chosen from the ladder the walk just built. */
  const int ksmax = (o->ks_max > 0) ? o->ks_max
                                    : ((have_ks == true) ? omen_pick_level (ks, ks_nlvl - 1) : OMEN_KS_DEFAULT);

  /* What one guess at a level is worth. */
  if ((tot > 0) && (have_ks == true))
  {
    snprintf (path, sizeof (path), "%s/pcfg_omen_prob.txt", dir);

    f = fopen (path, "wb");
    if (f == NULL)
    {
      fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

      free (w.buf);

      return 1;
    }

    for (int i = 0; (i < nlevels) && (i <= ksmax); i++)
    {
      if (lvl_counts[i] == 0) continue;
      if (ks[i] <= 0) continue;

      const double share = (double) lvl_counts[i] / (double) pw_total;

      fprintf (f, "%d\t%.17g\n", i, share / (double) ks[i]);
    }

    if (hp_fclose_w (f, path) != 0) return 1;
  }

  /* The same distribution as counts rather than shares, for pcfg_cracker's tooling. */
  if (tot > 0)
  {
    snprintf (path, sizeof (path), "%s/omen_pws_per_level.txt", dir);

    f = fopen (path, "wb");
    if (f == NULL)
    {
      fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

      free (w.buf);

      return 1;
    }

    for (int i = 0; i < nlevels; i++)
    {
      if (lvl_counts[i] == 0) continue;

      fprintf (f, "%d\t%" PRId64 "\n", i, lvl_counts[i]);
    }

    if (hp_fclose_w (f, path) != 0) return 1;
  }

  /* pcfg_cracker opens this while building the grammar, then asks it for the
   * level of every guess it makes: a level the model generates and this does not
   * name is a KeyError mid-run. So every level is written, empty ones too. */
  if (have_ks == true)
  {
    if (o->compat == true)
    {
      snprintf (path, sizeof (path), "%s/omen_keyspace.txt", dir);

      f = fopen (path, "wb");
      if (f == NULL)
      {
        fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

        free (w.buf);

        return 1;
      }

      /* Every level, and no stopping at the first large one. */
      for (int i = 0; i <= ksmax; i++) fprintf (f, "%d\t%" PRId64 "\n", i, ks[i]);

      if (hp_fclose_w (f, path) != 0) return 1;
    }
  }

  free (w.buf);

  /*
   * What the escape will cost the side that reads it, and the ladder it bought.
   * hashcat keeps one u64 per length, per level and per context, so the figure
   * is fixed here - by the n-gram and the alphabet, which fix the contexts, and
   * by the level the files were cut at. Nothing on either side said so before,
   * and hashcat does not refuse a model too large for the machine: it allocates
   * it, touches every page and the run swaps.
   */
  if (o->ctx_cnt > 0)
  {
    int64_t reach = 0;

    if (have_ks == true)
    {
      for (int i = 0; (i <= ksmax) && (i < OMEN_KS_LEVELS); i++) reach = hp_sat_add (reach, ks[i]);
    }

    fprintf (stderr, "hpcfg: OMEN cut at level %d, %.3g guesses, %.2f GB of tables in hashcat\n",
             ksmax, (double) reach, (double) omen_hashcat_bytes (o, ksmax) / (double) (1u << 30));
  }

  return 0;
}

int omen_write_counts (const omen_t *o, const char *dir)
{
  char path[PCFG_MAXPATH];
  char pre[16];

  snprintf (path, sizeof (path), "%s/counts.txt", dir);

  FILE *f = fopen (path, "wb");

  if (f == NULL)
  {
    fprintf (stderr, "hpcfg: cannot create \"%s\": %s\n", path, strerror (errno));

    return 1;
  }

  fprintf (f, "ngram=%d\n", o->ngram);

  /* The alphabet as chosen, so a merge takes the union rather than guessing. */
  fprintf (f, "alphabet=");
  fwrite (o->alphabet, 1, (size_t) o->alpha_n, f);
  fputc ('\n', f);

  fprintf (f, "width=%d\n", o->alpha_size);

  /* And what it was chosen from, so the merge can choose again over the sum. */
  fprintf (f, "bytes=");

  for (int i = 0; i < 256; i++) fprintf (f, "%s%" PRId64, (i > 0) ? "," : "", o->byte_freq[i]);

  fputc ('\n', f);

  omen_w_t w;

  w.f = f;
  w.n = 0;
  w.buf = (char *) malloc (OMEN_WBUF + 64);

  if (w.buf == NULL)
  {
    if (hp_fclose_w (f, path) != 0) return 1;

    return 1;
  }

  for (int i = 1; i <= OMEN_MAX_LEN; i++)
  {
    if (o->ln_count[i] == 0) continue;

    ow_room (&w, 64);
    ow_str (&w, "L\t", 2);
    ow_i64 (&w, i);
    w.buf[w.n++] = '\t';
    ow_i64 (&w, o->ln_count[i]);
    w.buf[w.n++] = '\n';
  }

  const size_t plen = (size_t) (o->ngram - 1);

  for (size_t k = 0; k < o->index_n; k++)
  {
    const omen_ctx_t *c = o->index[k];

    if (c == NULL) continue;

    omen_unprefix (o, (int64_t) k, pre);

    if (c->ip_count > 0)
    {
      ow_room (&w, plen + 40);
      ow_str (&w, "I\t", 2);
      ow_str (&w, pre, plen);
      w.buf[w.n++] = '\t';
      ow_i64 (&w, c->ip_count);
      w.buf[w.n++] = '\n';
    }

    if (c->ep_count > 0)
    {
      ow_room (&w, plen + 40);
      ow_str (&w, "E\t", 2);
      ow_str (&w, pre, plen);
      w.buf[w.n++] = '\t';
      ow_i64 (&w, c->ep_count);
      w.buf[w.n++] = '\n';
    }

    for (int j = 0; j < 256; j++)
    {
      if (c->next_count[j] == 0) continue;

      ow_room (&w, plen + 42);
      ow_str (&w, "C\t", 2);
      ow_str (&w, pre, plen);
      w.buf[w.n++] = (char) j;
      w.buf[w.n++] = '\t';
      ow_i64 (&w, c->next_count[j]);
      w.buf[w.n++] = '\n';
    }
  }

  ow_flush (&w);

  free (w.buf);

  if (hp_fclose_w (f, path) != 0) return 1;

  return 0;
}

static int omen_union_alphabet (const char *dir, char *alpha, int *n)
{
  char path[PCFG_MAXPATH];

  snprintf (path, sizeof (path), "%s/Omen/counts.txt", dir);

  FILE *f = fopen (path, "rb");

  if (f == NULL)
  {
    fprintf (stderr, "hpcfg: cannot read \"%s\": %s\n", path, strerror (errno));

    return 1;
  }

  char line[4096];

  int ngram = 0;

  while (fgets (line, sizeof (line), f) != NULL)
  {
    if (strncmp (line, "ngram=", 6) == 0)
    {
      ngram = atoi (line + 6);

      continue;
    }

    if (strncmp (line, "alphabet=", 9) != 0) break;

    int len = (int) strlen (line);

    while ((len > 0) && ((line[len - 1] == '\n') || (line[len - 1] == '\r'))) len--;

    for (int i = 9; i < len; i++)
    {
      bool seen = false;

      for (int j = 0; j < *n; j++)
        if (alpha[j] == line[i]) seen = true;

      if ((seen == false) && (*n < 255)) alpha[(*n)++] = line[i];
    }

    break;
  }

  fclose (f);

  return (ngram > 0) ? ngram : 1;
}

omen_t *omen_merge_counts (char **dirs, const double *weight, int nin, bool compat, bool cpcfg)
{
  char alpha[256];
  int an = 0;

  int ngram = 0;

  for (int i = 0; i < nin; i++)
  {
    const int n = omen_union_alphabet (dirs[i], alpha, &an);

    if (n <= 1) return NULL; /* no counts file: nothing to merge from */

    if (ngram == 0)
      ngram = n;
    else if (ngram != n)
      return NULL;
  }

  if ((an < 2) || (ngram < 2)) return NULL;

  /*
   * The alphabet, chosen the way training chooses it: over the summed byte
   * frequencies of the corpora, by the same rule and to the same width.
   */
  int64_t freq[256];

  memset (freq, 0, sizeof (freq));

  int want = 0;

  for (int i = 0; i < nin; i++)
  {
    char path[PCFG_MAXPATH];

    snprintf (path, sizeof (path), "%s/Omen/counts.txt", dirs[i]);

    FILE *f = fopen (path, "rb");

    if (f == NULL) continue;

    char line[4096];

    const double w0 = (weight != NULL) ? (weight[i] * (double) nin) : 1.0;

    while (fgets (line, sizeof (line), f) != NULL)
    {
      if (strncmp (line, "width=", 6) == 0)
      {
        const int mine = atoi (line + 6);

        if (mine > want) want = mine;

        continue;
      }

      if (strncmp (line, "bytes=", 6) != 0) continue;

      const char *at = line + 6;

      for (int c = 0; c < 256; c++)
      {
        char *end = NULL;

        const int64_t v = strtoll (at, &end, 10);

        if (end == at) break;

        freq[c] += (int64_t) ((v * w0) + 0.5);

        at = (*end == ',') ? (end + 1) : end;
      }

      break; /* the header is all this pass wanted */
    }

    fclose (f);
  }

  if (want <= 0) want = an;

  omen_t *o = omen_new (ngram, want);

  if (o == NULL) return NULL;

  /* The same function training uses, which also allocates the context index. */
  if (omen_build_alphabet (o, freq) != 0)
  {
    omen_free (o);

    return NULL;
  }

  an = o->alpha_n;

  const int clen = ngram - 1;

  for (int i = 0; i < nin; i++)
  {
    char path[PCFG_MAXPATH];

    snprintf (path, sizeof (path), "%s/Omen/counts.txt", dirs[i]);

    FILE *f = fopen (path, "rb");

    if (f == NULL) continue;

    const double w = (weight != NULL) ? (weight[i] * (double) nin) : 1.0;

    char line[4096];

    while (fgets (line, sizeof (line), f) != NULL)
    {
      const char kind = line[0];

      if ((kind != 'L') && (kind != 'I') && (kind != 'E') && (kind != 'C')) continue;

      char *a = strchr (line, '\t');

      if (a == NULL) continue;

      char *b = strchr (a + 1, '\t');

      if (b == NULL) continue;

      *a = '\0';
      *b = '\0';

      const char *key = a + 1;
      const int64_t n = (int64_t) ((strtoll (b + 1, NULL, 10) * w) + 0.5);

      if (n <= 0) continue;

      if (kind == 'L')
      {
        const int len = atoi (key);

        if ((len >= 0) && (len <= OMEN_MAX_LEN)) o->ln_count[len] = hp_sat_add (o->ln_count[len], n);

        continue;
      }

      const int klen = (int) strlen (key);

      if (klen < clen) continue;

      omen_ctx_t *c = omen_at (o, omen_prefix (o, key), 1);

      if (c == NULL) continue;

      if (kind == 'I')
      {
        c->ip_count = hp_sat_add (c->ip_count, n);
        o->total_ip = hp_sat_add (o->total_ip, n);
      }
      else if (kind == 'E')
      {
        c->ep_count = hp_sat_add (c->ep_count, n);
        o->total_ep = hp_sat_add (o->total_ep, n);
      }
      else if (klen > clen)
      {
        const unsigned char nx = (unsigned char) key[clen];

        c->next_count[nx] = hp_sat_add (c->next_count[nx], n);
        c->cp_count = hp_sat_add (c->cp_count, n);
      }
    }

    fclose (f);
  }

  if (o->ctx_cnt == 0)
  {
    omen_free (o);

    return NULL;
  }

  /* Before the levels: the end prefix level is one of them, and it is computed
   * only for the readers that want it. */
  omen_compat (o, compat);
  omen_cpcfg (o, cpcfg);

  omen_smooth (o);

  return o;
}
