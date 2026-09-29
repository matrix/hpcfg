/**
 * Author......: Gabriele "matrix" Gristina
 * License.....: MIT
 *
 * Keyboard walks: runs of keys that neighbour each other on some layout.
 */

#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pcfg_common.h"
#include "pcfg_platform.h"

#define PCFG_KB_MIN 4 /* the shortest walk Weir records */

/* A non-ASCII key cannot begin or continue a walk, but it still occupies a place:
 * dropping it from a row moves every key to its right one column left, making
 * keys that do not touch look adjacent. This byte holds the column. */
#define PCFG_KB_GAP '\x01'
#define PCFG_KB_WALKS 16

/* The longest run the shape is measured over.
 *
 * The richest layout in the table places 96 distinct keys, so a run of more than that has
 * pressed one of them twice and the repeat test below refuses it whatever the tail holds.
 * A bound above 96 therefore never hides a verdict: either the run is short enough to be
 * measured whole, or it repeats a key inside the first 97 and is refused. The old 64 was
 * below that line, and a longer run was judged on a prefix. */
#define PCFG_KB_RUN_MAX 128

/* One bit of the live mask is one layout, and the mask is one register: the walk narrows it
 * with an AND per character, so the cost does not grow with the number of layouts. Sixty
 * four is where that stops being true. */
#define PCFG_KB_MAXLAYOUTS 64

/* A key's place in a byte: zero where the layout has no such key, otherwise the
 * row in the high nibble and the column in the low one. */
#define PCFG_KB_AT(row, col) ((uint8_t) ((((row) + 1) << 4) | ((col) & 0x0f)))
#define PCFG_KB_ROW(v) (((v) >> 4) - 1)
#define PCFG_KB_COL(v) ((v) & 0x0f)

/* Keys are codepoints, and a layout that is not US puts letters far above 0x7F, so the
 * tables cannot be indexed by the character. Every key of every layout gets a small id
 * instead: ASCII by direct index, and the rest by a binary search over a sorted list that
 * is a few hundred entries long. The step matrix is then id by id, and an ASCII corpus
 * costs exactly what it did before. */

static uint16_t kb_id_ascii[128];

static uint32_t *kb_hi_cp = NULL; /* the non-ASCII keys, sorted */
static uint16_t *kb_hi_id = NULL;
static int kb_hi_cnt = 0;

/* Two places per key and layout, because a layout may name one codepoint on two keys:
 * jcuken-ru has '/' on the shifted home row and again at the left of the bottom row. One
 * slot meant the shape test measured a step to the wrong side of the keyboard and counted a
 * turn that the hand never made. The second slot is zero where there is only one. */
static uint8_t *kb_place = NULL;  /* [layout][id][2] */
static uint64_t *kb_known = NULL; /* [id] */
static uint64_t *kb_step = NULL;  /* [id][id] */

static int kb_nkey = 0;
static int kb_nlay = 0;

static hp_once_t pcfg_kb_once = HP_ONCE_INIT;

static int kb_id_of (uint32_t cp)
{
  if (cp < 128) return (int) kb_id_ascii[cp] - 1;

  int lo = 0, hi = kb_hi_cnt - 1;

  while (lo <= hi)
  {
    const int mid = (lo + hi) / 2;

    if (kb_hi_cp[mid] == cp) return (int) kb_hi_id[mid];

    if (kb_hi_cp[mid] < cp)
      lo = mid + 1;
    else
      hi = mid - 1;
  }

  return -1;
}

/* Every codepoint any layout names, gathered once and sorted, so an id is the same on every
 * run and the tables can be sized from it. */

static int kb_cp_cmp (const void *a, const void *b)
{
  const uint32_t x = *(const uint32_t *) a;
  const uint32_t y = *(const uint32_t *) b;

  return (x > y) - (x < y);
}

static void kb_row_each (const char *keys, void (*fn) (uint32_t cp, int col, void *arg), void *arg)
{
  if (keys == NULL) return;

  int col = 0;

  const int klen = (int) strlen (keys);

  for (int at = 0; keys[at] != 0; col++)
  {
    uint32_t cp;

    const int adv = utf8_decode (keys + at, klen - at, &cp);

    if (adv == 0) break;

    at += adv;

    if (cp == (uint32_t) PCFG_KB_GAP) continue; /* holds the column, is not a key */

    fn (cp, col, arg);
  }
}

typedef struct
{
  uint16_t (*at)[16][2];
  int (*nat)[16];
  int row;
} kb_grid_arg_t;

static void kb_set_grid (uint32_t cp, int col, void *arg)
{
  kb_grid_arg_t *ga = (kb_grid_arg_t *) arg;

  const int id = kb_id_of (cp);

  if ((id < 0) || (ga->row > 15) || (col > 15)) return;

  int *n = &ga->nat[ga->row][col];

  if (*n < 2) ga->at[ga->row][col][(*n)++] = (uint16_t) id;
}

static void kb_gather (uint32_t cp, int col, void *arg)
{
  (void) col;

  uint32_t *seen = (uint32_t *) arg;

  seen[kb_nkey++] = cp;
}

typedef struct
{
  int layout;
  int row;
} kb_place_arg_t;

static void kb_set_place (uint32_t cp, int col, void *arg)
{
  const kb_place_arg_t *pa = (const kb_place_arg_t *) arg;

  const int id = kb_id_of (cp);

  if (id < 0) return;

  uint8_t *slot = &kb_place[(((size_t) pa->layout * (size_t) kb_nkey) + (size_t) id) * 2];

  if (slot[0] == 0)
    slot[0] = PCFG_KB_AT (pa->row, col);
  else if (slot[1] == 0)
    slot[1] = PCFG_KB_AT (pa->row, col);

  kb_known[id] |= (uint64_t) 1u << pa->layout;
}

static void pcfg_kb_build (void)
{
  /* The live set is a uint64_t mask, so sixty-four is structural rather than a budget. A
   * table that outgrew it used to lose its last layouts here without a word, and the CI job
   * that regenerates the table would not notice either: it diffs the file against the
   * generator, and both sides agree. */

  if (pcfg_kb_layout_cnt > PCFG_KB_MAXLAYOUTS)
  {
    fprintf (stderr,
             "hpcfg: the layout table holds %d layouts and this build carries %d of them; "
             "walks typed on the rest will not be detected\n",
             pcfg_kb_layout_cnt, PCFG_KB_MAXLAYOUTS);
  }

  kb_nlay = (pcfg_kb_layout_cnt < PCFG_KB_MAXLAYOUTS) ? pcfg_kb_layout_cnt : PCFG_KB_MAXLAYOUTS;

  /* Pass one: every codepoint every layout names, sorted, deduplicated, numbered. */

  int cap = 0;

  for (int l = 0; l < kb_nlay; l++)
    for (int r = 0; pcfg_kb_layouts[l].rows[r].plain != NULL; r++)
    {
      cap += (int) strlen (pcfg_kb_layouts[l].rows[r].plain);

      if (pcfg_kb_layouts[l].rows[r].shifted != NULL)
        cap += (int) strlen (pcfg_kb_layouts[l].rows[r].shifted);
    }

  uint32_t *seen = (uint32_t *) malloc ((size_t) cap * sizeof (uint32_t));

  /* Said out loud rather than left to be inferred from a ruleset with no K sections. The
   * tables used to be compile-time arrays that could not fail. Now a run that cannot build
   * them still trains, and every keyboard walk in the corpus is re-tokenised as Alpha and
   * Digit fragments with nothing anywhere saying why. */

  if (seen == NULL)
  {
    fprintf (stderr, "hpcfg: the keyboard layouts would not fit in memory, so no walk will be "
                     "detected in this run\n");

    return;
  }

  kb_nkey = 0;

  for (int l = 0; l < kb_nlay; l++)
    for (int r = 0; pcfg_kb_layouts[l].rows[r].plain != NULL; r++)
    {
      kb_row_each (pcfg_kb_layouts[l].rows[r].plain, kb_gather, seen);
      kb_row_each (pcfg_kb_layouts[l].rows[r].shifted, kb_gather, seen);
    }

  qsort (seen, (size_t) kb_nkey, sizeof (uint32_t), kb_cp_cmp);

  int n = 0;

  for (int i = 0; i < kb_nkey; i++)
    if ((i == 0) || (seen[i] != seen[i - 1])) seen[n++] = seen[i];

  kb_nkey = n;

  /* The generator counted the same thing at build time and emitted it. Reading it back is
   * what turns a constant nothing consulted into a check on the decode: the table is C string
   * literals with escapes in them, and a change to how the generator splits those would
   * shorten a row here and nowhere else - the CI job diffs the generator against the file,
   * never against what C reads out of it. Only complained about when both layout sets are
   * whole, since a truncated table legitimately holds fewer. */

  if ((kb_nlay == pcfg_kb_layout_cnt) && (kb_nkey != pcfg_kb_key_cnt))
  {
    fprintf (stderr,
             "hpcfg: the layout table names %d distinct keys and %d were read back from it; "
             "src/pcfg_keyboard_tables.c and tools/gen_keyboards.py have come apart\n",
             pcfg_kb_key_cnt, kb_nkey);
  }

  memset (kb_id_ascii, 0, sizeof (kb_id_ascii));

  kb_hi_cnt = 0;

  for (int i = 0; i < kb_nkey; i++)
    if (seen[i] >= 128) kb_hi_cnt++;

  kb_hi_cp = (uint32_t *) malloc ((size_t) (kb_hi_cnt ? kb_hi_cnt : 1) * sizeof (uint32_t));
  kb_hi_id = (uint16_t *) malloc ((size_t) (kb_hi_cnt ? kb_hi_cnt : 1) * sizeof (uint16_t));

  kb_place = (uint8_t *) calloc ((size_t) kb_nlay * (size_t) kb_nkey * 2, sizeof (uint8_t));
  kb_known = (uint64_t *) calloc ((size_t) kb_nkey, sizeof (uint64_t));
  kb_step = (uint64_t *) calloc ((size_t) kb_nkey * (size_t) kb_nkey, sizeof (uint64_t));

  if ((kb_hi_cp == NULL) || (kb_hi_id == NULL) || (kb_place == NULL) || (kb_known == NULL) || (kb_step == NULL))
  {
    fprintf (stderr, "hpcfg: the keyboard layouts would not fit in memory, so no walk will be "
                     "detected in this run\n");

    free (seen);
    free (kb_hi_cp);
    free (kb_hi_id);
    free (kb_place);
    free (kb_known);
    free (kb_step);

    kb_hi_cp = NULL;
    kb_hi_id = NULL;
    kb_place = NULL;
    kb_known = NULL;
    kb_step = NULL;

    kb_nkey = 0;

    return;
  }

  int hi = 0;

  for (int i = 0; i < kb_nkey; i++)
  {
    if (seen[i] < 128)
    {
      kb_id_ascii[seen[i]] = (uint16_t) (i + 1); /* 0 means "not a key" */
    }
    else
    {
      kb_hi_cp[hi] = seen[i];
      kb_hi_id[hi] = (uint16_t) i;

      hi++;
    }
  }

  free (seen);

  /* Pass two: where each key sits on each layout. */

  for (int l = 0; l < kb_nlay; l++)
  {
    for (int r = 0; pcfg_kb_layouts[l].rows[r].plain != NULL; r++)
    {
      kb_place_arg_t pa = { l, r };

      kb_row_each (pcfg_kb_layouts[l].rows[r].plain, kb_set_place, &pa);
      kb_row_each (pcfg_kb_layouts[l].rows[r].shifted, kb_set_place, &pa);
    }
  }

  /* Pass three: from each key to the eight around it, per layout.
   *
   * The grid is filled by walking the rows again rather than by reading kb_place, because a
   * layout may name the same codepoint on two keys - jcuken-ru has '/' on the shifted home
   * row and again at the left of the bottom row, and seven layouts do something like it. A
   * key holds one place, so reading it back would put that codepoint at whichever the second
   * pass wrote last and quietly cut every walk through the other one. */

  for (int l = 0; l < kb_nlay; l++)
  {
    /* The ids at each coordinate: a place can hold the plain key and the shifted one. */
    uint16_t at[16][16][2];
    int nat[16][16];

    memset (nat, 0, sizeof (nat));

    kb_grid_arg_t ga = { at, nat, 0 };

    for (int r = 0; pcfg_kb_layouts[l].rows[r].plain != NULL; r++)
    {
      ga.row = r;

      kb_row_each (pcfg_kb_layouts[l].rows[r].plain, kb_set_grid, &ga);
      kb_row_each (pcfg_kb_layouts[l].rows[r].shifted, kb_set_grid, &ga);
    }

    for (int r = 0; r < 16; r++)
    {
      for (int x = 0; x < 16; x++)
      {
        for (int k = 0; k < nat[r][x]; k++)
        {
          const uint16_t c = at[r][x][k];

          for (int dr = -1; dr <= 1; dr++)
          {
            for (int dx = -1; dx <= 1; dx++)
            {
              if ((dr == 0) && (dx == 0)) continue; /* a key is not its own step */

              const int nr = r + dr;
              const int nx = x + dx;

              if ((nr < 0) || (nr > 15) || (nx < 0) || (nx > 15)) continue;

              for (int j = 0; j < nat[nr][nx]; j++)
                kb_step[((size_t) c * (size_t) kb_nkey) + at[nr][nx][j]] |= (uint64_t) 1u << l;
            }
          }
        }
      }
    }
  }
}

static void pcfg_kb_init (void)
{
  /* Once for the process: "if (done) return; done = 1;" lets a second thread in
   * before the first has finished, and passwords lose their keyboard section. */
  hp_once (&pcfg_kb_once, pcfg_kb_build);
}

/* Whether a run that is adjacent all the way is also worth recording.
 *
 * A walk is a shape a hand makes, and the runs that are not walks are words that happen to
 * be adjacent. The two are told apart by the shape, not by the language: a hand going
 * somewhere does not turn back on itself and does not press the same key twice, while
 * "were", "kiki" and "pop" do exactly that, and "drew" and "fred" turn twice in three
 * steps. That is what the seven word blacklist was standing in for, and a blacklist of
 * seven English words says nothing about the eight other alphabets the layouts now carry.
 *
 * The character classes are counted by codepoint. Counting them by byte called every
 * Cyrillic and accented letter a symbol, so a Russian home row run scored two classes
 * while its English equivalent scored one - the rule was admitting and refusing the same
 * shape depending on the alphabet it was written in.
 */

/* The shape is asked of every layout that agreed the whole way, not of one of them.
 *
 * A key sits at a different row and column on each layout, so the same run bends on one and
 * runs straight on another: "asdfg" is the home row on qwerty and a corner on azerty, and
 * "qsdfg" is exactly the other way round. Measuring on the lowest bit of the mask made the
 * verdict depend on the order of a generated table - moving azerty to index 0 rejected the
 * qwerty home row - which is not a property of the password. A run is a walk if it is a walk
 * on any of the layouts that hold it, which is the same "any layout" the adjacency test
 * already uses. */

static const uint8_t *kb_places (int l, int id)
{
  return &kb_place[(((size_t) l * (size_t) kb_nkey) + (size_t) id) * 2];
}

/*
 * The direction of every step of a run, with the hand pinned to the place it actually
 * reached.
 *
 * Eleven keys over seven of the thirty-six layouts type one codepoint from two places -
 * colemak's '-' sits at both (0,11) and the LSGT key at (3,0), and jcuken-ru, jcuken-by,
 * qwerty-ro, bds-bg, greek-gr and jis-jp each have their own. The walk test used to look up
 * both places of both keys at every step, so a run could be measured across two positions of
 * the same key: ")-ZX" on colemak read as ")" to "-" at (0,11), then "-" at (3,0) to "Z",
 * three rows away, and came out a straight four-key walk with no turns. Of the 114 four-key
 * runs through a doubled key that the test accepted, 72 had no hand path at all.
 *
 * Returns false when a step is not adjacent, which is the caller's "not a walk on this
 * layout".
 */

static bool kb_dirs (int l, const int *ids, int keys, uint8_t from, int8_t *dr, int8_t *dx)
{
  uint8_t cur = from;

  for (int i = 1; i < keys; i++)
  {
    const uint8_t *pb = kb_places (l, ids[i]);

    bool got = false;

    for (int k = 0; (k < 2) && (got == false); k++)
    {
      if (pb[k] == 0) continue;

      const int tr = PCFG_KB_ROW (pb[k]) - PCFG_KB_ROW (cur);
      const int tx = PCFG_KB_COL (pb[k]) - PCFG_KB_COL (cur);

      if ((tr >= -1) && (tr <= 1) && (tx >= -1) && (tx <= 1) && ((tr != 0) || (tx != 0)))
      {
        dr[i] = (int8_t) tr;
        dx[i] = (int8_t) tx;

        cur = pb[k];

        got = true;
      }
    }

    if (got == false) return false;
  }

  return true;
}

/* The shape one direction sequence makes: few enough turns for its length, or a strict
 * alternation of two directions and nothing else. Both read the same sequence, which is why
 * it is derived once above rather than twice here. */

static bool kb_shape_of (const int8_t *dr, const int8_t *dx, int keys)
{
  int turns = 0;

  int pdr = 2, pdx = 2; /* no previous direction; a step never moves by two */

  for (int i = 1; i < keys; i++)
  {
    if ((pdr != 2) && ((dr[i] != pdr) || (dx[i] != pdx))) turns++;

    pdr = dr[i];
    pdx = dx[i];
  }

  if ((turns * 2) <= (keys - PCFG_KB_MIN)) return true;

  /* A zigzag turns on every key and is still a walk. "1q2w3e4r" steps down, right-and-up,
   * down, right-and-up: two directions and nothing else, alternating. That is a hand going
   * somewhere as much as a straight row is, and the length rule above can never admit it -
   * it was recorded before this filter was rewritten and came out as eight one-character
   * sections after.
   *
   * The words this lets in are the ones that wander, and wandering is what the alternation
   * test refuses: "drew" turns twice but its directions are A then B then B, not A B A B. */

  if (keys >= 6)
  {
    int adr = 2, adx = 2, bdr = 2, bdx = 2;

    bool zigzag = true;

    for (int i = 1; (i < keys) && (zigzag == true); i++)
    {
      /* The odd steps take one direction and the even steps the other, and there is no
       * third: a step that matches neither, or that matches the wrong one of the two, ends
       * it. */

      if ((i % 2) == 1)
      {
        if (adr == 2)
        {
          adr = dr[i];
          adx = dx[i];
        }
        else if ((dr[i] != adr) || (dx[i] != adx))
          zigzag = false;
      }
      else
      {
        if (bdr == 2)
        {
          bdr = dr[i];
          bdx = dx[i];
        }
        else if ((dr[i] != bdr) || (dx[i] != bdx))
          zigzag = false;
      }
    }

    if ((zigzag == true) && (bdr != 2) && ((adr != bdr) || (adx != bdx))) return true;
  }

  return false;
}

/*
 * Both places the first key could be typed from are tried, and the rest of the run follows
 * the hand from whichever one it started on. Pinning is the safe direction: a run this
 * refuses only loses a walk, while one it wrongly admits puts a K section in the grammar
 * for a hand movement nobody made.
 */

static bool kb_shape_ok (int l, const int *ids, int keys)
{
  const uint8_t *p0 = kb_places (l, ids[0]);

  int8_t dr[PCFG_KB_RUN_MAX], dx[PCFG_KB_RUN_MAX];

  for (int s = 0; s < 2; s++)
  {
    if (p0[s] == 0) continue;

    if (kb_dirs (l, ids, keys, p0[s], dr, dx) == false) continue;

    if (kb_shape_of (dr, dx, keys) == true) return true;
  }

  return false;
}

static bool pcfg_kb_worth_it (const char *run, int len, uint64_t live)
{
  if (live == 0) return false;

  int ids[PCFG_KB_RUN_MAX];

  int keys = 0;

  /* Asked inside the walk that is already decoding, rather than over the same bytes again. */

  bool digits_only = true;

  for (int at = 0; (at < len) && (keys < PCFG_KB_RUN_MAX);)
  {
    uint32_t cp;

    const int adv = utf8_decode (run + at, len - at, &cp);

    if (adv == 0) break;

    const int id = kb_id_of (cp);

    if (id < 0) return false;

    ids[keys++] = id;

    if (utf8_is_digit (cp) == 0) digits_only = false;

    at += adv;
  }

  if (keys < PCFG_KB_MIN) return false;

  /* A run of nothing but digits is a digit run, whatever shape it makes. The number row is
   * one straight line, so "123456" and "0987" are adjacent by construction and the shape
   * test cannot tell them from a walk - the old filter said so with two hardcoded rules
   * about "123" at either end. The Digits section already models these, and it models them
   * better: it carries the whole distribution rather than one terminal. Anything that mixes
   * a digit with a letter or a symbol - "1qaz", "1qazxsw2" - is still a walk. */

  {
    if (digits_only == true) return false;
  }

  /* A key pressed twice is not a hand going somewhere. It catches "were", "kiki" and
   * "pop" without naming them, and it catches the same shape in every alphabet. */

  for (int i = 1; i < keys; i++)
    for (int j = 0; j < i; j++)
      if (ids[i] == ids[j]) return false;

  /* And a hand that turns on almost every key is not walking either. The direction of a step
   * is the row and column it moves by, and a turn is a step whose direction is not the one
   * before it. */

  for (int l = 0; l < kb_nlay; l++)
    if ((live & ((uint64_t) 1u << l)) && (kb_shape_ok (l, ids, keys) == true)) return true;

  return false;
}

/* Every walk in a password, left to right.
 *
 * The walk steps codepoints and records bytes. The four key minimum is a count of keys,
 * because one key is one to four bytes, while start and len stay byte quantities: the
 * tokenizer tags the password by byte and would otherwise mark the wrong ones.
 */
int pcfg_keyboard_walks (const char *pw, int pwlen, pcfg_kb_walk_t *walks, int max_walks)
{
  pcfg_kb_init ();

  if (kb_nkey == 0) return 0;

  if (pwlen < PCFG_KB_MIN) return 0;

  int found = 0;

  int at = 0;   /* where this run began, in bytes */
  int keys = 0; /* and how many keys it holds, which is not the same number */

  int prev = -1;

  uint64_t live = 0;

  int i = 0;

  while (i < pwlen)
  {
    uint32_t cp;

    const int adv = utf8_decode (pw + i, pwlen - i, &cp);

    if (adv == 0) break;

    const int id = kb_id_of (cp);

    /* One AND, whatever the layout count: each bit of live is a layout that has agreed
     * with every step so far, and a run lives while any of them still does. */

    const uint64_t next = ((id >= 0) && (prev >= 0))
                              ? (live & kb_step[((size_t) prev * (size_t) kb_nkey) + (size_t) id])
                              : 0;

    if (next != 0)
    {
      live = next;

      keys++;
    }
    else
    {
      if ((keys >= PCFG_KB_MIN) && (found < max_walks) && (pcfg_kb_worth_it (pw + at, i - at, live) == true))
      {
        walks[found].start = at;
        walks[found].len = i - at;

        found++;
      }

      at = i;
      keys = (id >= 0) ? 1 : 0;
      live = (id >= 0) ? kb_known[id] : 0u;
    }

    prev = id;

    i += adv;
  }

  if ((keys >= PCFG_KB_MIN) && (found < max_walks) && (pcfg_kb_worth_it (pw + at, pwlen - at, live) == true))
  {
    walks[found].start = at;
    walks[found].len = pwlen - at;

    found++;
  }

  return found;
}
