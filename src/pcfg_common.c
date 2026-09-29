/**
 * Author......: Gabriele "matrix" Gristina
 * License.....: MIT
 *
 * UTF-8 in and out, and what Unicode says a codepoint is.
 */

#include <errno.h>
#include <string.h>
#include "pcfg_common.h"

/* How many bytes the leading byte claims, 1 where it claims nothing. */
/* clang-format off */
static const unsigned char utf8_claims[256] =
{
  /* 0x00 - 0x7f: one byte, itself */
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,

  /* 0x80 - 0xbf: continuations, which lead nothing */
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
  1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,

  /* 0xc0 - 0xdf: two */
  2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2, 2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,

  /* 0xe0 - 0xef: three */
  3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,

  /* 0xf0 - 0xf7: four; 0xf8 and up lead nothing */
  4,4,4,4,4,4,4,4, 1,1,1,1,1,1,1,1
};
/* clang-format on */

/* What the leading byte keeps of itself, by sequence length. */
static const unsigned char utf8_lead_mask[5] = { 0x00, 0xff, 0x1f, 0x0f, 0x07 };

int utf8_decode (const char *s, int len, uint32_t *cp)
{
  if (len <= 0) return 0;

  const unsigned char c = (unsigned char) s[0];

  const int want = utf8_claims[c];

  /* Claiming more than is left is claiming nothing: the byte stands for itself. */
  if ((want == 1) || (want > len))
  {
    *cp = c;

    return 1;
  }

  /* Nor does a lead byte whose continuations are not continuations. Masking them
   * in regardless is how "senor" lost its o: latin-1 puts an ASCII letter after
   * every accented one, and 0xF1 0x6F 0x72 came out a codepoint of its own. */
  for (int i = 1; i < want; i++)
  {
    if (((unsigned char) s[i] & 0xc0) != 0x80)
    {
      *cp = c;

      return 1;
    }
  }

  uint32_t v = c & utf8_lead_mask[want];

  for (int i = 1; i < want; i++) v = (v << 6) | ((unsigned char) s[i] & 0x3f);

  /* An overlong form spells a codepoint in more bytes than it needs, and this is the
   * only decoder in the trainer that used to take one. hp_is_utf8 () refuses them, so
   * a value admitted here failed the test applied to it on the way out: 0xC0 0xB5 came
   * in as one digit 5 and went to Digits/1.txt as two bytes, and one such value in a
   * corpus turns the whole ruleset's declared encoding to latin-1. The two have to
   * agree on what UTF-8 is. Surrogates and anything past U+10FFFF go the same way. */

  static const uint32_t utf8_least[5] = { 0, 0, 0x80, 0x800, 0x10000 };

  if (v < utf8_least[want])
  {
    *cp = c;

    return 1;
  }

  if ((v > 0x10ffff) || ((v >= 0xd800) && (v <= 0xdfff)))
  {
    *cp = c;

    return 1;
  }

  *cp = v;

  return want;
}

/*
 * Whether a value is strictly UTF-8: overlong forms, surrogates and anything past U+10FFFF
 * are not.
 *
 * It asks utf8_decode () rather than repeating it. That decoder returns the width only for a
 * sequence that is strictly valid and returns 1 with the raw lead byte for everything else,
 * so "advanced one byte over a byte at or above 0x80" is exactly "not UTF-8". Written out a
 * second time it was two lead-byte tables, two continuation tests and two sets of minimum
 * codepoint constants, and the comment on the decoder says why that matters: the two were
 * caught disagreeing about 0xC0 0xB5, and one such value turns a whole ruleset's declared
 * encoding to latin-1. Checked against the old form over every sequence of one to three
 * bytes and every four byte sequence with a lead in 0xF0-0xFF, 285.278.464 in all, plus the
 * nine the hashcat review turned on: no disagreement.
 */

bool hp_is_utf8 (const char *s, int n)
{
  for (int at = 0; at < n;)
  {
    uint32_t cp;

    const int adv = utf8_decode (s + at, n - at, &cp);

    if (adv == 0) return false;

    if ((adv == 1) && ((unsigned char) s[at] >= 0x80)) return false;

    at += adv;
  }

  return true;
}

/* The lead byte of each length, and how far its payload is shifted. */
static const unsigned char utf8_lead_bits[5] = { 0, 0x00, 0xc0, 0xe0, 0xf0 };

int utf8_encode (char *buf, uint32_t cp)
{
  const int n = (cp < 0x80) ? 1 : ((cp < 0x800) ? 2 : ((cp < 0x10000) ? 3 : 4));

  /* Tail first, six bits at a time, then the lead over what is left. */
  for (int i = n - 1; i > 0; i--)
  {
    buf[i] = (char) (0x80 | (cp & 0x3f));

    cp >>= 6;
  }

  buf[0] = (char) (utf8_lead_bits[n] | cp);

  return n;
}

/*
 * The same codepoint, written back in the width it arrived in.
 *
 * A lone high byte decodes as a codepoint of its own value, and encoding that
 * value canonically widens it to two bytes: a latin-1 corpus came out of the
 * trainer as UTF-8, so the terminal no longer matched the password the hash
 * was built from, and the grammar disagreed with the Markov model, which keeps
 * the corpus bytes. Only a one-byte arrival needs saying: from two bytes up,
 * every case mapping this trainer applies stays inside its own length class.
 *
 * A mapping that leaves the byte behind gets the canonical form instead of a
 * truncated one: lowering never does it, but uppercasing does - the 0xFF of a
 * latin-1 corpus is U+0178 in capitals, and 0x78 is the letter x.
 */
int utf8_encode_width (char *buf, uint32_t cp, int width)
{
  if ((width == 1) && (cp > 0x7f) && (cp <= 0xff))
  {
    buf[0] = (char) cp;

    return 1;
  }

  return utf8_encode (buf, cp);
}

int utf8_cplen (const char *s, int bytelen)
{
  int at = 0, n = 0;

  while (at < bytelen)
  {
    uint32_t cp;

    const int adv = utf8_decode (s + at, bytelen - at, &cp);

    if (adv == 0) break;

    at += adv;
    n++;
  }

  return n;
}

static int in_ranges (const hp_range_t *r, size_t cnt, uint32_t cp)
{
  size_t lo = 0, hi = cnt;

  while (lo < hi)
  {
    const size_t mid = lo + ((hi - lo) / 2);

    if (cp < r[mid].lo)
      hi = mid;
    else if (cp > r[mid].hi)
      lo = mid + 1;
    else
      return 1;
  }

  return 0;
}

static uint32_t map_case (const hp_casemap_t *m, size_t cnt, uint32_t cp)
{
  size_t lo = 0, hi = cnt;

  while (lo < hi)
  {
    const size_t mid = lo + ((hi - lo) / 2);

    if (cp < m[mid].from)
      hi = mid;
    else if (cp > m[mid].from)
      lo = mid + 1;
    else
      return m[mid].to;
  }

  return cp;
}

/*
 * The eight letters windows-1252 puts where Unicode keeps C1 controls.
 *
 * A latin-1 or cp1252 corpus arrives as single bytes, and a lone high byte
 * decodes as the codepoint of its own value, so the S-caron of "Simon" reaches
 * the classifier as U+008A - a control, and the word breaks in two around it.
 * Nothing writes a C1 control into a password, so reading these eight as the
 * letters the byte stands for costs nothing and keeps the word whole.
 *
 *   0x83 f-hook   0x8A S-caron  0x8C OE   0x8E Z-caron
 *   0x9A s-caron  0x9C oe       0x9E z-caron  0x9F Y-diaeresis
 */
static int cp1252_is_letter (uint32_t cp)
{
  switch (cp)
  {
    case 0x83:
    case 0x8a:
    case 0x8c:
    case 0x8e:
    case 0x9a:
    case 0x9c:
    case 0x9e:
    case 0x9f: return 1;
  }

  return 0;
}

int utf8_is_alpha (uint32_t cp)
{
  if (cp < 0x80) return (((cp | 0x20) >= 'a') && ((cp | 0x20) <= 'z')) ? 1 : 0;

  if (cp < 0xa0) return cp1252_is_letter (cp);

  return in_ranges (hp_letter_ranges, hp_letter_ranges_cnt, cp);
}

/*
 * A combining mark belongs to the letter in front of it.
 *
 * Decomposed text spells an accented letter as the plain letter followed by a
 * mark, and Thai, Devanagari and Arabic write their vowels that way by design.
 * A mark is not a letter, so a run of letters that kept the letter test alone
 * ended at every diacritic: "resume" in NFD became three Alpha runs with two
 * Other sections between them, and the password sank in the guess order.
 *
 * It continues a run. It does not open one. A mark with no letter in front of
 * it is not a word, and it stays where it lands.
 */
int utf8_is_mark (uint32_t cp)
{
  if (cp < 0x300) return 0;

  return in_ranges (hp_mark_ranges, hp_mark_ranges_cnt, cp);
}

int utf8_is_digit (uint32_t cp)
{
  if (cp < 0x80) return ((cp >= '0') && (cp <= '9')) ? 1 : 0;

  return in_ranges (hp_digit_ranges, hp_digit_ranges_cnt, cp);
}

int utf8_is_upper (uint32_t cp)
{
  if (cp < 0x80) return ((cp >= 'A') && (cp <= 'Z')) ? 1 : 0;

  if (cp < 0xa0) return ((cp == 0x8a) || (cp == 0x8c) || (cp == 0x8e) || (cp == 0x9f)) ? 1 : 0;

  return in_ranges (hp_upper_ranges, hp_upper_ranges_cnt, cp);
}

/* The four cased pairs of the block, in the same single bytes cp1252 has them. */
uint32_t utf8_to_lower (uint32_t cp)
{
  if (cp < 0x80) return ((cp >= 'A') && (cp <= 'Z')) ? cp + 32 : cp;

  if (cp < 0xa0)
  {
    if ((cp == 0x8a) || (cp == 0x8c) || (cp == 0x8e)) return cp + 0x10;
    if (cp == 0x9f) return 0xff;

    return cp;
  }

  return map_case (hp_tolower_map, hp_tolower_map_cnt, cp);
}

uint32_t utf8_to_upper (uint32_t cp)
{
  if (cp < 0x80) return ((cp >= 'a') && (cp <= 'z')) ? cp - 32 : cp;

  if (cp < 0xa0)
  {
    if ((cp == 0x9a) || (cp == 0x9c) || (cp == 0x9e)) return cp - 0x10;

    return cp;
  }

  return map_case (hp_toupper_map, hp_toupper_map_cnt, cp);
}

/*
 * How many terminal columns a codepoint takes.
 *
 * A report aligned by counting bytes comes out crooked the moment a value is not
 * ASCII, and counting codepoints is only right until a value is CJK: a column of
 * numbers that lines up on latin-1 slides by one per Thai character and by two per
 * ideograph. So the cell is measured in columns, which is what the terminal draws.
 *
 * Mn and Me take none - they hang off the character in front. Mc does take one, a
 * Devanagari matra being the obvious case, which is why the zero-width table is not
 * the mark table. The wide ranges are the East Asian Wide and Fullwidth blocks plus
 * the emoji planes, listed rather than generated because that is the whole of what a
 * password corpus puts in a report.
 */
int hp_dispw (uint32_t cp)
{
  if (cp < 0x300) return 1; /* the common case, and no table lookup for it */

  if (in_ranges (hp_zerow_ranges, hp_zerow_ranges_cnt, cp)) return 0;

  /* East Asian Wide and Fullwidth, plus the emoji that carry that width - and they are not
   * one block: the watch and the ball and the tick sit among the symbols, and the transport,
   * the coloured squares and the newer pictographs are each their own range. Sorted, because
   * in_ranges () binary searches it: an entry out of order is an entry that is never found. */

  static const hp_range_t wide[] = {
    { 0x1100,  0x115f  },
    { 0x231a,  0x231b  },
    { 0x23e9,  0x23ec  },
    { 0x23f0,  0x23f0  },
    { 0x23f3,  0x23f3  },
    { 0x25fd,  0x25fe  },
    { 0x2614,  0x2615  },
    { 0x2648,  0x2653  },
    { 0x267f,  0x267f  },
    { 0x2693,  0x2693  },
    { 0x26a1,  0x26a1  },
    { 0x26aa,  0x26ab  },
    { 0x26bd,  0x26be  },
    { 0x26c4,  0x26c5  },
    { 0x26ce,  0x26ce  },
    { 0x26d4,  0x26d4  },
    { 0x26ea,  0x26ea  },
    { 0x26f2,  0x26f3  },
    { 0x26f5,  0x26f5  },
    { 0x26fa,  0x26fa  },
    { 0x26fd,  0x26fd  },
    { 0x2705,  0x2705  },
    { 0x270a,  0x270b  },
    { 0x2728,  0x2728  },
    { 0x274c,  0x274c  },
    { 0x274e,  0x274e  },
    { 0x2753,  0x2755  },
    { 0x2757,  0x2757  },
    { 0x2795,  0x2797  },
    { 0x27b0,  0x27b0  },
    { 0x27bf,  0x27bf  },
    { 0x2b1b,  0x2b1c  },
    { 0x2b50,  0x2b50  },
    { 0x2b55,  0x2b55  },
    { 0x2e80,  0x303e  },
    { 0x3041,  0x4dbf  },
    { 0x4e00,  0xa4cf  },
    { 0xa960,  0xa97f  },
    { 0xac00,  0xd7a3  },
    { 0xf900,  0xfaff  },
    { 0xfe10,  0xfe19  },
    { 0xfe30,  0xfe6f  },
    { 0xff00,  0xff60  },
    { 0xffe0,  0xffe6  },
    { 0x1f0cf, 0x1f0cf },
    { 0x1f18e, 0x1f18e },
    { 0x1f191, 0x1f19a },
    { 0x1f200, 0x1f64f },
    { 0x1f680, 0x1f6ff },
    { 0x1f7e0, 0x1f7eb },
    { 0x1f7f0, 0x1f7f0 },
    { 0x1f900, 0x1f9ff },
    { 0x1fa70, 0x1faff },
    { 0x20000, 0x3fffd },
  };

  if (in_ranges (wide, sizeof (wide) / sizeof (wide[0]), cp)) return 2;

  return 1;
}

/*
 * One cell of a report: the value as far as it fits, padded out to the width.
 *
 * Truncation lands on a codepoint boundary, never inside one - a cut that leaves
 * half a character behind puts a replacement glyph in the column and the row slides
 * again. A value one column too wide for what is left is dropped whole rather than
 * half drawn.
 */
int hp_fit (char *dst, size_t dstsz, const char *src, int cols)
{
  int at = 0, used = 0;
  size_t di = 0;

  /* Taken once. Asking strlen () for the tail at every codepoint made drawing one report cell
   * quadratic in the value it draws, on values up to 128 bytes and on every row of every
   * table. utf8_cplen () below is the shape the rest of the tree uses. */

  const int slen = (int) strlen (src);

  while (src[at] != '\0')
  {
    uint32_t cp;

    const int adv = utf8_decode (src + at, slen - at, &cp);

    if (adv == 0) break;

    const int w = hp_dispw (cp);

    if ((used + w) > cols) break;
    if ((di + (size_t) adv + 1) > dstsz) break;

    for (int i = 0; i < adv; i++) dst[di++] = src[at + i];

    used += w;
    at += adv;
  }

  while ((used < cols) && ((di + 1) < dstsz))
  {
    dst[di++] = ' ';
    used++;
  }

  dst[di] = '\0';

  return (int) di;
}

void hp_mem_init (hp_mem_t *m, size_t budget)
{
  m->budget = (int64_t) budget;
  m->used = 0;
  m->parent = NULL;
}

void hp_mem_share (hp_mem_t *m, hp_mem_t *parent, size_t cap)
{
  m->budget = (int64_t) cap;
  m->used = 0;
  m->parent = parent;
}

/* Taking room, or being told there is none. */
static bool hp_mem_take_one (hp_mem_t *m, int64_t want)
{
  if (m->budget == 0) return true;

  int64_t now = __atomic_load_n (&m->used, __ATOMIC_RELAXED);

  for (;;)
  {
    if ((now + want) > m->budget) return false;

    if (__atomic_compare_exchange_n (&m->used, &now, now + want, true,
                                     __ATOMIC_RELAXED, __ATOMIC_RELAXED) == true) return true;
  }
}

bool hp_mem_take (hp_mem_t *m, size_t bytes)
{
  if (m == NULL) return true;

  const int64_t want = (int64_t) bytes;

  if (hp_mem_take_one (m, want) == false) return false;

  /* The share was there. The total has to be too, or the share goes back. */
  if ((m->parent != NULL) && (hp_mem_take_one (m->parent, want) == false))
  {
    __atomic_fetch_sub (&m->used, want, __ATOMIC_RELAXED);

    return false;
  }

  return true;
}

void hp_mem_give (hp_mem_t *m, size_t bytes)
{
  if (m == NULL) return;

  if (m->budget != 0) __atomic_fetch_sub (&m->used, (int64_t) bytes, __ATOMIC_RELAXED);

  if (m->parent != NULL) hp_mem_give (m->parent, bytes);
}

int64_t hp_mem_used (const hp_mem_t *m)
{
  if (m == NULL) return 0;

  return __atomic_load_n (&m->used, __ATOMIC_RELAXED);
}

/* Closing a file that was written, and saying whether it actually got there. */
int hp_fclose_w (FILE *f, const char *path)
{
  if (f == NULL) return 1;

  const bool bad = (ferror (f) != 0);
  const int rc = fclose (f);

  if ((bad == false) && (rc == 0)) return 0;

  fprintf (stderr, "hpcfg: writing \"%s\" did not finish: %s\n", path,
           (errno != 0) ? strerror (errno) : "the file is short");

  return 1;
}

/* A count with the digits grouped, always by a dot: the locale would vary it. */
const char *hp_group (int64_t v, char *out, size_t n)
{
  char raw[32];

  const int len = snprintf (raw, sizeof (raw), "%" PRId64, v);

  size_t o = 0;

  for (int i = 0; i < len; i++)
  {
    if ((i > 0) && (((len - i) % 3) == 0) && ((o + 1) < n)) out[o++] = '.';

    if ((o + 1) < n) out[o++] = raw[i];
  }

  out[o] = 0;

  return out;
}

/* The report bar, in ASCII, between two pipes so the column has edges. */
void hp_bar_block (char *buf, size_t buf_size, double percentage, int width)
{
  /* NaN compares false against everything, so the two clamps below let it through and the
   * conversion to int that follows is undefined. It arrives here as 0.0 / 0.0 whenever a
   * table's peak is zero - every counted entry carrying an empty value, which the readers
   * accept. Written as "not greater than" so that NaN takes the first branch. */

  if (!(percentage > 0.0)) percentage = 0.0;
  if (percentage > 100.0) percentage = 100.0;

  int filled = (int) (((percentage / 100.0) * width) + 0.5);

  if (filled > width) filled = width;

  buf[0] = '|';

  size_t pos = 1;

  for (int i = 0; (i < width) && ((pos + 2) < buf_size); i++)
  {
    buf[pos++] = (i < filled) ? '#' : '-';
  }

  buf[pos++] = '|';
  buf[pos] = 0;
}
