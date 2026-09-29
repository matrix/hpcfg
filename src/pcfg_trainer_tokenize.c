/**
 * Author......: Gabriele "matrix" Gristina
 * License.....: MIT
 *
 * Password decomposition into typed sections
 */

#include <stdbool.h>
#include <string.h>

#include "pcfg_common.h"

pcfg_words_t *hp_words = NULL;

static inline unsigned char fast_lower (unsigned char c)
{
  return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

/* Context-sensitive patterns (from Go source) - with precomputed lengths */
static const struct
{
  const char *pat;
  int len;
} context_pats[] = {
  { ";p",   2 },
  { ":p",   2 },
  { "*0*",  3 },
  { "#1",   2 },
  { "No.1", 4 },
  { "no.1", 4 },
  { "No.",  3 },
  { "i<3",  3 },
  { "I<3",  3 },
  { "<3",   2 },
  { "Mr.",  3 },
  { "mr.",  3 },
  { "MR.",  3 },
  { "MS.",  3 },
  { "Ms.",  3 },
  { "ms.",  3 },
  { "Mz.",  3 },
  { "mz.",  3 },
  { "MZ.",  3 },
  { "St.",  3 },
  { "st.",  3 },
  { "Dr.",  3 },
  { "dr.",  3 }
};

const char *context_patterns[] = {
  ";p", ":p", "*0*", "#1",
  "No.1", "no.1", "No.", "i<3", "I<3", "<3",
  "Mr.", "mr.", "MR.",
  "MS.", "Ms.", "ms.",
  "Mz.", "mz.", "MZ.",
  "St.", "st.",
  "Dr.", "dr."
};

int n_context_patterns = sizeof (context_patterns) / sizeof (context_patterns[0]);
#define N_CONTEXT_PATS (sizeof (context_pats) / sizeof (context_pats[0]))

/* TLD list - with precomputed lengths */
/* Whether the label a dot starts is a top level domain.
 *
 * The table used to be sixty-eight entries tried one at a time with strstr () against the
 * whole password, which had two faults and one cost. It cut an address inside its own TLD,
 * because ".in" is listed before ".info" and the first hit won. It knew none of the other
 * thirteen hundred delegations, so anything at .network or .photography went unrecognised;
 * and it walked the password sixty-eight times.
 *
 * The dot is found first and the label after it is looked up, which is one binary search
 * over the whole of IANA's list. A TLD is letters only, so a label that holds anything else
 * is not one and the search is never entered.
 */

static int hp_tld_len (const char *s, int len, int dot)
{
  int n = 0;

  while (((dot + 1 + n) < len) && (n <= pcfg_tld_maxlen))
  {
    const unsigned char c = (unsigned char) s[dot + 1 + n];

    /* Letters, digits and the hyphen: an internationalised TLD is delegated in its punycode
     * form, and xn--vermgensberatung-pwb is as real as .com. A label holding anything else
     * is not a TLD and the lookup below is never entered. */

    const bool ok = (((c >= 'a') && (c <= 'z')) || ((c >= '0') && (c <= '9')) || (c == '-'));

    if (ok == false) break;

    n++;
  }

  if ((n < 2) || (n > pcfg_tld_maxlen)) return 0;

  /*
   * The whole label, and nothing shorter. Walking `want` down from n asked instead whether
   * the label *starts* with a delegation, and 248 of the 1438 entries are two letters, so
   * "smithers" matched ".sm" and "commander" matched ".com". The character after the match
   * was the only thing that had rejected those, and it went with the strstr () loop this
   * replaced, so "john.smithers" became the host "john.sm" and the password lost its whole
   * grammar contribution. Measured on the 169.190 rockyou passwords holding a dot: 24.4 per
   * cent of their base structures.
   *
   * The boundary needs no test of its own now. The scan above stops at the first byte that
   * is not a letter, a digit or a hyphen, so a label matched in full is a label that ends
   * where the match ends.
   */

  int lo = 0, hi = pcfg_tld_cnt - 1;

  while (lo <= hi)
  {
    const int mid = (lo + hi) / 2;

    int c = strncmp (pcfg_tlds[mid], s + dot + 1, (size_t) n);

    /* An entry whose first n characters match but that carries more is GREATER than the
     * label, which stops here. */

    if ((c == 0) && (pcfg_tlds[mid][n] != '\0')) c = 1;

    if (c < 0)
      lo = mid + 1;
    else if (c > 0)
      hi = mid - 1;
    else
      return n;
  }

  return 0;
}

static inline int make_type (char *buf, char prefix, int num)
{
  buf[0] = prefix;
  if (num < 10)
  {
    buf[1] = '0' + num;
    buf[2] = '\0';
    return 2;
  }
  if (num < 100)
  {
    buf[1] = '0' + num / 10;
    buf[2] = '0' + num % 10;
    buf[3] = '\0';
    return 3;
  }
  buf[1] = '0' + num / 100;
  buf[2] = '0' + (num / 10) % 10;
  buf[3] = '0' + num % 10;
  buf[4] = '\0';
  return 4;
}

static inline void set_section (pcfg_token_t *s, char *value, int vlen,
                                char prefix, int num)
{
  s->value = value;
  s->vlen = vlen;
  s->cp_len = num;
  make_type (s->type, prefix, num);
}

static inline void set_section_str (pcfg_token_t *s, char *value, int vlen,
                                    const char *type, int cp_len)
{
  s->value = value;
  s->vlen = vlen;
  s->cp_len = cp_len;
  int i = 0;
  while (type[i] && i < PCFG_MAXTYPE - 1)
  {
    s->type[i] = type[i];
    i++;
  }
  s->type[i] = '\0';
}

/* The case mask of an alpha section: one U/L per codepoint, not per byte. */
void build_case_mask (const char *alpha, int bytelen, char *mask)
{
  int mi = 0, i = 0;
  while (i < bytelen)
  {
    uint32_t cp;
    int n = utf8_decode (alpha + i, bytelen - i, &cp);
    if (n == 0) break;
    mask[mi++] = utf8_is_upper (cp) ? 'U' : 'L';
    i += n;
  }
  mask[mi] = '\0';
}

/* The reader's own walk over the tokens: one slot each, two for an A, and room
 * for two demanded before every one. A structure this accepts the reader does. */
bool hp_structure_fits (const pcfg_token_t *sects, int nsects)
{
  int nslot = 0, total = 0;

  for (int i = 0; i < nsects; i++)
  {
    if ((nslot + 2) > PCFG_MAXSLOT) return false;

    nslot++;

    const char ty = sects[i].type[0];

    if (ty == PCFG_ST_ALPHA) nslot++;

    /* X and Y say nothing about their entries, so the reader leaves them out too. */
    if ((ty != PCFG_ST_CONTEXT) && (ty != PCFG_ST_YEAR)) total += sects[i].cp_len;
  }

  return (total <= PCFG_MAXPWLEN);
}

/* No C entries, added at generation time, and no W or E, which are not guessable. */
void build_base_structure (pcfg_token_t *sects, int nsects, char *out, int outlen)
{
  int pos = 0;
  for (int i = 0; i < nsects && pos < outlen - PCFG_MAXTYPE; i++)
  {
    if (sects[i].type[0] == PCFG_ST_EMAIL || sects[i].type[0] == PCFG_ST_WEBSITE)
    {
      out[0] = '\0';
      return;
    }

    int len = strlen (sects[i].type);
    memcpy (out + pos, sects[i].type, len);
    pos += len;
  }
  out[pos] = '\0';
}

/* The same walk, keeping the E and W a base structure may not have. */
void build_raw_structure (pcfg_token_t *sects, int nsects, char *out, int outlen)
{
  int pos = 0;

  for (int i = 0; i < nsects && pos < outlen - PCFG_MAXTYPE; i++)
  {
    int len = strlen (sects[i].type);
    memcpy (out + pos, sects[i].type, len);
    pos += len;
  }

  out[pos] = '\0';
}

/* Byte tags for marking detected patterns before the main scan. */
#define TAG_NONE 0
#define TAG_YEAR 1
#define TAG_CTX 2
#define TAG_KBD 3
#define TAG_EMAIL 4
#define TAG_WEB 5

/* Two tags for keyboard walks, used alternately. */
#define TAG_KBD_B 6
#define IS_KBD(t) (((t) == TAG_KBD) || ((t) == TAG_KBD_B))

/* Looks for @provider.tld. Returns the end position, or -1. */
static int detect_email_in (const char *pw, int pwlen, char *lower,
                            int *email_start, int *email_end,
                            char *provider, int *provlen)
{
  char *at = memchr (pw, '@', pwlen);
  if (!at) return 0;
  char *dot = memchr (pw, '.', pwlen);
  if (!dot) return 0;

  for (int i = 0; i < pwlen; i++)
    lower[i] = fast_lower ((unsigned char) pw[i]);
  lower[pwlen] = '\0';

  /* Every dot, and the label it starts. The rightmost that is a TLD is the address's, so
   * the scan runs to the end rather than stopping at the first hit. */

  for (int dot_at = pwlen - 3; dot_at >= 1; dot_at--)
  {
    if (lower[dot_at] != '.') continue;

    const int tlen_only = hp_tld_len (lower, pwlen, dot_at);

    if (tlen_only == 0) continue;

    const int tlen = tlen_only + 1; /* the dot belongs to the span the rest of this expects */

    int tld_pos = dot_at;
    int end_pos = tld_pos + tlen;

    int at_pos = -1;
    for (int j = tld_pos - 1; j >= 0; j--)
    {
      if (lower[j] == '@')
      {
        at_pos = j;
        break;
      }
    }
    if (at_pos < 0) continue;

    /* The provider is the whole domain, the TLD included: "gmail.com", not
     * "gmail" - a list of second-level names is not what the format records. */
    *provlen = end_pos - at_pos - 1;
    if (*provlen <= 0 || *provlen >= 256) continue;
    memcpy (provider, lower + at_pos + 1, *provlen);
    provider[*provlen] = '\0';

    *email_start = 0;
    *email_end = end_pos;
    return 1;
  }
  return 0;
}

/* Looks for domain.tld, with an optional http/www prefix. */
static int detect_website_in (const char *pw, int pwlen, char *lower,
                              int *web_start, int *web_end,
                              char *host, int *hostlen,
                              char *prefix, int *pfxlen)
{
  if (!memchr (pw, '.', pwlen)) return 0;

  for (int i = 0; i < pwlen; i++)
    lower[i] = fast_lower ((unsigned char) pw[i]);
  lower[pwlen] = '\0';

  for (int dot_at = pwlen - 3; dot_at >= 1; dot_at--)
  {
    if (lower[dot_at] != '.') continue;

    const int tlen_only = hp_tld_len (lower, pwlen, dot_at);

    if (tlen_only == 0) continue;

    const int tlen = tlen_only + 1;

    int tld_pos = dot_at;
    int end_pos = tld_pos + tlen;

    while (end_pos < pwlen)
    {
      unsigned char c = (unsigned char) lower[end_pos];
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
          c == '.' || c == '-' || c == '_' || c == '/' || c == '?' ||
          c == ':' || c == '#' || c == '=' || c == '&' || c == '%')
        end_pos++;
      else
        break;
    }

    int dom_start = 0;
    for (int j = tld_pos - 1; j >= 0; j--)
    {
      if (lower[j] == '.' || lower[j] == '/' || lower[j] == ':' || lower[j] == ' ')
      {
        dom_start = j + 1;
        break;
      }
    }

    *hostlen = tld_pos + tlen - dom_start;
    if (*hostlen <= 0 || *hostlen >= 256) continue;
    memcpy (host, lower + dom_start, *hostlen);
    host[*hostlen] = '\0';

    *pfxlen = 0;
    *web_start = dom_start;
    /* The prefix is matched at its own length, not at one fixed offset. Looking for "http"
     * seven bytes back is only where it sits for "http://" plus a host: https:// puts it
     * eight back, http://www. eleven, https://www. twelve. So every other form failed the
     * outer test, and the "www." it should have carried was written out as a host of its
     * own. Longest first, so https://www. is not read as https://. */

    static const struct
    {
      const char *s;
      int n;
    } hp_webpfx[] = {
      { "https://www.", 12 },
      { "http://www.",  11 },
      { "https://",     8  },
      { "http://",      7  },
      { "www.",         4  },
    };

    for (int q = 0; q < (int) (sizeof (hp_webpfx) / sizeof (hp_webpfx[0])); q++)
    {
      const int n = hp_webpfx[q].n;

      if (dom_start < n) continue;

      if (strncmp (lower + dom_start - n, hp_webpfx[q].s, (size_t) n) != 0) continue;

      *web_start = dom_start - n;
      *pfxlen = n;

      memcpy (prefix, hp_webpfx[q].s, (size_t) n);

      prefix[n] = '\0';

      break;
    }

    *web_end = end_pos;
    return 1;
  }
  return 0;
}

int pcfg_tokenize (char *pw, int pwlen, pcfg_token_t *sects, int maxsects,
                   unsigned char *tag, char *lower, hp_seen_t *seen)
{
  if (seen != NULL)
  {
    seen->provlen = 0;
    seen->hostlen = 0;
    seen->pfxlen = 0;
  }

  if (pwlen <= 0 || maxsects <= 0 || pwlen >= PCFG_MAXLINE) return 0;

  memset (tag, TAG_NONE, pwlen);

  /* Email first: an address is the strongest shape in a password. */
  int em_start, em_end, provlen;
  char provider[256];
  if (detect_email_in (pw, pwlen, lower, &em_start, &em_end, provider, &provlen))
  {
    int ok = 1;
    for (int j = em_start; j < em_end; j++)
      if (tag[j] != TAG_NONE)
      {
        ok = 0;
        break;
      }
    if (ok)
    {
      for (int j = em_start; j < em_end; j++)
        tag[j] = TAG_EMAIL;

      /* Only a span actually taken counts: one the keyboard pass owns is not one. */
      if ((seen != NULL) && (provlen > 0))
      {
        memcpy (seen->provider, provider, (size_t) provlen);
        seen->provlen = provlen;
      }
    }
  }

  int wb_start, wb_end, hostlen, pfxlen;
  char host[256], pfx[64];
  if (detect_website_in (pw, pwlen, lower, &wb_start, &wb_end, host, &hostlen, pfx, &pfxlen))
  {
    int ok = 1;
    for (int j = wb_start; j < wb_end; j++)
      if (tag[j] != TAG_NONE)
      {
        ok = 0;
        break;
      }
    if (ok)
    {
      for (int j = wb_start; j < wb_end; j++)
        tag[j] = TAG_WEB;

      if ((seen != NULL) && (hostlen > 0))
      {
        memcpy (seen->host, host, (size_t) hostlen);
        seen->hostlen = hostlen;

        if (pfxlen > 0)
        {
          memcpy (seen->prefix, pfx, (size_t) pfxlen);
          seen->pfxlen = pfxlen;
        }
      }
    }
  }

  /* Keyboard walks, last of the three and over the untagged regions.
   *
   * An address is a far stronger signal than four adjacent keys, and it used to lose to
   * one: "u@host.property" holds "erty", which is the qwerty row, so the keyboard pass
   * claimed those bytes and the email pass found its span already taken and gave up - the
   * whole address came out as five fragments. A walk that lands inside an address or a URL
   * is not a walk, so it is dropped rather than allowed to cut one up.
   */

  pcfg_kb_walk_t walks[16];

  const int nwalks = pcfg_keyboard_walks (pw, pwlen, walks, 16);

  for (int w = 0; w < nwalks; w++)
  {
    bool free_span = true;

    for (int j = walks[w].start; (j < walks[w].start + walks[w].len) && (free_span == true); j++)
      if (tag[j] != TAG_NONE) free_span = false;

    if (free_span == false) continue;

    const unsigned char t = (w & 1) ? TAG_KBD_B : TAG_KBD;

    for (int j = walks[w].start; j < walks[w].start + walks[w].len; j++)
      tag[j] = t;
  }

  /* All four bytes have to be free, not just the first: checking one and writing
   * four overwrote the keyboard pass and stranded the tail of its walk. */
  for (int j = 0; j + 3 < pwlen; j++)
  {
    if (tag[j] != TAG_NONE) continue;
    if ((pw[j] == '1' && pw[j + 1] == '9') ||
        (pw[j] == '2' && pw[j + 1] == '0'))
    {
      if (pw[j + 2] >= '0' && pw[j + 2] <= '9' &&
          pw[j + 3] >= '0' && pw[j + 3] <= '9')
      {
        if (j > 0 && pw[j - 1] >= '0' && pw[j - 1] <= '9') continue;
        if (j + 4 < pwlen && pw[j + 4] >= '0' && pw[j + 4] <= '9') continue;

        if ((tag[j + 1] != TAG_NONE) || (tag[j + 2] != TAG_NONE) || (tag[j + 3] != TAG_NONE)) continue;

        tag[j] = tag[j + 1] = tag[j + 2] = tag[j + 3] = TAG_YEAR;
      }
    }
  }

  /* Context-sensitive patterns. Scanning all of them cost a memcmp per pattern
   * per position. A presence bitmap built in one pass skips those whose first
   * byte is absent. Order is unchanged, so the tagging is identical. */
  bool ctx_seen[256];
  memset (ctx_seen, 0, sizeof (ctx_seen));
  for (int j = 0; j < pwlen; j++) ctx_seen[(unsigned char) pw[j]] = true;

  for (int p = 0; p < (int) N_CONTEXT_PATS; p++)
  {
    const char *pat = context_pats[p].pat;
    int plen = context_pats[p].len;
    if (!ctx_seen[(unsigned char) pat[0]]) continue;
    for (int j = 0; j + plen <= pwlen; j++)
    {
      if (pw[j] != pat[0]) continue;
      if (tag[j] != TAG_NONE) continue;
      if (memcmp (&pw[j], pat, plen) == 0)
      {
        if (pat[0] == '#' && pat[1] == '1' && j + plen < pwlen &&
            pw[j + plen] >= '0' && pw[j + plen] <= '9')
          continue;
        int ok = 1;
        for (int k = 0; k < plen; k++)
          if (tag[j + k] != TAG_NONE)
          {
            ok = 0;
            break;
          }
        if (!ok) continue;
        for (int k = 0; k < plen; k++)
          tag[j + k] = TAG_CTX;
        break;
      }
    }
  }

  int nsects = 0;
  int i = 0;

  while (i < pwlen && nsects < maxsects - 1)
  {
    const int before = i;

    if (tag[i] == TAG_YEAR)
    {
      /* Consume the run, rather than assuming the four bytes are there. */
      const int start = i;

      while ((i < pwlen) && (tag[i] == TAG_YEAR)) i++;

      const int ylen = i - start;

      if (ylen == 4)
      {
        set_section_str (&sects[nsects], &pw[start], 4, "Y1", 1);
      }
      else
      {
        set_section (&sects[nsects], &pw[start], ylen, 'D', ylen);
      }

      nsects++;
    }
    else if (tag[i] == TAG_CTX)
    {
      int start = i;
      while (i < pwlen && tag[i] == TAG_CTX) i++;
      set_section_str (&sects[nsects], &pw[start], i - start, "X1", 1);
      nsects++;
    }
    else if (IS_KBD (tag[i]))
    {
      /* Four is the minimum for a walk, where the section is made and not tagged. */
      const unsigned char t = tag[i];
      const int start = i;

      while (i < pwlen && tag[i] == t) i++;

      const int klen = i - start;

      /* The span is bytes and the section number is characters, and they part company the
       * moment a walk is not ASCII: six Cyrillic keys are twelve bytes, and writing K12
       * sends the value to Keyboard/12.txt and tells a reader the token contributes twelve
       * characters. Both are wrong by the same six. */

      const int kcp = utf8_cplen (&pw[start], klen);

      if (kcp >= 4)
      {
        set_section (&sects[nsects], &pw[start], klen, 'K', kcp);
        nsects++;
      }
      else
      {
        for (int k = start; k < i; k++) tag[k] = TAG_NONE;
        i = start;
      }
    }
    else if (tag[i] == TAG_EMAIL)
    {
      int start = i;
      while (i < pwlen && tag[i] == TAG_EMAIL) i++;
      set_section_str (&sects[nsects], &pw[start], i - start, "E", 0);
      nsects++;
    }
    else if (tag[i] == TAG_WEB)
    {
      int start = i;
      while (i < pwlen && tag[i] == TAG_WEB) i++;
      set_section_str (&sects[nsects], &pw[start], i - start, "W", 0);
      nsects++;
    }
    else
    {
      uint32_t cp;
      int cpn = utf8_decode (pw + i, pwlen - i, &cp);
      if (cpn == 0)
      {
        i++;
        continue;
      }

      if (utf8_is_alpha (cp))
      {
        /* The run carries the marks that hang off its letters: a decomposed
         * accent, a Thai vowel sign, a Devanagari matra. Opening on one is what
         * it does not do, and the entry test above is the letter alone. */
        int start = i;
        while (i < pwlen && tag[i] == TAG_NONE)
        {
          int n = utf8_decode (pw + i, pwlen - i, &cp);
          if (n == 0 || (!utf8_is_alpha (cp) && !utf8_is_mark (cp))) break;
          i += n;
        }
        int alen = i - start;
        int cpcount = utf8_cplen (pw + start, alen);

        /* A run long enough to be two words is offered to the word set, in as many
         * pieces as a reader could seat. A split that would not fit is no split. */
        int parts[PCFG_MAXSLOT / 2];
        int nparts = 0;
        /* The splitter's own minimum, not a literal that assumed the default --mw-len-min:
         * with a smaller one it was never asked about runs that are two of the user's words. */
        if (hp_words && (cpcount >= pcfg_multiword_min_split (hp_words)))
          nparts = pcfg_multiword_parse (hp_words, &pw[start], alen, parts, PCFG_MAXSLOT / 2);

        if (nparts > 1)
        {
          int off = start;
          for (int p = 0; p < nparts && nsects < maxsects - 1; p++)
          {
            int pcp = utf8_cplen (pw + off, parts[p]);
            set_section (&sects[nsects], &pw[off], parts[p], 'A', pcp);
            nsects++;
            off += parts[p];
          }
        }
        else
        {
          set_section (&sects[nsects], &pw[start], alen, 'A', cpcount);
          nsects++;
        }
      }
      else if (utf8_is_digit (cp))
      {
        /* The entry test looks at the codepoint, so the run must too: a byte test
         * let a non-ASCII digit in and out without advancing i, forever. */
        int start = i;
        while (i < pwlen && tag[i] == TAG_NONE)
        {
          int n = utf8_decode (pw + i, pwlen - i, &cp);
          if (n == 0 || !utf8_is_digit (cp)) break;
          i += n;
        }
        int dlen = i - start;
        set_section (&sects[nsects], &pw[start], dlen, 'D', utf8_cplen (pw + start, dlen));
        nsects++;
      }
      else
      {
        int start = i;
        while (i < pwlen && tag[i] == TAG_NONE)
        {
          int n = utf8_decode (pw + i, pwlen - i, &cp);
          if (n == 0)
          {
            i++;
            continue;
          }
          if (utf8_is_alpha (cp) || utf8_is_digit (cp)) break;
          i += n;
        }
        int ocp = utf8_cplen (pw + start, i - start);
        set_section (&sects[nsects], &pw[start], i - start, 'O', ocp);
        nsects++;
      }
    }

    /* A safety net: every branch above has to advance i. Better to lose a byte. */
    if (i == before)
    {
      /* Skip the whole run, not one byte of it. */
      const unsigned char t0 = tag[i];

      do
      {
        i++;
      } while ((i < pwlen) && (tag[i] == t0));
    }
  }

  return nsects;
}
