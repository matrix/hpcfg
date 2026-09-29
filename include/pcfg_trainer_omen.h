/**
 * Author......: Gabriele "matrix" Gristina
 * License.....: MIT
 *
 * The OMEN escape: the Markov model that covers whatever the grammar does not.
 */

#ifndef PCFG_TRAINER_OMEN_H
#define PCFG_TRAINER_OMEN_H

#include "pcfg_common.h"

#define OMEN_LVL_CNT 512

/* The three ceilings hashcat's feed enforces on what it will read back, so that nothing
 * written here is a row it then drops in silence.
 *
 *   ngram      PCFG_OMEN_MAXNGRAM, 8
 *   length     PCFG_OMEN_MAXK, 56, applied to k = length - clen, and clen is ngram - 1
 *   level      the level table is sized PCFG_OMEN_MAXLVL * 8 + 2, so the last index is 81
 *
 * The length ceiling therefore moves with the model's own ngram, and OMEN_MAX_LEN is what
 * the widest one reaches: it sizes the per length arrays, while omen_max_len () gives the
 * limit that applies to a given model. */

#define OMEN_NGRAM_MIN 2
#define OMEN_NGRAM_MAX 8

/* The alphabet is a set of bytes, so 256 is the most there could ever be, and one of them
 * is the newline every reader breaks a line on. hashcat puts no ceiling of its own here: it
 * never reads alphabet_size back, and interns whatever symbols the level files carry. */

#define OMEN_ALPHA_MIN 2
#define OMEN_ALPHA_MAX 255
#define OMEN_K_MAX 56
#define OMEN_MAX_LEN (OMEN_K_MAX + OMEN_NGRAM_MAX - 1)

/* The deepest keyspace level anything here writes, and the ceiling --omen-level-max is
 * range-checked against. It is hashcat's, so that nothing this writes is a level it then
 * drops: its feed sizes the level table as PCFG_OMEN_MAXLVL * 8 + 2 and skips any level past
 * the last index of it, which is 81. It lives here rather than beside the walk because the
 * option parser has to refuse the same numbers the trainer would clamp. */

#ifndef OMEN_KS_MAXLEVEL
#define OMEN_KS_MAXLEVEL 81
#endif

typedef struct omen omen_t;

/* What the contexts and their index take, which the budget has to include. */
size_t omen_bytes (const omen_t *o);

/* What hashcat allocates to walk this model, which no one knew until it did. */
size_t omen_hashcat_bytes (const omen_t *o, int ksmax);

omen_t *omen_new (int ngram, int alpha_size);
void omen_free (omen_t *o);
int omen_build_alphabet (omen_t *o, const int64_t *byte_freq);

/* Record the frequencies this corpus had, when the alphabet came from another. */
void omen_note_freq (omen_t *o, const int64_t *byte_freq);
void omen_train (omen_t *o, const char *pw, int pwlen, int64_t n);
void omen_threaded (omen_t *o, bool on);
void omen_workers (omen_t *o, int nw);
void omen_ks_max (omen_t *o, int m);
void omen_compat (omen_t *o, bool on);

/* Set when the ruleset is written for Cpcfg. It changes the shape of two files
 * and nothing in the model: see omen_save (). */
void omen_cpcfg (omen_t *o, bool on);
void omen_account (omen_t *o, hp_mem_t *m);
int64_t omen_refused (const omen_t *o);
void omen_smooth (omen_t *o);
int omen_level (omen_t *o, const char *pw, int pwlen);

/* The longest password this model can carry: hashcat drops any length past it. */
int omen_max_len (const omen_t *o);
int64_t omen_contexts (const omen_t *o);
/* The counts the levels were made from, written beside them so two models add. */
int omen_write_counts (const omen_t *o, const char *dir);

/* The model several rulesets add up to, or NULL if the counts cannot be summed. */
omen_t *omen_merge_counts (char **dirs, const double *weight, int nin, bool compat, bool cpcfg);

/* The level files, the keyspace, and what one guess at each level is worth. */
int omen_save (omen_t *o, const char *dir, const int64_t *lvl_counts, int nlevels, int64_t pw_total);

#endif /* PCFG_TRAINER_OMEN_H */
