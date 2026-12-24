# Draft design: keep the statement, derive the rest

Status: draft. Step 1, the tree, works as a prototype in
[prototype/tree](../prototype/tree/README.md); nothing is shipped or removed.
Production figures are kept out of this file. Once built, fold it into [DESIGN.md](DESIGN.md).

## Theory

Compression is how this design understands an application: a short description
that still fits what was seen has found out how the application works. Every part
below rests on one of these.

| Theory | What it says | What it decides here |
|---|---|---|
| **Minimum description length** (Rissanen) | The best model has the fewest bits for itself plus the bits to single out what was seen among all it allows | What counts as the same question. Too many rules and too loose rules are paid on one scale, so no "2 rules" or "3 days" |
| **Occam's bound** (Blumer and others) | The shorter a rule set that fits what was seen, the fewer later statements it gets wrong, as long as traffic stays alike | Why to compress at all: fewer wrong blocks, not less storage |
| **Partial order** (abstract interpretation, Cousot) | A statement that can only return less than an approved one adds no power | What may be allowed without a rule: `covers()` |
| **Gold's theorem** | Examples of normal use alone never show that a rule is too wide | A known question never allows. Only a person widens. Attacks are part of every score |
| **Good-Turing** | The chance that the next statement is new is about the number of statements seen once, divided by all runs | When learning is done |

It also says why the statement has to be kept. A hash is made to look random, and
what looks random can't be compressed: **nothing can be learned from a hash.**

## The fault in the house

The firewall keeps a statement's hash, which can't be undone, and a text for
display, which is cut and has lost its types. The statement itself is thrown
away. So every idea about statements had to keep something of its own:

| Idea | Columns | On the plan |
|---|---|---|
| Checks, candidates | `traits` | a carrier |
| Templates, parents | `base`, `filters` | a carrier |
| "A list also allows one item" | | a carrier |
| Containment | `frame`, `parts` | a carrier |

Each also needed a parameter in three functions, an upgrade script, and learning
all over again. The next idea would too.

**So keep the statement once, and derive everything else from it.**

## Architecture

    PostgreSQL's tree --READ--> our tree --hash--> digest --KEEP--> a rule? run
                                   |                                    no:
                                   +--THINK--> question, parts, marks --+
                                                                        v
               what is known (KEEP) ---------------------------------> DECIDE
                                                                        v
                                                          run, report or block

| Room | Its one job | It sees | Files | Swappable |
|---|---|---|---|---|
| **Read** | Make our tree, the digest and the list of things used | PostgreSQL's trees, catalogs | `fingerprint.c`, `facts.c`, `plancarry.c` | no |
| **Keep** | Remember what was approved and seen | The table, shared memory | `store.c`, `worker.c` | no |
| **Think** | Our tree in, opinions out | Our tree only | the rules module | **yes** |
| **Decide** | Findings and mode in, action out | Numbers only | `decide.c` | no |
| **Speak** | Hooks, log, counts, SQL | | `sql_firewall.c`, `functions.c` | no |

House rules:

1. **What identifies a rule belongs to the core. What is an opinion may be
   swapped.**
2. Only Read knows PostgreSQL's structures, so version differences stop there.
3. Think has no side effects, catalogs or settings. It runs without a server.
4. **What is matched depends only on what was hashed.** So it is the same for the
   same digest, in every database, and can be kept by digest.
5. Nothing derived is the only copy.
6. A new idea is a function in Think. What it finds becomes rows, filled in from
   the trees. No column, no carrier, no relearning. An idea that needs more has to
   say what it replaces.

`decide.c` is the model: 46 lines, no side effects, every combination tested.

Row, column or nothing:

| Kind of data | Kept as | Examples |
|---|---|---|
| A fact that stands alone and is looked up by itself | A row in `objects` | table, function, **question** |
| The statement, whose parts mean nothing without their nesting | One value, whole | `tree` |
| An extract of one rule | Nothing, until something needs it. Then it is filled in from the tree | `frame`, `parts` |

## Our tree

The walk that makes the digest already writes the whole statement, through six
small functions, and then drops it. Record the same walk with its boundaries:

- **Stripped of the boundaries, it is what was hashed.** So a tree can always be
  checked against its digest, as in git: named by hash, content kept.
- **Notes** hold what the catalogs said at that moment: this function is volatile,
  this is a view. Stripping drops them too, so **no exact digest changes**. The
  digest does not cover them and they go stale: the prototype found the same
  digest with other notes after a function was changed. So by rule 4 they serve
  only the marks a person reads, never a match.
- **No values.** Constants are left out, as in the display text. A statement that
  calls a sensitive function is hashed with its values, so its tree is not kept
  and it is matched exactly, as today.
- **Derived once per digest and session,** kept as `base` and `filters` are today.
  Every plan carries the result, whether or not there is a rule. So a cached plan
  still has its question if its rule is deleted later.
- **Kept only when a statement is stored.** One whose cached plan has no tree is
  stored without, and gets it when it is next planned.
- **The walker is compiled twice** from one source, with and without recording. A
  test for "am I recording?" made the ordinary digest 12% slower; two copies cost
  nothing measurable.
- **Small enough.** On the regression suite half are under 533 bytes and 99% under
  13 kB, or 2.3 kB compressed. Making one takes 16 us, the digest alone 3.6.
- **One column, `tree`,** in `statements`. `base`, `filters` and `traits` go, and
  `frame` and `parts` are not added now. In shared memory only until saved.
- Rules learned before get their tree when they next run in `learning`.

## The rules module

Keep it, and change what it is given. Today `assess()` gets PostgreSQL's own
tree. That makes it a second walker, ties it to a server version, and means its
answers can't be worked out again for a rule already stored.

    typedef struct FwRules
    {
        int                abi;
        const char        *build;
        const char *const *marks;      /* names, for a person */
        /* question, frame, parts and marks of a tree; false if it has none.
           Only the marks may look at notes. */
        bool  (*derive) (const uint8 *tree, int len, FwDerived *out);
        /* the rule that covers stmt, or -1 */
        int   (*covers) (const FwDerived *stmt,
                         const FwDerived *const *rules, int count);
    } FwRules;

- **A swap loses nothing.** After the new file is installed, a function fills in
  the new version's questions from the stored trees, in one transaction. Nothing
  is relearned.
- **Two versions can live side by side.** The version is part of a question's
  digest. Old sessions match the old rows until they end, new ones the new rows.
  Until an owner has rows of its version, the check stays silent.
- **Workers still never open the module.** They only copy rows.
- **The plan carries what `derive()` made as one piece,** so a new idea needs
  nothing there.
- **`covers()` needs no notes.** It has to know which items of a rule may be left
  out. Instead of asking whether a function is volatile, only plain columns may.
- **The scorer is the same code,** compiled on its own and run over exported
  trees. A scorer written separately can disagree with the firewall unnoticed.
- **Without a usable module** rules, `unknown_table`, `unknown_function` and
  `unknown_utility` work as they do now. Nothing is covered, and `guard` blocks
  if it was told to use `unknown_question`.
- **Gone:** `assess(Query)`, `keys()`, the "unassessed" state, and the walks in
  `traits.c` and `risk.c`.

## One owner per question

Two things are added, the tree and `unknown_question`. Six are removed.

| Question | Owner | Removed |
|---|---|---|
| Was exactly this approved? | The rule | |
| Is it about something new? | `unknown_table`, `_function`, `_column`, `_utility` | **Sealing**, with `seal_after_days` |
| Does it ask something new? | `unknown_question` | `constant_or`, `constant_and`, `union`, `listed_function` **as reasons to block** |
| May it run in `enforcing` without a rule? | `covers()` | **Templates** and **parents** |
| What should a person read? | `review` | **`candidates`**, with "3 days" and "3 roles" |
| How often did a check fire? | `sql_firewall_checks` | **`sql_firewall_stat`** |

What is lost:

- In `enforcing`, a write with a new mix of filters needs its own rule.
- Filters that rules share can't be approved unless a statement ran with only
  those. Approving that statement covers the narrower ones.
- `guard` no longer picks up new columns by itself; `unknown_column` does not
  block by default.

Kept on purpose:

- **The pattern checks as marks** on learned rules. While learning, everything is
  new, so only they can point out a suspicious rule.
- **`no_where`**, also as a blocker. An application may empty one table and not
  another, so the question can be known.
- **Both `covers()` and questions.** One permits in `enforcing` and must never be
  too wide; the other refuses in `guard` and must rarely be wrong.

## What a question is

An application asks few questions about many things. "These columns of a table,
by a value" is one question, whatever the table. It is our tree without names of
tables and columns (a column keeps only the number of its table), the number of
plain columns, operand types, and repeated equal conditions.

Whether a column is a key does not count. Telling keys apart made the description
longer and stopped little more, and it would have needed a note.

A known question is a row in `objects`, like a known table: `action` is
`question` and the name is its digest. Learning, approving, loading and the limit
work as they do for tables. The rows are only an index and can be rebuilt from
the trees.

Deleting a rule leaves its question known, as it leaves its tables. **Refusing**
one removes the question, unless another approved rule asks it. Otherwise an
attack learned by mistake would stay a known question.

The definition is the one with the shortest description, worked out by the scorer
and never in the server. The shortest is not the safest, so a known question
**never allows** anything.

| Injected change | Stopped in `guard`? |
|---|---|
| `OR 1=1`, `UNION`, an added subquery, `=` turned into `>` or `LIKE`, `LIMIT` removed | Yes, unless the application asks that too |
| `WHERE` or one condition removed, `OR` with a condition in use | Mostly |
| More columns | By `unknown_column`, if the application does not use them |
| One condition swapped for another in use | Mostly not |
| Another user's ID | No. Use row-level security |

## When learning is done

- The Good-Turing estimate, from `calls` in `sql_firewall_statements`, which start
  again with the server.
- New questions per day, from `first_used` in `objects`.
- The calendar still counts: no estimate made on the 10th knows about a job that
  runs on the 31st.

## Where the theory can fail

Each part makes a prediction that step 3 checks.

| Prediction | If it is wrong |
|---|---|
| The definition with the shortest description tells later statements from attacks better than the rule list and than `guard` today | No questions |
| Nothing that `covers()` allows returns what its rule could not | No containment: `enforcing` is exact rules only |
| The Good-Turing estimate matches the share of new statements the next day | Learning ends by the calendar |

## Steps

| # | Step | Go on if |
|---|---|---|
| 1 | Prototype the tree. **Done** | All 206,971 statements with a tree, planned on 15 to 19, hash to their digest once stripped. `base` and `filters` can be worked out from it |
| 2 | **A release that only keeps trees** | Approved statements cost no more, but for one tree per digest and session |
| 3 | The scorer. Check the predictions, settle what a question is, and `covers()` against templates | They hold, and new questions dry up. Proposed: on the last day, under 10% of new statements on known tables ask one |
| 4 | One release: the module reads trees, the six go with their columns | All tests, and a fixed file of attacks |
| 5 | `unknown_question` report only, then one role in `guard` | A person can read what it reports |

Step 2 is urgent and does not depend on the rest: what is learned without trees
has to be learned again for any later idea. If step 3 fails, questions are
dropped, and steps 2 and 4 are still worth doing.

## Open questions

1. **The largest tree to keep.** The regression suite has one of 80 kB. Set the
   limit from an application's statements; above it a statement is matched
   exactly.
2. **The limit.** Questions share the 20,000 known objects with tables and
   functions, and count twice during a swap.
3. **The list of actions** in `objects` is fixed by a `CHECK`. Widening it once is
   easy; should it be dropped, so that the next kind needs no upgrade script?
4. **Containment** needs `frame` and `parts` for each rule, and these do not stand
   alone. Decide when `enforcing` is near: the trees can fill them in then. The
   `containment` branch adds them as columns now, and a released column is hard to
   take back, so decide before that branch is released.
5. **Views.** Is a view one table, or the question inside it? The hashed part says
   which subquery is a view: from 16 on by its kind, on 15 by the view's own two
   entries at the head of its list of tables. So no note is needed, but the two
   forms have to give the same question.
6. **Marks** must take casts through text, `current_user` and the like, and
   `nextval` as changing: they have no note.
