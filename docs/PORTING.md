# Porting Policy

We port real code from upstream projects (not just ideas). Because the product is
now **GPL-3.0-or-later**, we can copy from permissive **and** GPL sources. The only
hard blockers are licenses that forbid derivatives.

## Rules (per port)

1. **Check the license first** (read the repo's LICENSE, not the README badge —
   flightsim's badge-vs-LICENSE mismatch is why we verify).
2. **Allowed to copy**: MIT, BSD, Apache-2.0, GPLv2-or-later, GPLv3, LGPL, MPL.
   → Copy/translate the code, keep upstream copyright/license notices in the file
   header, and add an entry to `THIRD-PARTY-NOTICES.md`. For Apache-2.0, also note
   modifications (Apache §4).
3. **Not allowed to copy**: **No-Derivatives** (CC BY-ND, e.g. flightsim) and
   proprietary/all-rights-reserved. → Re-implement the *technique* clean-room from
   public specs; never from their code or text.
4. **Cross-language** (Go/Python/C → Rust) is translation, still a derivative work:
   the same attribution rules apply.
5. Put upstream license texts under `licenses/<project>-<LIC>.txt`.
6. Reference checkouts live **outside** this repo (`../rst-traffic-refs/`) so they
   are never committed here.

## Note on the GPLv3 relicense

Copying GPL code (Conpot GPLv2-or-later, OpenPLC GPLv3, lib60870 GPLv3) requires the
combined work to be GPL. That is now the case. MIT/BSD/Apache-2.0 deps and ports
remain compatible under GPLv3 (one-way). CC BY-ND stays off-limits regardless.

## Workflow

`clone (shallow, outside repo) → read LICENSE → translate into src/ with header
attribution → add THIRD-PARTY-NOTICES entry + license text → build + validate
against the tool in ROADMAP.md → done`.
