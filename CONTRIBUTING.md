# Contributing

## Branches
- `main` is protected: always working, only changed through Pull Requests.
- Each member works on their own branch, named `<name>/<feature>`:
  - `hamd/evidence-loader`, `ahmed/registry-parser`, `hafsah/chrome-history`, `ali/timeline-view`
- Keep branches short-lived (a few days). Pull from `main` often:
  ```
  git checkout main && git pull
  git checkout ahmed/registry-parser && git merge main
  ```

## Pull Requests
1. Push your branch and open a PR into `main`.
2. Link the issue it closes (`Closes #12`).
3. At least **one other member** reviews and approves. Hamd reviews anything that touches
   `uea/core/` (especially `artifact.py`, the shared format).
4. Tests must pass: `pytest`.
5. Squash-merge, then delete the branch.

## Rules
- **Never commit evidence images, case databases, or real personal data.** `.gitignore` blocks
  common formats, but check `git status` before committing.
- Parsers must only *read* evidence. Never write to an image or source file.
- Every parser returns `list[Artifact]` (see `uea/core/artifact.py`). Do not invent your own format.
- Timestamps are timezone-aware and in UTC.
- Add at least one test per parser in `tests/` using a small sample file (put tiny, non-sensitive
  samples in `tests/data/`).

## Commit messages
Short, present tense: `Add prefetch parser`, `Fix UTC conversion in Chrome history`.

## Task tracking
Work is tracked as GitHub Issues on the Projects board (To do / In progress / Review / Done).
Assign yourself, move the card when you start.
