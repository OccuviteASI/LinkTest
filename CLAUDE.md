# Working on LinkTest

Rules from Kenton for anyone (Claude included) changing this repo.

## Before building anything: what does it solve?

Do not accept a requested feature or change at face value. Before implementing:

1. **Name the problem.** What goes wrong today, for whom, and how often? If the request does not
   say, ask. "It would be nice" is not a problem yet.
2. **Check it is not already solved.** Does an existing tool or setting cover it? Would a small
   change to one do it?
3. **Push back when it is warranted**, plainly and with the reason:
   - it duplicates something that exists, or belongs in another project (SNMPathy, DiskWorks, KASTR)
   - the cost is out of proportion (hard to test on Windows, needs admin rights or a driver, adds
     a network dependency, adds a setting most people will never touch)
   - a simpler version gets most of the benefit
   - it conflicts with what LinkTest is: a network toolbox for people who are not network
     engineers, that works without installation or admin rights
4. **Propose the smallest thing that solves the stated problem**, say what it will not do, and get
   a yes before building. One clear recommendation, not a menu.
5. **Large batches get split.** If a request is many features at once, agree an order and ship in
   stages; anything that cannot be tested here (most Windows-specific code) is called out as
   unverified rather than folded in quietly.

Bug reports and security fixes are not held up by this: reproduce, fix, say what was wrong.
Pushing back is not refusing: once the problem and the trade-off are clear and Kenton still wants
it, build it.

## Every change

- Bump `VERSION` in `linktest.py` (single source), and update `CHANGELOG.md`, `REQUIREMENTS.md`
  (a row with who asked, when, and how it was verified) and `ARCHITECTURE.md`.
- A version bump on `main` becomes a GitHub release in about two minutes and every copy offers it,
  so `main` must always work. Run `python -m unittest discover -s tests` and the lint line from
  `.github/workflows/release.yml` first. Docs-only commits need no bump and make no release.
- Say exactly what was tested and where (this is usually a Linux cloud session). Windows behaviour
  that was not run on Windows is "untested on Windows", not "works".
- UI text is for non-engineers: plain words, explain the unavoidable technical ones in place.
- The page's scripts (`ui/app.js`, `ui/tools.js`, `ui/toolbox.js`) share one global scope; a name
  declared in two of them stops the later file from loading (there is a test for it).

## Building locally (Kenton's PC)

- Quit LinkTest first (it may be in the tray); PyInstaller cannot overwrite a running exe.
- Builds run one at a time. `dist/` and `bin/*/iperf3*` are git-ignored.
- Normal updates do not need a local build: copies update themselves from the GitHub release.
