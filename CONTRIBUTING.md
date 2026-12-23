# Contributing

## Set up

You need Python 3.10 or later and Node 22 or later, on macOS or Linux.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
npm ci --ignore-scripts
```

## Check your change

```sh
ruff check . && ruff format --check . && mypy && npm run check
pytest
```

The full test suite takes one to two minutes. `pytest tests/test_inject.py tests/test_model.py`
takes a few seconds and covers the injected code.

## Rules

- **Nothing leaves loopback.** Any change to `src/rebindproof/inject/` needs a test that shows
  what is refused.
- **No false alarms.** Every guard called `right` in `bench/guards/` must pass every scenario.
  A new scenario also needs one `wrong` guard that only it, or few others, catch.
- **Say what was observed.** The report may state which lookup answered what and where the
  connection went. It must not guess what the author of the code intended.
- **The injected files stay free of dependencies**, because they run inside other people's programs.
- **No weaknesses of third-party packages** in issues, commits, tests or documents until they are
  fixed and published. See [SECURITY.md](SECURITY.md).

## Where things are

[docs/how-it-works.md](docs/how-it-works.md) explains the parts and the event log.
[docs/ENGINEERING_JOURNAL.md](docs/ENGINEERING_JOURNAL.md) records what was tried and rejected.
