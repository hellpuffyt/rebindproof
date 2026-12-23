# How the pictures were made

```sh
python tools/screenshot.py /path/to/chrome-headless-shell
```

The script runs the commands below in the root of the repository, with `rebindproof` on `PATH`, and draws
what they print. Nothing is edited: the verdict words get a color, and lines longer than 82
characters are continued on the next line.

`finding-light.png` and `finding-dark.png`, a guard with a rebinding gap:

```sh
rebindproof --node 'examples/node/naive.mjs#safeFetch' \
    --only rebind/plain | tail -n 15
```

`held-light.png` and `held-dark.png`, a correct guard:

```sh
rebindproof --node 'examples/node/pinned.mjs#safeFetch' \
    --only redirect > report.txt; \
    echo "exit code $?"; tail -n 9 report.txt; rm report.txt
```

`social-preview.png`, 1280 x 640, the output below the title:

```sh
rebindproof --node 'examples/node/naive.mjs#safeFetch' \
    --only rebind/plain | sed -n '11,18p'
```
