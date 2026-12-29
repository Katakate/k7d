# README diagrams

Each diagram is a standalone HTML page (`../<name>.html`) and two
screenshots (`../<name>-dark.png`, `../<name>-light.png`).

`gen_cut.py`, `gen_grpo.py` and `gen_tetra.py` write `<name>/index.html`
next to themselves. `shot3.js` renders a page with Playwright and saves
the dark and light PNGs of one element:

    python3 gen_cut.py
    node shot3.js "$PWD/cut" '#cut' cut

`gen_kvm.py` draws the native time-dilation patch (`kvm.html`):

    python3 gen_kvm.py
    node shot3.js "$PWD/kvm" '#kvm' kvm

`docker-in-vm.html`, `isolation.html` and `sharing.html` are written by
hand. To re-render one, put the part between `<body>` and `</body>` in
`<dir>/index.html` and run `shot3.js` with `'#full'`, `'#iso'` or
`'#share'`.

Third-party projects get their official mark from `logos/` (sources and
trademark notes in `logos/SOURCES.md`): `logo()`, `mark()` and `(label, logo)` items in `pills()` in
SVG, `logo_img()` in the hand-written HTML. Docker asks for a symbol at
least 24 px tall, so marks next to pills and in `docker-in-vm` are 24 px
(a plate adds 3 px a side). Marks are embedded as
`data:` URIs, so rendering needs no network for them.
