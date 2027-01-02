# ChampSim Tracer documentation

The Sphinx project of the documentation. Building it needs none of
QEMU, only Sphinx and two packages:

```sh
pip install sphinx furo myst-parser
make -C contrib/plugins/champsim_tracer/docs html
```

The site is written to `_build/html/index.html` in this directory.
`-W --keep-going` is passed for HTML: every warning is reported, and any
warning fails the build.

| Target | Result |
| --- | --- |
| `make html` | the site, in `_build/html` |
| `make latexpdf`, `make pdf` | the PDF, `_build/latex/champsim_tracer.pdf` |
| `make latex` | the LaTeX sources alone |
| `make linkcheck` | a check of every external link |
| `make clean` | empties `_build` |
| `make help` | the targets Sphinx itself has |

Variables of the Makefile, given on its command line:

| Variable | Default | Use |
| --- | --- | --- |
| `SPHINXBUILD` | `sphinx-build` | a `sphinx-build` that is not on `PATH` |
| `BUILDDIR` | `_build` | output in another directory |
| `SPHINXOPTS` | `-W --keep-going` | options of every target but the PDF |
| `PDFOPTS` | `--keep-going` | options of the PDF, where a LaTeX warning is no error |

## PDF

The PDF is built with XeLaTeX and needs a TeX installation. On Debian
and Ubuntu:

```sh
sudo apt install texlive-xetex texlive-latex-recommended \
                 texlive-fonts-recommended fonts-freefont-otf latexmk
make -C contrib/plugins/champsim_tracer/docs latexpdf
```

`fonts-freefont-otf` carries FreeSerif, the body face; without it the
build stops with a font error. `texlive-fonts-recommended` does not
include it.

## Sources

`index.rst` holds the table of contents, and a page is part of the site
once it is named there. Pages are reStructuredText; Markdown pages are
read too, through MyST, except this file.

`conf.py` sets the rest:

- The HTML theme is Furo, or Alabaster where Furo is not installed.
- `sphinx.ext.autosectionlabel` labels every section with its page's name
  in front, so a section can be linked as `` :ref:`page:Section title` ``.
- `sphinx.ext.intersphinx` resolves references into Python's own
  documentation, which it fetches from docs.python.org.
- `_ext/auto_index.py` adds the names of opcodes, registers, branch
  types and fields to the index.
