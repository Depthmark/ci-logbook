# Documentation site

The source of [depthmark.io/ci-logbook](https://depthmark.io/ci-logbook/), built with [Hugo](https://gohugo.io/) and the [kit](https://github.com/Depthmark/depthmark.github.io/tree/main/kit) that every Depthmark site shares: header, footer, fonts, colours and the [Hextra](https://imfing.github.io/hextra/) theme. `deploy-github-page.yml` publishes it on every push to `main` that touches `docs/` or the released version.

## Edit a page

1. Change the English page under `content/en/`. English is the source.
2. Make the same change to the French page at the same path under `content/fr/`, keeping its headings and their `{#id}` anchors. It stays marked `translationStatus: pending-review` until a French reader has reviewed it.
3. Run `make docs-serve`, and read the result at <http://localhost:1313/ci-logbook/>.
4. Run `make docs-check`, and fix what it reports: a broken build, link or anchor, a page without its translation, or a dash or hype word that the writing rules refuse.

The chart's test in kind runs the pod of `content/en/operations/read-a-stored-log.md`, so that page stays right.

## Change the look

The header, footer, fonts, colours and icons are the kit's, and change there. To try a local copy of it here:

```bash
make docs-serve SITE_KIT="$HOME/path/to/depthmark.github.io/kit"
```

Once it is merged, move the pin and commit `go.mod` and `go.sum`:

```bash
cd docs && hugo mod get github.com/Depthmark/depthmark.github.io/kit@main
```
