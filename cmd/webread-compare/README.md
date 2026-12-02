# webread-compare

A dev-only harness for one question: **if `zs_web_read` fetched and converted pages itself instead of
delegating to `markdown.new`, would the model get worse content?**

It runs a URL through both backends and diffs the renderings:

- **ours** — the real `zs_web_read` tool (`internal/tools/webread`), driven through its actual
  `Execute` contract, so what you measure is what a model would receive: SSRF-guarded fetch →
  Content-Type gate → charset → [readability](https://codeberg.org/readeck/go-readability) →
  [html-to-markdown](https://github.com/JohannesKaufmann/html-to-markdown).
- **theirs** — `markdown.new`, the backend the tool used to delegate to (operated by ScrapingAPI Ltd,
  not Cloudflare), kept in [`baseline.go`](./baseline.go) for comparison only.


## Usage

```bash
go run ./cmd/webread-compare https://go.dev/blog/go1.22       # one URL, both backends
go run ./cmd/webread-compare -list cmd/webread-compare/urls.txt -out /tmp/wr   # batch + write files
go run ./cmd/webread-compare -only ours -print <url>          # skip the baseline
go run ./cmd/webread-compare -only ours -allow-private <url>  # disable the SSRF guard
```

`-out` writes `<slug>.ours.md` / `<slug>.theirs.md` per URL so you can diff renderings by eye — which
you should, because the summary table alone will mislead you (see below).

## Reading the output

```
URL                                              OURS     THEIRS    RATIO  NOTES
go.dev/blog/go1.22                               3180       3807    0.84x  links 13/17 code 4/4 hdr 4/5
```

`RATIO` is ours/theirs output bytes. **A low ratio is expected and usually good** — readability strips
nav, cookie banners, and theme switchers that markdown.new happily converts and bills to the payer.
Measured examples: markdown.new emits a literal `<!DOCTYPE html>` on GitHub, `Skip to content` /
`Text settings` / `Minimize to nav` on Ars Technica, and a `Light / Dark / Auto` switcher on IETF
RFCs. Fewer bytes there is the feature.

**`!! OURS THIN` is the only signal that should block the swap.** It means we produced ~nothing on a
page where the incumbent produced real content. Investigate those; ignore the ratio.

Other markers: `links a/b code a/b hdr a/b` — preserved-structure counts, which catch a conversion
that keeps the byte count but drops every link.

## Caveats

- markdown.new allows **500 reads/day/IP** and 429s past it. Runs are sequential; the tool reports a
  429 by name so a throttled run isn't misread as a quality result. Use `-only ours` once the
  baseline has served its purpose.
- The SSRF guard blocks loopback, so `-allow-private` is required to point this at a local server.

## Lifetime

**Delete this once the swap has landed and soaked.** It exists to justify and then de-risk one
migration; it is not a permanent part of the node. It is excluded from the release build (goreleaser
builds `main: .` only).
