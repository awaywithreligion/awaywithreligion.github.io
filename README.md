# Away With Religion

Source for [awaywithreligion.com](https://awaywithreligion.com), built with [Hugo](https://gohugo.io) and the [PaperMod](https://github.com/adityatelange/hugo-PaperMod) theme.

Every push to `main` is built and deployed to GitHub Pages by [`.github/workflows/hugo.yml`](.github/workflows/hugo.yml).

## Local preview

```sh
git clone --recurse-submodules https://github.com/awaywithreligion/awaywithreligion.github.io.git
cd awaywithreligion.github.io
hugo server            # http://localhost:1313
```

Posts live in `content/posts/` as Markdown with TOML front matter (`title`, `date`, `draft`, `categories`, `tags`).

## Security

- The Content-Security-Policy is set in `layouts/baseof.html`; inline-code hashes are in `data/csp.toml`.
- `scripts/check_csp.py` runs in CI and fails the build if a page would violate or weaken the policy.
- Actions are pinned to commit SHAs, and the Hugo binary is checksum-verified in CI.
