# BoxCop website

The marketing site for BoxCop. It is a static page with no build step:

- `index.html`: main product landing page, including OpenGraph and Twitter Card metadata.
- `blog/`: static engineering writeups sharing `styles.css` (e.g. `blog/sandbox-exec-escapes.html`).
- `styles.css`: all styles, including dark mode, article typography, and the phone layout.
- `assets/`: the BoxCop mark, app icon, favicons, real app screenshots (`app-events-*.png`), 1200x630 OpenGraph preview cards (`og-card.png`, `og-sandbox-escapes.png`), and the 40-second live macOS demo (`boxcop-demo.mp4`, `demo-poster.jpg`, `boxcop-demo.vtt`).

There is no JavaScript, no framework, no external font, no CDN, no tracker and no cookie.
The hero uses real light and dark screenshots rendered from `BoxCop --dev-interface-preview`
(`assets/app-events-light.png` and `assets/app-events-dark.png`).

## Preview locally

Open `index.html` in a browser. All paths are relative, so it works from the file system.

To serve it over HTTP instead:

```sh
cd website
python3 -m http.server 8000
```

Then open <http://localhost:8000>.

## Deploy

GitHub Pages serves this directory at <https://boxcop.litprotocol.com/>.
Changes to `website/` or the [deployment workflow](../.github/workflows/pages.yml)
publish when merged to `main`. To redeploy the same revision, run **Deploy
website to GitHub Pages** from the Actions tab on `main`.

In **Settings → Pages**, use **GitHub Actions** as the source and
`boxcop.litprotocol.com` as the custom domain. In the `litprotocol.com` DNS
zone, point the `boxcop` CNAME to `lit-protocol.github.io`. Enable **Enforce
HTTPS** once GitHub provisions the certificate.

## Editing rules

- Keep the "What works today" table in step with the product. Do not describe anything
  as working that the table says is not built.
- Do not claim BoxCop is first, prevents all credential theft, sandboxes every process,
  sees every agent action or has no false positives.
- BoxCop is licensed under GPL-3.0-or-later and the GitHub repository is public,
  so the site may say it is open source under the GPL and link to the source.
- Keep the hero screenshots (`assets/app-events-light.png` and `assets/app-events-dark.png`)
  and `docs/images/` in sync when UI changes ship.
- If the brand files change, copy them again from `../brand/` into `assets/`.
