# autoconsent (vendored)

`autoconsent.standalone.js` is the unmodified `dist/autoconsent.standalone.js`
of [DuckDuckGo autoconsent](https://github.com/duckduckgo/autoconsent),
licensed under the Mozilla Public License 2.0 (`LICENSE`).

- Version: 19.5.0
- Package: https://registry.npmjs.org/@duckduckgo/autoconsent/-/autoconsent-19.5.0.tgz
- SHA-256 of the file: `b39c9907c07cb3af294e290bdf324a6898874d3f9136cb3e48f32976fc410130`

The connector injects it into every page it renders (`add_init_script`). It
detects cookie and consent popups and answers them (opt-out when it can) with
rules for each consent platform. It bundles its rules and makes no network
request of its own.

To update it:

```bash
npm pack @duckduckgo/autoconsent@<version>
tar xzf duckduckgo-autoconsent-<version>.tgz
cp package/dist/autoconsent.standalone.js package/LICENSE .
shasum -a 256 autoconsent.standalone.js
```

Then update the version and the hash above.
