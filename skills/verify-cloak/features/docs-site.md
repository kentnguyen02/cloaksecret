# Docs site

The dashboard links to a multi-page docs site served from the local service. A user clicks Docs in the tab bar or the footer link and reads the reference pages, then returns to the composer.

## Sub-features

- `docs-entry` opens the docs site from the header Docs link and the footer link.
- `docs-nav` moves between the pages.
- `docs-back` returns to the composer.

## How to get to it (user POV)

- Click `Docs` in the dashboard tab bar.
- Click `Cloak docs` in the footer.
- Use the docs navigation to open a page.
- Click the back link to return to the composer.

## Driving it with the browser harness

Preconditions:

- An isolated instance is healthy at its own port. Doctor passed.
- `GET /docs/` returns 200 `text/html` from the isolated service.

- **Header entry.** On the composer, click `#tab-btn-docs`. It is an `<a href="/docs/">`, not a tab button. The browser navigates to `/docs/`. Wait for load, then snapshot.
- **Footer entry.** Return to the composer, scroll to the footer, click `#foot-docs-link`. The same `/docs/` page opens. Snapshot.
- **Navigation.** On the docs site, use `.doc-nav` to open a second page. Snapshot confirms the page changed. Save `artifacts/docs-site/nav.aria.txt`.
- **Return.** Click `.doc-back[href="/"]`. The composer returns and `#ac-key` is present. Save a final snapshot.
- **Proof.** Capture an ARIA snapshot and screenshot from the docs site and from the returned composer. Record which entry point was used for each.

## Gotchas

- `Docs` is a link, not one of the four in-page tabs. Do not expect `aria-selected` on it.
- The docs site is served by the same isolated service. It is not an external site.
- A theme toggle exists on the docs site. It is separate from `#btn-theme` in the composer.
- If a docs route 404s, the static whitelist in `src/service/server.js:216-236` is the place to look, not the browser.
