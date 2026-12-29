# Site Watch

Checks small static websites every hour and alerts you when something needs attention. It needs Python 3.10 or newer and nothing else.

Only watch sites you own or have written permission to monitor.

## What sets off an alert

- The site is down after three tries, or a watched page is missing
- The certificate is invalid or expires within 14 days
- A security header that used to be there is gone
- A watched page, script, or stylesheet changed
- A page loads scripts or frames from somewhere new, or redirects to another site

Security headers that were never set are listed as suggestions, not alerts.

## Try it on your computer

Put your site's address in `sites.json`, then run:

```
python watch.py check
```

The first check saves the site as the approved version, so look the site over first.

## Run it every hour on GitHub

1. Create your own **private** repository. It will hold site names, page copies, and alert history. The workflow stops if the repository is public.
2. Add everything in this folder, including the hidden `.github` folder.
3. Put your site in `sites.json`.
4. In `.github/workflows/watch.yml`, turn on the two `schedule` lines.
5. Open the **Actions** tab, choose **Site watch**, and select **Run workflow**.

An alert opens a GitHub issue assigned to you, and GitHub emails you if your notifications are on. The issue is updated if the alerts change and closes when everything is clear.

Hourly runs use roughly 750 Actions minutes a month. Check what your GitHub plan includes for private repositories.

## Add a site

Add an entry to `sites.json`:

```json
{
  "name": "Main Street Bakery",
  "url": "https://www.example.com/",
  "pages": ["/menu.html", "/contact.html"],
  "expect_text": "Main Street Bakery",
  "ignore": ["nonce=\"[^\"]*\""]
}
```

- `pages`: other pages to watch. The home page is always included. Scripts and stylesheets on your site that these pages use are found automatically.
- `expect_text`: words that should always be on the home page.
- `ignore`: patterns (regular expressions) for parts that change on every visit, such as tokens or dates.

You can also set `cert_warn_days`, `tries`, `retry_seconds`, and `timeout_seconds`.

## After a planned update

Changes keep alerting until you approve them. Review the site, then choose **Run workflow** and enter the site's name, or run:

```
python watch.py approve "Main Street Bakery"
```

## Monthly report

```
python watch.py report "Main Street Bakery" 2026-12
```

This writes a web page you can send as is or print to PDF. If the checks run on GitHub, run `git pull` first.

## Limits

- Checks run about once an hour, and GitHub can delay or skip scheduled runs. Short outages can be missed.
- It sees only public pages. It can't see hidden server files, scan for malware, or make backups.
- Images and other downloads are watched only if you list them in `pages`.
- Sites that change on every visit need `ignore` patterns or aren't a good fit.

## Run the tests

```
python -m pip install pytest
python -m pytest
```

The tests need OpenSSL installed.

## Status

This is an early version. Try it on your own site before relying on it. Bug reports and suggestions are welcome: please open an issue.

Built with help from Claude, an AI assistant.

Want someone to run this for you? Open an issue to get in touch, and leave private details out of it.

## License

MIT. See [LICENSE](LICENSE).
