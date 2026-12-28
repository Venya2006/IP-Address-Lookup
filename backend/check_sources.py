import feeds
import sources

lists = feeds.check("8.8.8.8")
for label, _download_function in feeds.FEEDS.values():
    print(f"{'FAILED' if label in lists['unavailable'] else 'ok':8}{label}")
for name in sources.SOURCES:
    _, warning = sources.lookup(name, "8.8.8.8")
    print(f"{'FAILED' if warning else 'ok':8}{sources.SOURCES[name][0]}{': ' + warning if warning else ''}")
