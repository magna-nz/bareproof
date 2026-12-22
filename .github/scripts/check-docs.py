"""Fails if the docs site has a broken local link, a missing file, a repeated id or unbalanced HTML."""
import pathlib
import sys
from html.parser import HTMLParser

VOID = {"meta", "link", "img", "br", "hr", "input"}


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path, self.ids, self.links, self.open, self.errors = path, set(), [], [], []
        self.feed(path.read_text(encoding="utf-8"))
        self.errors += [f"<{tag}> is never closed" for tag in self.open]

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag not in VOID:
            self.open.append(tag)
        if "id" in attrs:
            if attrs["id"] in self.ids:
                self.errors.append(f"id '{attrs['id']}' is used twice")
            self.ids.add(attrs["id"])
        self.links += [attrs[name] for name in ("href", "src") if name in attrs]
        if tag == "img" and "alt" not in attrs:
            self.errors.append("an image has no alt text")

    def handle_endtag(self, tag):
        if not self.open or self.open.pop() != tag:
            self.errors.append(f"unexpected </{tag}> at line {self.getpos()[0]}")


root = pathlib.Path(sys.argv[1])
pages = {path.resolve(): Page(path) for path in root.rglob("*.html")}
errors = [] if pages else ["no pages found"]
for path, page in pages.items():
    errors += [f"{path.name}: {error}" for error in page.errors]
    for link in page.links:
        if link.startswith(("https://", "mailto:")):
            continue
        file, _, fragment = link.partition("#")
        target = (path.parent / file).resolve() if file else path
        if not target.is_file():
            errors.append(f"{path.name}: missing file {link}")
        elif fragment and (target not in pages or fragment not in pages[target].ids):
            errors.append(f"{path.name}: missing section {link}")

print("\n".join(errors) or f"{len(pages)} page(s) OK")
sys.exit(bool(errors))
