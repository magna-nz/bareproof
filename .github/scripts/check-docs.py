"""Fails if the docs site has a broken local link, a missing file, a repeated id or unbalanced HTML.

Also fails if the pages have different menus, or if an example with data-source is not in that file, spaces aside. A line "// ..." marks something left out."""
import pathlib
import re
import sys
from html.parser import HTMLParser

VOID = {"meta", "link", "img", "br", "hr", "input", "source"}


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.path, self.ids, self.links, self.open, self.errors = path, set(), [], [], []
        self.examples = []
        self.example = None
        self.feed(path.read_text(encoding="utf-8"))
        self.errors += [f"<{tag}> is never closed" for tag in self.open]

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag not in VOID:
            self.open.append(tag)
        self.example = [attrs["data-source"], ""] if "data-source" in attrs else None
        if self.example:
            self.examples.append(self.example)
        if "id" in attrs:
            if attrs["id"] in self.ids:
                self.errors.append(f"id '{attrs['id']}' is used twice")
            self.ids.add(attrs["id"])
        self.links += [attrs[name] for name in ("href", "src") if name in attrs]
        if tag == "img" and "alt" not in attrs:
            self.errors.append("an image has no alt text")

    def handle_data(self, data):
        if self.example:
            self.example[1] += data

    def handle_endtag(self, tag):
        self.example = None
        if not self.open or self.open.pop() != tag:
            self.errors.append(f"unexpected </{tag}> at line {self.getpos()[0]}")


def squeeze(text):
    return re.sub(r"\s", "", text)


root = pathlib.Path(sys.argv[1])
pages = {path.resolve(): Page(path) for path in root.rglob("*.html")}
errors = [] if pages else ["no pages found"]
menus = {}
for path in pages:
    menu = re.search(r'<nav class="sidebar".*?</nav>', path.read_text(encoding="utf-8"), re.S)
    menu = re.sub(r' aria-current="page"|<ul class="sub-nav">.*?</ul>', "", menu[0]) if menu else ""
    menus.setdefault(menu, []).append(path.name)
if len(menus) > 1:
    errors.append("the pages have different menus: " + " / ".join(", ".join(names) for names in menus.values()))
for path, page in pages.items():
    errors += [f"{path.name}: {error}" for error in page.errors]
    for source, text in page.examples:
        file = root.resolve().parent / source
        code = squeeze(file.read_text(encoding="utf-8")) if file.is_file() else ""
        for part in filter(None, map(squeeze, re.split(r"(?m)^\s*// \.\.\.$", text))):
            if part not in code:
                errors.append(f"{path.name}: an example is not in {source}: {part[:60]}")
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
