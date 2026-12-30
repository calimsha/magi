"""Prints how many characters each role's sessions read of `rules/core.md` and of the role's file, so the growth of the
prompts is seen; nothing asserts them. A session here is its role on a live row."""
from magi.config.paths import content_dir
from magi.runtime.prompt import text_for

content = content_dir()
core = (content / "rules" / "core.md").read_text()
print(f"{'role':<10}{'core.md':>9}{'role file':>11}")
for path in sorted((content / "roles").glob("*.md")):
    facts = {"roles": frozenset({path.stem}), "row": frozenset({"live"})}
    print(f"{path.stem:<10}{len(text_for(core, facts)):>9,}{len(text_for(path.read_text(), facts)):>11,}")
