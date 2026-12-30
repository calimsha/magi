"""The repository's trees as the tests read them: the content corpus and the package source, by path and by listing,
and synthetic skills and tables for tests that must not rest on what the shipped ones say. A test module takes the
paths and listings from here and does not build its own."""
import copy
import shutil
from pathlib import Path

from fixtures.frozen import REPO

from magi.skills.service import SkillsService
from magi.state.rules import STATE_SKEL

CONTENT = REPO / "content"
SKILLS = CONTENT / "skills"
CORE = CONTENT / "rules" / "core.md"
ROLES = CONTENT / "roles"
WORK = CONTENT / "work"
OWNERS = CONTENT / "owners"
SRC = REPO / "src" / "magi"


def run_content(content: Path) -> Path:
    """What a run checks of the corpus beside the skills and the kinds of work, copied into `content` for a test to
    edit."""
    for part in ("rules", "roles"):
        shutil.copytree(CONTENT / part, content / part)
    for table in ("leads.yaml", "families.yaml", "rank.yaml", "labels.yaml", "browsers.yaml"):
        shutil.copy(CONTENT / table, content)
    return content


def own_content(monkeypatch, content: Path, *own: str) -> Path:
    """The shipped content as `content`, in force (`MAGI_CONTENT_DIR`). Each part `own` names is a copy for a test to
    edit; the others are links, but for those `content` held already."""
    content.mkdir(parents=True, exist_ok=True)
    for part in CONTENT.iterdir():
        if part.name in own:
            shutil.copytree(part, content / part.name)
        elif not (content / part.name).exists():
            (content / part.name).symlink_to(part)
    monkeypatch.setenv("MAGI_CONTENT_DIR", str(content))
    return content


def own_tables(monkeypatch, content: Path, family: str = "") -> None:
    """`run_content` in `content`, its tables in force for a test to edit. `family` adds a detection family of that
    id, for the nuclei class `http/<family>`, that the hosts' order places nowhere."""
    run_content(content)
    monkeypatch.setattr("magi.config.tables.content_dir", lambda: content)
    if family:
        with (content / "families.yaml").open("a") as f:
            f.write(f'\n- {{id: {family}, says: a test placed it nowhere, heading: wrong, nuclei: {{classes: ["*/{family}"]}}}}\n')


def role_prompts() -> list[Path]:
    return sorted(ROLES.glob("*.md"))


def prompts() -> list[Path]:
    """Every file a worker's system prompt is built from: the shared rules, then the role prompts."""
    return [CORE, *role_prompts()]


def skill_markdown() -> list[Path]:
    """Every markdown file of the skill corpus: SKILL.md files and references."""
    return sorted(SKILLS.rglob("*.md"))


def skill_names() -> set[str]:
    return {p.parent.name for p in SKILLS.glob("*/SKILL.md")}


def real_skills() -> SkillsService:
    return SkillsService(SKILLS)


def write_skill(root: Path, name: str, description: str | None = None, body: str | None = None,
                refs: dict[str, str] | None = None) -> Path:
    """One skill of a synthetic corpus, with a `references/<stem>.md` per entry of `refs` (stem → text). The
    `references/` directory exists even with no entry."""
    d = root / name
    (d / "references").mkdir(parents=True)
    (d / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {description or f'Maps {name}. Then more.'}\n---\n{body or f'# {name}'}\n")
    for stem, text in (refs or {}).items():
        (d / "references" / f"{stem}.md").write_text(text)
    return d


def with_profiles(monkeypatch, prof) -> None:
    """`prof` in place of the shipped profiles of its pair, where they are read through `engagement.loader` or
    `engagement.settings`; every other is as shipped."""
    from fixtures.engyaml import pair

    from magi.engagement import loader, settings
    p = pair(prof.name)
    work, owner = loader.load_work, loader.load_owner
    for module in (loader, settings):
        monkeypatch.setattr(module, "load_work", lambda n: prof.work if n == p.work else work(n))
        monkeypatch.setattr(module, "load_owner", lambda n: prof.owner if n == p.owner else owner(n))


def state_skel() -> dict:
    """A copy of the empty ledger state, to fill and hand to a reader."""
    return copy.deepcopy(STATE_SKEL)
