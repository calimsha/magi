"""The engagement lifecycle (`magi.commands.lifecycle`) bound to one engagements root and one fake docker."""
from functools import partial
from types import SimpleNamespace

from magi.commands import lifecycle as LC


def lifecycle(root, dk=None) -> SimpleNamespace:
    """`archive`, `delete` and `delete_archived` over `root`, with an empty `pods` configuration and `dk` as the
    docker client."""
    bound = {"cfg": {"pods": {}}, "docker_client": lambda: dk}
    return SimpleNamespace(archive=partial(LC.archive, root, **bound), delete=partial(LC.delete, root, **bound),
                           delete_archived=partial(LC.delete_archived, root, **bound))
