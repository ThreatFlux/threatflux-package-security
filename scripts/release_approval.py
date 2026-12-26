"""Check that a maintainer's release proposal has an independent writer's approval.

Usage: release_approval.py <pull-number> <head-sha> <author>

Exits 0 when the latest non-comment review of someone other than the author
approves the exact head commit and that reviewer has write or admin access to
the repository now. Any other outcome, including an unreadable review list or
permission, exits 1. GITHUB_REPOSITORY names the repository; `gh` reads
GH_TOKEN.
"""

from __future__ import annotations

import json
import os
import re
import subprocess  # nosec B404 - runs only the fixed `gh api` command
import sys
from collections.abc import Callable, Iterable

WRITE_PERMISSIONS = frozenset({"admin", "write"})
LOGIN = re.compile(r"[A-Za-z0-9-]+(?:\[bot\])?")
SHA = re.compile(r"[0-9a-f]{40}")


def head_approvers(reviews: Iterable[dict], head: str, author: str) -> list[str]:
    """List reviewers besides the author whose standing review approves the head."""
    latest: dict[str, dict] = {}
    for review in reviews:
        login = (review.get("user") or {}).get("login")
        if login and login != author and review.get("state") != "COMMENTED":
            latest[login] = review
    return [
        login
        for login, review in latest.items()
        if review.get("state") == "APPROVED" and review.get("commit_id") == head
    ]


def approved_by_writer(
    reviews: Iterable[dict],
    head: str,
    author: str,
    permission_of: Callable[[str], str],
) -> bool:
    """Require an approval of the head from a reviewer with write access now."""
    for login in head_approvers(reviews, head, author):
        if not LOGIN.fullmatch(login):
            continue
        try:
            permission = permission_of(login)
        except Exception as error:  # noqa: BLE001 - an unreadable permission never counts
            print(
                f"could not read {login}'s permission: {type(error).__name__}",
                file=sys.stderr,
            )
            continue
        if permission in WRITE_PERMISSIONS:
            return True
    return False


def gh_json(path: str) -> object:
    # The argument list is fixed apart from an API path built from validated
    # values, and no shell is involved.
    result = subprocess.run(  # nosec B603 B607
        ["gh", "api", "--paginate", "--slurp", path],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    number, head, author = argv
    repository = os.environ["GITHUB_REPOSITORY"]
    if not number.isdigit() or not SHA.fullmatch(head) or not LOGIN.fullmatch(author):
        print("invalid release proposal identity", file=sys.stderr)
        return 1
    base = f"repos/{repository}"
    try:
        pages = gh_json(f"{base}/pulls/{number}/reviews?per_page=100")
        reviews = [review for page in pages for review in page]
    except (subprocess.CalledProcessError, ValueError, TypeError):
        print("could not read the release proposal's reviews", file=sys.stderr)
        return 1

    def permission_of(login: str) -> str:
        pages = gh_json(f"{base}/collaborators/{login}/permission")
        return pages[0]["permission"]

    if approved_by_writer(reviews, head, author, permission_of):
        return 0
    print(
        f"the release proposal by {author} has no approval of its head "
        "from another reviewer with write access",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
