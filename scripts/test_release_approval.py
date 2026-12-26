"""Exercise the maintainer release approval check without GitHub credentials."""

import unittest
from unittest.mock import patch

import release_approval as policy

HEAD = "2" * 40
AUTHOR = "wroersma"


def review(login="vtriple", state="APPROVED", commit=HEAD):
    return {"user": {"login": login}, "state": state, "commit_id": commit}


def permissions(**levels):
    def permission_of(login):
        level = levels[login]
        if isinstance(level, Exception):
            raise level
        return level

    return permission_of


class ReleaseApprovalTests(unittest.TestCase):
    def check(self, reviews, **levels):
        return policy.approved_by_writer(reviews, HEAD, AUTHOR, permissions(**levels))

    def test_writer_approval_of_the_head_counts(self):
        self.assertTrue(self.check([review()], vtriple="write"))
        self.assertTrue(self.check([review()], vtriple="admin"))

    def test_stale_self_and_missing_approvals_do_not_count(self):
        for reviews in (
            [],
            [review(login=AUTHOR)],
            [review(commit="5" * 40)],
        ):
            with self.subTest(reviews=reviews):
                self.assertFalse(self.check(reviews, vtriple="write", wroersma="admin"))

    def test_dismissed_or_superseded_approvals_do_not_count(self):
        for later in ("DISMISSED", "CHANGES_REQUESTED"):
            with self.subTest(later=later):
                reviews = [review(), review(state=later)]
                self.assertFalse(self.check(reviews, vtriple="write"))

    def test_a_later_comment_keeps_an_approval(self):
        reviews = [review(), review(state="COMMENTED")]
        self.assertTrue(self.check(reviews, vtriple="write"))

    def test_read_only_or_unknown_permissions_do_not_count(self):
        for level in ("read", "triage", "none", ""):
            with self.subTest(level=level):
                self.assertFalse(self.check([review()], vtriple=level))

    def test_an_unavailable_permission_lookup_does_not_count(self):
        failure = policy.subprocess.CalledProcessError(1, ["gh"])
        self.assertFalse(self.check([review()], vtriple=failure))

    def test_a_failed_lookup_does_not_hide_a_later_writer(self):
        reviews = [review(login="first"), review()]
        failure = policy.subprocess.CalledProcessError(1, ["gh"])
        self.assertTrue(self.check(reviews, first=failure, vtriple="write"))

    def test_main_refuses_when_reviews_cannot_be_read(self):
        failure = policy.subprocess.CalledProcessError(1, ["gh"])
        with (
            patch.dict(policy.os.environ, {"GITHUB_REPOSITORY": "acme/demo"}),
            patch.object(policy, "gh_json", side_effect=failure),
        ):
            self.assertEqual(policy.main(["7", HEAD, AUTHOR]), 1)

    def test_main_reads_reviews_then_the_approver_permission(self):
        pages = [[[review()]], [{"permission": "write"}]]
        with (
            patch.dict(policy.os.environ, {"GITHUB_REPOSITORY": "acme/demo"}),
            patch.object(policy, "gh_json", side_effect=pages) as gh_json,
        ):
            self.assertEqual(policy.main(["7", HEAD, AUTHOR]), 0)
        self.assertEqual(
            [call.args[0] for call in gh_json.call_args_list],
            [
                "repos/acme/demo/pulls/7/reviews?per_page=100",
                "repos/acme/demo/collaborators/vtriple/permission",
            ],
        )

    def test_main_rejects_a_malformed_identity(self):
        with patch.dict(policy.os.environ, {"GITHUB_REPOSITORY": "acme/demo"}):
            self.assertEqual(policy.main(["7", "not-a-sha", AUTHOR]), 1)
            self.assertEqual(policy.main(["seven", HEAD, AUTHOR]), 1)


if __name__ == "__main__":
    unittest.main()
