"""Merged and closed pull requests keep the commits and diff they had then."""

import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

from pygithost import database
from pygithost.application import FLAT_OWNER_UI
from tests.test_pull_reviews import (
    HAS_GIT,
    ServerRunner,
    _APIFixture,
    _UIFixture,
    build_source,
    run_git,
)


class PullHistoryAPITests(_APIFixture):
    def files(self, pr):
        return sorted(item["path"] for item in self.ok("GET", f"/pulls/{pr}/files"))

    def commits(self, pr):
        return [item["sha"] for item in self.ok("GET", f"/pulls/{pr}/commits")]

    def snapshot(self, pr):
        conn = sqlite3.connect(database.DB_PATH)
        try:
            return conn.execute(
                "SELECT closed_head_sha, closed_base_sha, closed_merge_base FROM pull_requests WHERE id=?",
                (pr,),
            ).fetchone()
        finally:
            conn.close()

    def test_each_merge_method_keeps_commits_and_files_after_branch_deletion(self):
        for method in ("merge", "squash", "rebase"):
            with self.subTest(method=method):
                branch = "feature-" + method
                self.new_branch(branch, "main")
                self.commit(branch, method + "-1.txt", "one\n", message=method + " first")
                self.commit(branch, method + "-2.txt", "two\n", message=method + " second")
                pr = self.create_pr(head=branch)
                commits, files = self.commits(pr), self.files(pr)
                self.assertEqual(len(commits), 2)
                self.assertEqual(files, [method + "-1.txt", method + "-2.txt"])
                head = self.sha(branch)
                self.ok("PUT", f"/pulls/{pr}/merge", {"merge_method": method}, status=200)
                self.assertEqual(self.sha(f"refs/pull/{pr}/head"), head)
                self.assertEqual(self.snapshot(pr)[0], head)
                self.assertEqual(self.commits(pr), commits)
                self.assertEqual(self.files(pr), files)
                self.ok("DELETE", f"/pulls/{pr}/head-branch", {}, status=200)
                self.assertFalse(self.branch_exists("refs/heads/" + branch))
                self.assertEqual(self.commits(pr), commits)
                self.assertEqual(self.files(pr), files)
                self.ok("POST", f"/pulls/{pr}/head-branch/restore", {}, status=201)
                self.assertEqual(self.sha(branch), head)
                # Merging the next method's branch must not need these commits again.
                run_git("--git-dir", self.bare, "branch", "-D", branch)

    def test_closed_pull_request_is_frozen_until_reopened(self):
        pr = self.create_pr()
        commits = self.commits(pr)
        self.ok(
            "PATCH", f"/pulls/{pr}", {"state": "closed", "expected_revision": self.revision(pr)}
        )
        self.assertEqual(self.snapshot(pr)[0], self.sha("feature"))
        later = self.commit("feature", "later.txt", "after close\n", message="After close")
        self.assertEqual(self.commits(pr), commits)
        self.assertNotIn("later.txt", self.files(pr))
        self.ok("PATCH", f"/pulls/{pr}", {"state": "open", "expected_revision": self.revision(pr)})
        self.assertEqual(self.snapshot(pr), (None, None, None))
        self.assertEqual(self.commits(pr)[0], later)
        self.assertIn("later.txt", self.files(pr))

    def revision(self, pr):
        return self.ok("GET", f"/pulls/{pr}")["revision"]

    def test_merged_pull_request_ignores_later_pushes_to_head(self):
        pr = self.create_pr()
        commits, files = self.commits(pr), self.files(pr)
        self.ok("PUT", f"/pulls/{pr}/merge", {"merge_method": "merge"}, status=200)
        self.commit("feature", "later.txt", "after merge\n", message="After merge")
        self.assertEqual(self.commits(pr), commits)
        self.assertEqual(self.files(pr), files)

    def test_legacy_merge_commit_without_snapshot_is_reconstructed(self):
        pr = self.create_pr()
        commits, files = self.commits(pr), self.files(pr)
        self.ok("PUT", f"/pulls/{pr}/merge", {"merge_method": "merge"}, status=200)
        conn = sqlite3.connect(database.DB_PATH)
        try:
            conn.execute(
                "UPDATE pull_requests SET closed_head_sha=NULL, closed_base_sha=NULL, "
                "closed_merge_base=NULL WHERE id=?",
                (pr,),
            )
            conn.commit()
        finally:
            conn.close()
        run_git("--git-dir", self.bare, "update-ref", "-d", f"refs/pull/{pr}/head")
        run_git("--git-dir", self.bare, "branch", "-D", "feature")
        self.assertEqual(self.commits(pr), commits)
        self.assertEqual(self.files(pr), files)
        self.assertEqual(self.ok("GET", f"/pulls/{pr}")["state"], "merged")

    def test_clients_cannot_push_to_pull_refs(self):
        pr = self.create_pr()
        self.ok("PUT", f"/pulls/{pr}/merge", {"merge_method": "squash"}, status=200)
        pinned = self.sha(f"refs/pull/{pr}/head")
        url = f"http://127.0.0.1:{self.server.port}/git/alice/project.git"
        token_url = url.replace("http://", f"http://alice:{self.alice_token}@")
        allowed = subprocess.run(
            ["git", "-C", str(self.source), "push", token_url, "main:refs/heads/control"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        for refspec in (f"main:refs/pull/{pr}/head", f":refs/pull/{pr}/head"):
            with self.subTest(refspec=refspec):
                result = subprocess.run(
                    ["git", "-C", str(self.source), "push", "--force", token_url, refspec],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.sha(f"refs/pull/{pr}/head"), pinned)
        branches = [item["name"] for item in self.ok("GET", "/branches")]
        self.assertNotIn(f"pull/{pr}/head", branches)


@unittest.skipUnless(HAS_GIT, "requires Git HTTP backend")
class PullHistoryPageTests(_UIFixture):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="pr-history-ui-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.addCleanup(setattr, database, "DB_PATH", database.DB_PATH)
        self.source = build_source(self.root)
        self.bare = self.root / "project.git"
        run_git("clone", "-q", "--bare", self.source, self.bare)
        self.server = ServerRunner(project_root=str(self.root))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.base = f"/r/{FLAT_OWNER_UI}/project"
        status, _, body = self.post(
            self.base + "/pulls/create",
            {"title": "UI PR", "body": "", "source_branch": "feature", "target_branch": "main"},
        )
        self.assertEqual(status, 303, body[-2000:])
        self.pr = database.db_pr_list(FLAT_OWNER_UI, "project")[0][0]
        self.pr_url = f"{self.base}/pulls/{self.pr}"

    def assert_history_visible(self):
        commits = self.page("?tab=commits")
        self.assertIn("Feature change", commits)
        files = self.page("?tab=files")
        self.assertIn('data-path="app.py"', files)
        self.assertIn('data-path="new.txt"', files)
        self.assertIn("line 5 feature", files)

    def test_merged_pull_request_pages_keep_commits_and_files(self):
        self.assert_history_visible()
        self.redirected("merge", {"merge_method": "merge", "delete_branch": "1"})
        self.assertEqual(database.db_pr_get(self.pr)[8], "merged")
        self.assert_history_visible()
        page = self.page()
        self.assertIn(f'action="{self.pr_url}/head-branch/restore"', page)
        self.assertNotIn(f'action="{self.pr_url}/head-branch/delete"', page)

    def test_closed_pull_request_pages_keep_commits_and_files(self):
        status, _, body = self.post(self.pr_url + "/close", {})
        self.assertEqual(status, 200, body[-2000:])
        self.assertEqual(database.db_pr_get(self.pr)[8], "closed")
        run_git("--git-dir", self.bare, "branch", "-D", "feature")
        self.assert_history_visible()


if __name__ == "__main__":
    unittest.main()
