"""A HEAD naming a missing branch must not lock a repository against pushes.

A repository created with ``HEAD -> refs/heads/master`` whose first push goes to
``main`` has a dangling HEAD. That is an ordinary state, not a Git read error.
"""

import http.client
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from pygithost import application, database
from pygithost.application import FLAT_OWNER_UI
from pygithost.ci import CIManager, protected_branch
from pygithost.repository_ci import inspect_configuration, resolve_commit
from tests.ci_fixtures import commit_legacy_config
from tests.git_http_backends import git_env, isolate_git_config, restore_git_config
from tests.test_server import ServerRunner, _which_git_backend, with_csrf


def git(*args, cwd=None):
    return subprocess.run(
        ["git", *map(str, args)],
        cwd=cwd,
        env=git_env(),
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


class DanglingHeadFixture:
    def make_repositories(self):
        self.temp = tempfile.TemporaryDirectory(prefix="dangling-head-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "repos"
        self.root.mkdir()
        self.bare = self.root / "project.git"
        # What `git init --bare` does on a server whose Git defaults to master.
        git("-c", "init.defaultBranch=master", "init", "-q", "--bare", self.bare)
        git("--git-dir", self.bare, "config", "http.receivepack", "true")
        self.work = Path(self.temp.name) / "work"
        git("init", "-q", "-b", "main", self.work)

    def commit(self, message="change"):
        (self.work / "file.txt").write_text(message + "\n", encoding="utf-8")
        git("add", ".", cwd=self.work)
        git("commit", "-q", "-m", message, cwd=self.work)
        return git("rev-parse", "HEAD", cwd=self.work)

    def head(self):
        return git("--git-dir", self.bare, "symbolic-ref", "HEAD")


class DanglingHeadPolicyTests(DanglingHeadFixture, unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.make_repositories()
        old_db = database.DB_PATH
        database.DB_PATH = str(Path(self.temp.name) / "test.db")
        self.addCleanup(setattr, database, "DB_PATH", old_db)
        database._db_init()

    def test_single_branch_policy_is_read_from_its_tip(self):
        tip = self.commit("first")
        git("push", "-q", self.bare, "main", cwd=self.work)
        self.assertEqual(self.head(), "refs/heads/master")
        self.assertEqual(resolve_commit(str(self.bare), "HEAD"), tip)
        inspection = inspect_configuration(str(self.bare), "HEAD")
        self.assertFalse(inspection.git_error)
        self.assertEqual(inspection.commit, tip)

    async def test_single_branch_committed_protection_still_applies(self):
        commit_legacy_config(
            self.bare, {"block_direct_pushes": True, "protected_branches": "release/*"}
        )
        self.assertEqual(self.head(), "refs/heads/master")
        config = await CIManager(lambda _o, _r: str(self.bare)).config("owner", "repo")
        self.assertFalse(config["_configuration_git_error"])
        self.assertTrue(protected_branch(config, "release/1"))
        self.assertFalse(protected_branch(config, "main"))

    async def test_several_branches_fall_back_to_stored_settings(self):
        self.commit("first")
        git("push", "-q", self.bare, "main", "main:feature", cwd=self.work)
        self.assertIsNone(resolve_commit(str(self.bare), "HEAD"))
        inspection = inspect_configuration(str(self.bare), "HEAD")
        self.assertFalse(inspection.git_error)
        config = await CIManager(lambda _o, _r: str(self.bare)).config("owner", "repo")
        self.assertFalse(config["_configuration_git_error"])
        self.assertFalse(protected_branch(config, "master"))

    async def test_unreadable_repository_still_fails_closed(self):
        missing = CIManager(lambda _o, _r: str(self.root / "missing.git"))
        config = await missing.config("owner", "repo")
        self.assertTrue(config["_configuration_git_error"])
        self.assertTrue(protected_branch(config, "anything"))


@unittest.skipUnless(shutil.which("git") and _which_git_backend(), "requires Git HTTP backend")
class DanglingHeadHTTPTests(DanglingHeadFixture, unittest.TestCase):
    def setUp(self):
        self.make_repositories()
        old_db = database.DB_PATH
        self.addCleanup(setattr, database, "DB_PATH", old_db)
        self.server = ServerRunner(project_root=str(self.root))
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self.url = f"http://127.0.0.1:{self.server.port}/git/project.git"
        self.base = f"/r/{FLAT_OWNER_UI}/project"

    def push(self, *refspecs):
        return subprocess.run(
            ["git", "push", "-q", self.url, *refspecs],
            cwd=self.work,
            env=git_env(),
            capture_output=True,
            text=True,
        )

    def request(self, path, fields=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        try:
            connection.request(
                "GET" if fields is None else "POST",
                path,
                body=None if fields is None else urlencode(with_csrf(self.server, fields)),
                headers={}
                if fields is None
                else {"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()

    def test_first_push_to_other_branch_becomes_default_and_later_pushes_work(self):
        self.commit("first")
        result = self.push("main")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.head(), "refs/heads/main")
        self.commit("second")
        for refspec in ("main", "main:master"):
            with self.subTest(refspec=refspec):
                result = self.push(refspec)
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            git("--git-dir", self.bare, "rev-parse", "master"),
            git("rev-parse", "HEAD", cwd=self.work),
        )

    def test_repository_already_left_dangling_accepts_pushes_and_is_repaired(self):
        self.commit("first")
        git("push", "-q", self.bare, "main", cwd=self.work)  # bypasses the server
        self.assertEqual(self.head(), "refs/heads/master")
        self.commit("second")
        result = self.push("main")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.head(), "refs/heads/main")

    def test_unverifiable_head_still_rejects_pushes(self):
        self.commit("first")
        git("push", "-q", self.bare, "main", cwd=self.work)
        with mock.patch("pygithost.repository_ci._dangling_head_tips", return_value=None):
            result = self.push("main:other")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("503", result.stderr)

    def test_settings_repairs_default_branch_while_policy_is_unavailable(self):
        self.commit("first")
        git("push", "-q", self.bare, "main", "main:feature", cwd=self.work)
        status, page = self.request(self.base)
        self.assertEqual(status, 200)
        self.assertIn("The default branch <code>master</code> has no commits", page)
        status, page = self.request(self.base + "/settings")
        self.assertIn("The default branch <code>master</code> does not exist", page)
        self.assertIn('<option value="feature">feature</option>', page)
        target = self.base + "/settings/default-branch"

        status, page = self.request(target, {"branch": "missing"})
        self.assertEqual(status, 404)
        self.assertEqual(self.head(), "refs/heads/master")
        status, _ = self.request(target, {"branch": "main", "csrf": "forged"})
        self.assertEqual(status, 403)
        with mock.patch("pygithost.application._has_write_scope", return_value=False):
            status, page = self.request(target, {"branch": "main"})
        self.assertEqual(status, 403)
        self.assertIn("You need write scope", page)
        self.assertEqual(self.head(), "refs/heads/master")

        # Works even when the policy cannot be verified at all.
        with mock.patch("pygithost.repository_ci._dangling_head_tips", return_value=None):
            status, page = self.request(target, {"branch": "main"})
        self.assertEqual(status, 200)
        self.assertIn("Default branch set to main.", page)
        self.assertEqual(self.head(), "refs/heads/main")

    def test_changing_an_existing_default_branch(self):
        self.commit("first")
        git("push", "-q", self.bare, "main", "main:feature", cwd=self.work)
        git("--git-dir", self.bare, "symbolic-ref", "HEAD", "refs/heads/main")
        status, page = self.request(self.base + "/settings/default-branch", {"branch": "feature"})
        self.assertEqual(status, 200)
        self.assertEqual(self.head(), "refs/heads/feature")


class DefaultBranchPermissionTests(unittest.TestCase):
    """Moving an existing default branch moves the CI policy, so it takes an admin."""

    def allowed(self, *, write, admin, dangling):
        with (
            mock.patch.object(application, "REQUIRE_AUTH", True),
            mock.patch.object(application, "_has_write_scope", return_value=write),
            mock.patch.object(application, "_require_admin", return_value=admin),
        ):
            return application.GitHTTPHandler._can_change_default_branch(object(), dangling)

    def test_rules(self):
        self.assertFalse(self.allowed(write=False, admin=True, dangling=True))
        self.assertTrue(self.allowed(write=True, admin=False, dangling=True))
        self.assertFalse(self.allowed(write=True, admin=False, dangling=False))
        self.assertTrue(self.allowed(write=True, admin=True, dangling=False))


def setUpModule() -> None:
    isolate_git_config()


def tearDownModule() -> None:
    restore_git_config()


if __name__ == "__main__":
    unittest.main()
