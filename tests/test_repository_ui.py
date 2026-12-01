import asyncio
import base64
import http.client
import io
import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

from pygithost import application, database
from pygithost.application import FLAT_OWNER_UI
from tests.ci_fixtures import (
    commit_ci_config,
    commit_legacy_config,
    trusted_ci_repositories,
)
from tests.test_server import ServerRunner, _which_git_backend, with_csrf


@unittest.skipUnless(shutil.which("git") and _which_git_backend(), "requires Git HTTP backend")
class RepositoryUITests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="repository-ui-")
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.bare = self.root / "project.git"
        self.old_db = database.DB_PATH
        self.git("init", "-b", "main", self.source)
        self.git("-C", self.source, "config", "user.name", "UI author")
        self.git("-C", self.source, "config", "user.email", "ui@example.test")
        (self.source / "README.md").write_text("Repository fixture\n")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Initial UI fixture")
        self.git("clone", "--bare", self.source, self.bare)
        self.sha = self.git("--git-dir", self.bare, "rev-parse", "main")
        for branch in ("feature/api", "release/1"):
            self.git("--git-dir", self.bare, "branch", branch, "main")
        self.sha = commit_legacy_config(
            self.bare,
            {"block_direct_pushes": True, "protected_branches": "release/*"},
            message="Initial UI fixture",
        )
        self.sync_source()
        for branch in ("feature/api", "release/1"):
            self.git("--git-dir", self.bare, "update-ref", f"refs/heads/{branch}", self.sha)
        self.server = ServerRunner(project_root=str(self.root))
        self.server.__enter__()
        self.base = f"/r/{FLAT_OWNER_UI}/project"
        trust = trusted_ci_repositories(f"{FLAT_OWNER_UI}/project")
        trust.__enter__()
        self.addCleanup(trust.__exit__, None, None, None)

    def sync_source(self):
        self.git("-C", self.source, "fetch", self.bare, "main")
        self.git("-C", self.source, "reset", "--hard", "FETCH_HEAD")

    def save_config(self, config):
        self.sha = commit_legacy_config(self.bare, config)
        self.sync_source()
        return self.sha

    def save_document(self, document):
        self.sha = commit_ci_config(self.bare, document)
        self.sync_source()
        return self.sha

    def tearDown(self):
        self.server.__exit__(None, None, None)
        database.DB_PATH = self.old_db
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.check_output(
            ["git", *map(str, args)], stderr=subprocess.PIPE, text=True
        ).strip()

    def fixture_user(self):
        conn = database._db_connect()
        try:
            return conn.execute(
                "INSERT INTO users(username,pass_salt,pass_hash) VALUES('pagination-user',?,?)",
                (b"salt", b"unused-test-hash"),
            ).lastrowid
        finally:
            conn.close()

    def test_deployment_history_hides_details_until_opened(self):
        database.db_deployment_claim(
            98765,
            FLAT_OWNER_UI,
            "project",
            self.sha,
            json.dumps(
                {"deployment_name": "production", "pipeline_id": "checks", "deploy_branch": "main"}
            ),
        )
        database.db_deployment_progress(
            98765,
            "production",
            "PRIVATE_DEPLOYMENT_OUTPUT",
            json.dumps(
                [
                    {
                        "name": "Detailed release step",
                        "status": "failed",
                        "output": "PRIVATE_STEP_OUTPUT",
                    }
                ]
            ),
        )
        database.db_deployment_finish(98765, "failed", "PRIVATE_DEPLOYMENT_OUTPUT", "production")
        identity = database.db_deployments_list(FLAT_OWNER_UI, "project")[0][0]
        path = self.base + "/ci/deployments"
        for suffix in ("", "?partial=1"):
            status, page = self.request(path + suffix)
            self.assertEqual(status, 200)
            self.assertIn("View details", page)
            self.assertIn(f'href="{path}/{identity}"', page)
            self.assertNotIn("PRIVATE_DEPLOYMENT_OUTPUT", page)
            self.assertNotIn("PRIVATE_STEP_OUTPUT", page)
            self.assertNotIn("Detailed release step", page)
        for suffix in ("", "?partial=1"):
            status, page = self.request(path + f"/{identity}" + suffix)
            self.assertEqual(status, 200)
            self.assertIn("PRIVATE_DEPLOYMENT_OUTPUT", page)
            self.assertIn("PRIVATE_STEP_OUTPUT", page)
            self.assertIn("Detailed release step", page)

    def test_review_pages_have_working_navigation(self):
        identity = database.db_pr_create(
            FLAT_OWNER_UI, "project", "Review layout", "Description", "feature/api", "main", None
        )
        for suffix, marker in (
            ("/pulls", "review-list"),
            ("/commits?ref=main", "review-commits"),
            (f"/pulls/{identity}", 'aria-label="Pull request details"'),
            (f"/commit/{self.sha}", 'aria-label="Commit details"'),
        ):
            status, page = self.request(self.base + suffix)
            self.assertEqual(status, 200, page)
            self.assertIn("review-page", page)
            self.assertIn(marker, page)
        pr_url = f"{self.base}/pulls/{identity}"
        status, page = self.request(pr_url)
        self.assertEqual(status, 200)
        self.assertIn('id="discussion"', page)
        self.assertIn(f'action="{pr_url}/comments"', page)
        for tab, marker in (
            ("commits", 'id="pr-commits"'),
            ("files", 'id="diff"'),
            ("checks", "CI checks"),
        ):
            self.assertIn(f'href="{pr_url}?tab={tab}"', page)
            status, tab_page = self.request(f"{pr_url}?tab={tab}")
            self.assertEqual(status, 200)
            self.assertIn(f'href="{pr_url}?tab={tab}" aria-current="page"', tab_page)
            self.assertIn(marker, tab_page)

    def test_review_titles_and_branch_names_remain_escaped(self):
        identity = database.db_pr_create(
            FLAT_OWNER_UI, "project", "<script>alert(1)</script>", "", "feature/api", "main", None
        )
        for suffix in ("/pulls", f"/pulls/{identity}"):
            status, page = self.request(self.base + suffix)
            self.assertEqual(status, 200)
            self.assertNotIn("<script>alert(1)</script>", page)
            self.assertIn("&lt;script&gt;", page)

    def test_create_pull_request_without_authentication_has_nullable_author(self):
        status, _ = self.request(
            self.base + "/pulls/create",
            {
                "title": "Anonymous pull request",
                "body": "Created with authentication disabled",
                "source_branch": "feature/api",
                "target_branch": "main",
            },
        )
        self.assertEqual(status, 303)
        rows = database.db_pr_list(FLAT_OWNER_UI, "project")
        self.assertEqual(len(rows), 1)
        pr = database.db_pr_get(rows[0][0])
        self.assertIsNone(pr[7])
        status, page = self.request(self.base + f"/pulls/{pr[0]}")
        self.assertEqual(status, 200)
        self.assertIn("Anonymous pull request", page)
        self.assertEqual(database.db_list_users(), [])  # No dummy author account.

    def test_create_pull_request_with_session_preserves_author_and_foreign_key(self):
        import sqlite3

        user_id = self.fixture_user()
        session = database.db_create_session(user_id)
        connection = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        try:
            with mock.patch.object(application, "REQUIRE_AUTH", True):
                connection.request(
                    "POST",
                    self.base + "/pulls/create",
                    body=urlencode(
                        with_csrf(
                            self.server,
                            {
                                "title": "Authenticated pull request",
                                "source_branch": "feature/api",
                                "target_branch": "main",
                            },
                            application.SESSION_COOKIE_NAME + "=" + session,
                        )
                    ),
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Cookie": application.SESSION_COOKIE_NAME + "=" + session,
                    },
                )
                response = connection.getresponse()
                body = response.read()
                self.assertEqual(response.status, 303, body)
        finally:
            connection.close()
        rows = database.db_pr_list(FLAT_OWNER_UI, "project")
        self.assertEqual(len(rows), 1)
        self.assertEqual(database.db_pr_get(rows[0][0])[7], user_id)
        with self.assertRaises(sqlite3.IntegrityError):
            database.db_pr_create(
                FLAT_OWNER_UI,
                "project",
                "Invalid author",
                "",
                "feature/api",
                "main",
                user_id + 1000,
            )

    def test_create_pull_request_rejects_read_only_access(self):
        with mock.patch.object(application, "_has_write_scope", return_value=False):
            status, _ = self.request(
                self.base + "/pulls/create",
                {"title": "Not allowed", "source_branch": "feature/api", "target_branch": "main"},
            )
        self.assertEqual(status, 403)
        self.assertEqual(database.db_pr_list(FLAT_OWNER_UI, "project"), [])

    def request(self, path, fields=None, *, binary=False):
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
            body = response.read()
            return response.status, body if binary else body.decode()
        finally:
            connection.close()

    def post_multipart(self, path, fields, files):
        boundary = "----pygithost-test-boundary"
        chunks = []
        for name, value in fields.items():
            chunks.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
            )
        for name, filename, content_type, data in files:
            chunks.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\nContent-Type: {content_type}\r\n\r\n'.encode()
            )
            chunks.append(data)
            chunks.append(b"\r\n")
        chunks.append(f"--{boundary}--\r\n".encode())
        body = b"".join(chunks)
        connection = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        try:
            connection.request(
                "POST",
                path,
                body=body,
                headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
            )
            response = connection.getresponse()
            return response.status, response.read().decode()
        finally:
            connection.close()

    def test_home_search_is_case_insensitive_and_has_empty_state(self):
        self.git("init", "--bare", self.root / "unrelated.git")
        status, page = self.request("/?q=PROJECT")
        self.assertEqual(status, 200)
        self.assertIn(self.base + '">', page)
        self.assertNotIn(f"/r/{FLAT_OWNER_UI}/unrelated", page)
        self.assertIn("Clear search", page)
        status, page = self.request("/?q=" + FLAT_OWNER_UI)
        self.assertEqual(status, 200)
        self.assertIn("unrelated", page)
        _, page = self.request("/?q=does-not-exist")
        self.assertIn("No matching repositories", page)
        _, page = self.request("/?" + urlencode({"q": '"><script>alert(1)</script>'}))
        self.assertNotIn("<script>alert(1)</script>", page)

    def test_create_repository_with_starter_files(self):
        _, page = self.request("/")
        self.assertIn('name="readme"', page)
        self.assertIn('<option value="C#">C#</option>', page)
        self.assertIn('<option value="MIT">MIT License</option>', page)
        fields = {"repo": "starter", "readme": "1", "gitignore": "C#", "license": "MIT"}
        status, page = self.request("/create-repo", fields)
        self.assertEqual(status, 200)
        self.assertIn("Repo created", page)
        repo = str(self.root / "starter.git")

        def show(name):
            return subprocess.check_output(
                ["git", "--git-dir=" + repo, "show", "HEAD:" + name], text=True
            )

        self.assertEqual(show("README.md"), "# starter\n")
        self.assertIn("[Bb]in/", show(".gitignore"))
        self.assertIn("MIT License", show("LICENSE"))
        self.assertNotIn("[year]", show("LICENSE"))
        status, page = self.request("/create-repo", {"repo": "bad", "license": "nope"})
        self.assertIn("Unknown .gitignore or license template", page)
        self.assertFalse((self.root / "bad.git").exists())

    def test_delete_repository_requires_typed_confirmation(self):
        name = f"{FLAT_OWNER_UI}/project"
        database.db_issue_create(FLAT_OWNER_UI, "project", "Doomed issue", "", None)
        status, page = self.request(self.base + "/settings")
        self.assertEqual(status, 200)
        self.assertIn("Danger zone", page)
        self.assertIn(f'data-expected="{name}"', page)
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page)[1]
        delete = self.base + "/settings/delete"

        status, page = self.request(delete, {"csrf": csrf, "confirm": "project"})
        self.assertEqual(status, 422)
        self.assertIn("Confirmation did not match", page)
        status, _ = self.request(delete, {"csrf": "forged", "confirm": name})
        self.assertEqual(status, 403)
        self.assertTrue(self.bare.exists())
        # Git leaves read-only objects; Windows cannot unlink them without help.
        for obj in (self.bare / "objects").rglob("*"):
            if obj.is_file():
                obj.chmod(0o444)

        archive = self.root.parent / (self.root.name + "-deleted")
        self.addCleanup(shutil.rmtree, archive, ignore_errors=True)
        status, page = self.request(delete, {"csrf": csrf, "confirm": name})
        self.assertEqual(status, 200)
        self.assertIn(f"Repository {name} was deleted and moved to the archive.", page)
        self.assertFalse(self.bare.exists())
        self.assertEqual(database.db_issue_list(FLAT_OWNER_UI, "project", None), [])
        self.assertEqual(self.request(self.base)[0], 404)
        self.assertEqual(self.request(f"/git/{FLAT_OWNER_UI}/project.git/info/refs")[0], 404)

        # Nothing was erased: Git history and rows are kept in the archive.
        [kept] = (archive / FLAT_OWNER_UI).iterdir()
        self.assertTrue(kept.name.startswith("project-"))
        history = self.git("--git-dir", kept / "project.git", "rev-parse", "main")
        self.assertEqual(history, self.sha)
        manifest = json.loads((kept / "manifest.json").read_text())
        self.assertEqual((manifest["owner"], manifest["repo"]), (FLAT_OWNER_UI, "project"))
        self.assertEqual(manifest["rows"]["issues"], 1)
        archived = sqlite3.connect(kept / "data.sqlite")
        try:
            titles = archived.execute("SELECT title FROM issues").fetchall()
        finally:
            archived.close()
        self.assertEqual(titles, [("Doomed issue",)])

    def test_delete_repository_requires_admin(self):
        _, page = self.request(self.base + "/settings")
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page)[1]
        with mock.patch.object(application.GitHTTPHandler, "_can_delete_repo", return_value=False):
            status, page = self.request(self.base + "/settings")
            self.assertIn("Only administrators can delete repositories", page)
            self.assertNotIn('name="confirm"', page)
            fields = {"csrf": csrf, "confirm": f"{FLAT_OWNER_UI}/project"}
            status, _ = self.request(self.base + "/settings/delete", fields)
        self.assertEqual(status, 403)
        self.assertTrue(self.bare.exists())

    def test_delete_repository_refuses_working_tree(self):
        status, page = self.request(f"/r/{FLAT_OWNER_UI}/source/settings")
        self.assertEqual(status, 200)
        self.assertIn("cannot be deleted from the web interface", page)
        _, home = self.request(self.base + "/settings")
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', home)[1]
        fields = {"csrf": csrf, "confirm": f"{FLAT_OWNER_UI}/source"}
        self.request(f"/r/{FLAT_OWNER_UI}/source/settings/delete", fields)
        self.assertTrue((self.source / ".git").is_dir())

    def test_multiple_pipeline_settings_and_manual_selection(self):
        self.save_document(
            {
                "defaults": {"triggers": {"manual": {"enabled": True}}},
                "pipelines": {
                    "lint": {"steps": [{"name": "Lint", "run": "echo lint"}]},
                    "build": {"steps": [{"name": "Build", "run": "echo build"}]},
                },
            }
        )
        status, history = self.request(self.base + "/ci")
        self.assertEqual(status, 200)
        self.assertIn(f'href="{self.base}/ci/run">Run pipeline</a>', history)
        self.assertIn('<details class="box ci-compact ci-run-filters"><summary>Filters', history)
        self.assertNotIn("Check configuration", history)
        self.assertNotIn("Queue run", history)
        status, page = self.request(self.base + "/ci/run?run_branch=main")
        self.assertEqual(status, 200)
        self.assertIn('name="run_branch"', page)
        self.assertIn("Check configuration", page)
        self.assertNotIn('id="ci-results"', page)
        self.assertIn('<option value="lint">lint</option>', page)
        self.assertIn('<option value="build">build</option>', page)
        status, stale = self.request(
            self.base + "/ci/run", {"branch": "main", "pipeline": "lint", "sha": "a" * 40}
        )
        self.assertEqual(status, 200)
        self.assertIn("Branch changed. Check its configuration again.", stale)
        self.assertIn('name="branch" value="main"', stale)
        self.assertEqual(database.db_ci_runs_list(FLAT_OWNER_UI, "project"), [])
        status, _ = self.request(self.base + "/ci/run", {"branch": "main", "pipeline": "lint"})
        self.assertEqual(status, 303)
        rows = database.db_ci_runs_list(FLAT_OWNER_UI, "project")
        self.assertEqual(len(rows), 1)
        meta = database.db_ci_run_metadata(FLAT_OWNER_UI, "project", rows[0][0])
        self.assertEqual(json.loads(meta["config"])["pipeline_id"], "lint")
        status, page = self.request(
            self.base + "/ci/config",
            {"configuration_json": '{"pipelines":{"lint":{"command":"echo old"}}}'},
        )
        self.assertEqual(status, 410)
        self.assertIn("ci/config.json", page)
        self.assertIsNone(database.db_ci_config_get(FLAT_OWNER_UI, "project"))

    def test_full_ci_documentation_and_examples_are_shown_in_page(self):
        status, page = self.request(self.base + "/ci/docs")
        self.assertEqual(status, 200)
        for heading in (
            "Every execution option",
            "Every deployment option",
            "Every repository setting",
            "Independent configuration",
            "Troubleshooting",
        ):
            self.assertIn(heading, page)
        self.assertIn("<table>", page)
        self.assertIn('src="/static/ci-docs.js"', page)
        self.assertIn('id="every-execution-option"', page)
        self.assertIn("This is the only project configuration entry point.", page)
        self.assertIn(f'href="{self.base}/ci/config">CI → Settings</a>', page)
        self.assertIn(f'href="{self.base}/ci/run">CI → Run pipeline</a>', page)
        self.assertIn("verify the configuration without deploying", page)
        self.assertIn(f'href="{self.base}/ci/docs?guide=migration">Migration guide</a>', page)
        self.assertIn(self.base + "/ci/docs?example=all-options", page)
        self.assertNotIn('href="examples/ci/', page)
        status, page = self.request(self.base + "/ci/docs?example=all-options")
        self.assertEqual(status, 200)
        self.assertIn("&quot;branches&quot;", page)
        self.assertIn('<code class="language-json">', page)
        self.assertIn("&quot;protected_branches&quot;", page)
        status, page = self.request(self.base + "/ci/docs?guide=deployment")
        self.assertEqual(status, 200)
        self.assertIn("Safe first run", page)
        status, page = self.request(self.base + "/ci/docs?guide=migration")
        self.assertEqual(status, 200)
        self.assertIn("Build the committed document", page)
        self.assertIn("Behavior changes at a glance", page)
        for path in ("?guide=../../LICENSE", "?example=../../pygithost.config"):
            status, _page = self.request(self.base + "/ci/docs" + path)
            self.assertEqual(status, 404)

    def test_grouped_configuration_page_is_repository_owned_and_rejects_saves(self):
        _, page = self.request(self.base + "/ci/config")
        self.assertIn("Project pipelines", page)
        self.assertIn("ci/config.json", page)
        self.assertNotIn('name="configuration_json"', page)
        document = json.loads(Path("docs/examples/ci/all-options.json").read_text())
        status, page = self.request(
            self.base + "/ci/config", {"configuration_json": json.dumps(document)}
        )
        self.assertEqual(status, 410)
        self.assertIn("ci/config.json", page)
        self.assertIsNone(database.db_ci_config_get(FLAT_OWNER_UI, "project"))

    def test_server_display_name_is_editable_persistent_and_escaped(self):
        _, home = self.request("/")
        self.assertIn('href="/admin/settings"', home)
        status, page = self.request("/admin/settings", {"display_name": "Team <Git>"})
        self.assertEqual(status, 200)
        self.assertIn("Settings saved", page)
        self.assertIn('class="app-brand" href="/">Team &lt;Git&gt;</a>', page)
        self.assertEqual(database.db_display_name_get(), "Team <Git>")
        _, repo = self.request(self.base)
        self.assertIn('class="app-brand" href="/">Team &lt;Git&gt;</a>', repo)
        _, settings = self.request("/admin/settings")
        self.assertIn('value="Team &lt;Git&gt;"', settings)
        self.request("/admin/settings", {"display_name": ""})
        _, home = self.request("/")
        self.assertIn('class="app-brand" href="/">pygithost</a>', home)

    def test_display_name_rejects_invalid_input(self):
        for value in ("x" * 81, "bad\nname", "bad\0name"):
            status, page = self.request("/admin/settings", {"display_name": value})
            self.assertEqual(status, 200)
            self.assertIn("without control characters", page)
            self.assertEqual(database.db_display_name_get(), "pygithost")

    def test_display_name_settings_require_admin(self):
        with (
            mock.patch("pygithost.application.REQUIRE_AUTH", True),
            mock.patch(
                "pygithost.application.GitHTTPHandler._require_session_auth",
                new=mock.AsyncMock(return_value=True),
            ),
            mock.patch("pygithost.application._require_admin", return_value=False),
        ):
            for fields in (None, {"display_name": "unauthorized"}):
                status, _ = self.request("/admin/settings", fields)
                self.assertEqual(status, 403)
        self.assertEqual(database.db_display_name_get(), "pygithost")

    def test_relative_time_handles_git_and_database_timestamps(self):
        now = datetime.now(timezone.utc)
        git_date = (now - timedelta(days=3, hours=1)).isoformat()
        database_date = (now - timedelta(days=4, hours=1)).strftime("%Y-%m-%d %H:%M:%S")
        self.assertTrue(application._relative_time(git_date).startswith("3 days"))
        self.assertTrue(application._relative_time(database_date).startswith("4 days"))
        self.assertEqual(application._relative_time(""), "—")

    def test_favicon_is_served_and_editable_in_settings(self):
        _, page = self.request("/admin/settings")
        self.assertIn('<link rel="icon" href="/favicon.ico">', page)
        self.assertIn('action="/admin/settings/favicon"', page)
        self.assertIn("Upload favicon", page)
        token = re.search(r'name="csrf" value="([^"]+)"', page)[1]

        status, default_icon = self.request("/favicon.ico", binary=True)
        self.assertEqual(status, 200)
        self.assertTrue(default_icon)

        png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"
            "+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
        )
        status, _ = self.post_multipart(
            "/admin/settings/favicon",
            {"csrf": token, "action": "upload"},
            [("favicon", "icon.png", "image/png", png)],
        )
        self.assertEqual(status, 303)
        _, page = self.request("/admin/settings?favicon=updated")
        self.assertIn("Favicon updated", page)
        self.assertEqual(database.db_favicon_get(), ("image/png", png))
        status, served = self.request("/favicon.ico", binary=True)
        self.assertEqual((status, served), (200, png))
        self.assertIn("Current: uploaded image/png", page)

        # Reject a mismatched file without replacing the uploaded icon.
        status, page = self.post_multipart(
            "/admin/settings/favicon",
            {"csrf": token, "action": "upload"},
            [("favicon", "fake.png", "image/png", b"<html>not an image</html>")],
        )
        self.assertEqual(status, 200)
        self.assertIn("does not look like", page)
        self.assertEqual(database.db_favicon_get(), ("image/png", png))

        status, _ = self.post_multipart(
            "/admin/settings/favicon", {"csrf": token, "action": "reset"}, []
        )
        self.assertEqual(status, 303)
        _, page = self.request("/admin/settings?favicon=reset")
        self.assertIn("Default favicon restored", page)
        self.assertIsNone(database.db_favicon_get())
        status, served = self.request("/favicon.ico", binary=True)
        self.assertEqual((status, served), (200, default_icon))

    def test_home_filesystem_scan_does_not_block_the_request_loop(self):
        def scan(_root):
            with self.assertRaises(RuntimeError):
                asyncio.get_running_loop()
            return [(FLAT_OWNER_UI, "project", "project.git")]

        with mock.patch("pygithost.application._scan_repos", side_effect=scan):
            status, page = self.request("/")
        self.assertEqual(status, 200)
        self.assertIn(self.base, page)

    def test_repository_page_reads_independent_metadata_concurrently(self):
        original = application._run_git
        active, peak = 0, 0

        async def tracked(*args, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            try:
                await asyncio.sleep(0.01)
                return await original(*args, **kwargs)
            finally:
                active -= 1

        with mock.patch("pygithost.application._run_git", side_effect=tracked):
            status, page = self.request(self.base)
        self.assertEqual(status, 200)
        self.assertIn("README.md", page)
        self.assertIn("Last commit message", page)
        self.assertGreaterEqual(peak, 3)

    def test_branches_show_metadata_filters_and_safe_actions(self):
        status, page = self.request(self.base + "/branches")
        self.assertEqual(status, 200)
        self.assertRegex(page, r'aria-current="page"><svg[^>]*>.*?</svg><span>Branches</span>')
        self.assertIn("Default branch", page)
        self.assertIn("Initial UI fixture", page)
        self.assertIn("CI fixture", page)
        self.assertIn('name="branch" value="feature/api"', page)
        self.assertNotIn('name="branch" value="release/1"', page)
        self.assertNotIn('name="branch" value="main"', page)
        self.assertIn('onsubmit="return confirm(', page)
        self.assertIn("source=feature%2Fapi", page)
        self.assertIn('<option value="merged">Merged branches</option>', page)
        self.assertIn('class="btn btn-primary repo-new-button" href="#new-branch"', page)
        self.assertIn('document.getElementById("new-branch")', page)
        self.assertIn('href="' + self.base + '/branches#new-branch"', page)
        _, page = self.request(self.base + "/branches?q=FEATURE&sort=name")
        articles = page.split('<article class="repo-branch-row">')[1:]
        self.assertEqual(len(articles), 1)
        self.assertIn("feature/api", articles[0])
        _, page = self.request(self.base + "/branches?view=protected")
        articles = page.split('<article class="repo-branch-row">')[1:]
        self.assertEqual(len(articles), 1)
        self.assertIn("release/1", articles[0])
        _, page = self.request(self.base + "/branches?q=missing")
        self.assertIn("No matching branches", page)
        with mock.patch("pygithost.application._has_write_scope", return_value=False):
            _, page = self.request(self.base + "/branches")
        self.assertNotIn('action="' + self.base + '/branches/delete"', page)
        self.assertNotIn('action="' + self.base + '/branches/create"', page)
        self.assertNotIn('class="btn btn-primary repo-new-button" href="#new-branch"', page)
        self.assertNotIn('document.getElementById("new-branch")', page)

    def test_branches_merged_into_default_are_marked(self):
        # Fast-forward the default branch through one topic branch, then leave
        # another topic branch with commits that never reached the default.
        self.git("-C", self.source, "checkout", "-b", "topic/merged")
        (self.source / "merged.txt").write_text("merged\n")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Merged topic")
        self.git("-C", self.source, "push", str(self.bare), "topic/merged")
        merged_sha = self.git("--git-dir", self.bare, "rev-parse", "topic/merged")
        self.git("--git-dir", self.bare, "update-ref", "refs/heads/main", merged_sha)

        self.git("-C", self.source, "checkout", "-b", "topic/open", "main")
        (self.source / "open.txt").write_text("open\n")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Open topic")
        self.git("-C", self.source, "push", str(self.bare), "topic/open")

        _, page = self.request(self.base + "/branches?q=topic%2Fmerged")
        articles = page.split('<article class="repo-branch-row">')[1:]
        self.assertEqual(len(articles), 1)
        self.assertIn("pill-merged", articles[0])
        self.assertIn("Merged", articles[0])

        _, page = self.request(self.base + "/branches?q=topic%2Fopen")
        articles = page.split('<article class="repo-branch-row">')[1:]
        self.assertEqual(len(articles), 1)
        self.assertNotIn("pill-merged", articles[0])

        # The merged filter shows only branches contained in the default branch.
        _, page = self.request(self.base + "/branches?view=merged&q=topic")
        articles = page.split('<article class="repo-branch-row">')[1:]
        self.assertEqual(len(articles), 1)
        self.assertIn("topic/merged", articles[0])
        self.assertNotIn("topic/open", "".join(articles))
        self.assertIn("Merged branches", page)

        # The default branch is labelled Default, never Merged.
        _, page = self.request(self.base + "/branches")
        default_section = page.split("<h2>Default branch</h2>", 1)[1].split("</article>", 1)[0]
        self.assertIn("repo-default", default_section)
        self.assertNotIn("pill-merged", default_section)

    def test_home_pagination_preserves_search(self):
        repos = [("owner", f"app-{index:02}", f"app-{index:02}.git") for index in range(30)]
        with mock.patch("pygithost.application._scan_repos", return_value=repos):
            status, first = self.request("/?q=app")
            self.assertEqual(status, 200)
            self.assertIn("Page 1", first)
            self.assertIn('rel="next"', first)
            self.assertNotIn('href="/r/owner/app-25"', first)
            _, second = self.request("/?q=app&page=2")
            self.assertIn("Page 2", second)
            self.assertIn('href="/r/owner/app-25"', second)
            self.assertIn('href="/?q=app&amp;page=1&amp;per_page=25"', second)
            self.assertNotIn('rel="next"', second)

    def test_first_last_and_page_size_work_across_lists(self):
        repos = [("owner", f"app-{index:02}", f"app-{index:02}.git") for index in range(35)]
        with mock.patch("pygithost.application._scan_repos", return_value=repos):
            _, first = self.request("/?q=app&per_page=10")
            self.assertIn('aria-label="Go to last page"', first)
            self.assertIn("page=4&amp;per_page=10", first)
            self.assertIn("Showing 1–10 of 35", first)
            _, last = self.request("/?q=app&per_page=10&page=4")
            self.assertIn('href="/r/owner/app-34"', last)
            self.assertIn("Showing 31–35 of 35", last)
            self.assertIn('aria-label="Go to first page"', last)
            self.assertNotIn('aria-label="Go to last page"', last)
        for index in range(35):
            commit = f"{index:040x}"
            run_id = database.db_ci_run_create(
                FLAT_OWNER_UI, "project", "push", "main", commit, "{}"
            )
            database.db_ci_run_update(run_id, status="success")
            database.db_deployment_claim(run_id, FLAT_OWNER_UI, "project", commit)
            database.db_deployment_finish(run_id, "success", "")
        for suffix in ("/ci?status=success", "/ci/deployments?"):
            _, first = self.request(self.base + suffix + "&per_page=10")
            _, last = self.request(self.base + suffix + "&per_page=10&page=4")
            self.assertIn("page=4&amp;per_page=10", first)
            self.assertIn("Showing 31–35 of 35", last)
            self.assertIn('aria-label="Go to first page"', last)

    def test_tokens_and_users_tables_are_paginated(self):
        tokens = [
            (index, f"token-{index:02}", "read", True, "2026-01-01", None, None, "active")
            for index in range(30)
        ]
        with (
            mock.patch("pygithost.application.db_list_tokens_for_user", return_value=tokens),
            mock.patch("pygithost.application.db_token_owner_without_auth", return_value=1),
        ):
            _, first = self.request("/tokens")
            _, second = self.request("/tokens?page=2")
        self.assertIn("token-00", first)
        self.assertNotIn("token-25", first)
        self.assertIn("token-25", second)
        self.assertNotIn("token-00", second)
        self.assertIn('rel="prev"', second)
        users = [(index, f"person-{index:02}", False, True, "2026-01-01") for index in range(30)]
        with (
            mock.patch("pygithost.application._require_admin", return_value=True),
            mock.patch("pygithost.application.db_list_users", return_value=users),
        ):
            _, page = self.request("/admin/users?page=2")
        table = page.split("All users</h2><table>", 1)[1].split("</table>", 1)[0]
        self.assertIn("person-25", table)
        self.assertNotIn("person-00", table)
        self.assertIn('value="0">person-00</option>', page)  # Reset form still covers all users.

    def test_root_and_tree_show_all_files_while_commit_files_remain_paginated(self):
        (self.source / "src").mkdir()
        for index in range(30):
            (self.source / f"file-{index:02}.txt").write_text("root")
            (self.source / "src" / f"nested-{index:02}.txt").write_text("nested")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Many files")
        sha = self.git("-C", self.source, "rev-parse", "HEAD")
        self.git("-C", self.source, "push", self.bare, "main")
        for suffix, first_name, last_name in [
            ("", "file-00.txt", "file-29.txt"),
            ("/tree/main/src/", "nested-00.txt", "nested-29.txt"),
        ]:
            _, first = self.request(self.base + suffix)
            _, second = self.request(self.base + suffix + "?page=2")
            table = first.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
            self.assertIn(first_name, table)
            self.assertIn(last_name, table)
            self.assertNotIn('aria-label="Pagination"', first)
            table = second.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
            self.assertIn(last_name, table)
            self.assertIn(first_name, table)
            self.assertIn("Many files", table)
            self.assertNotIn('aria-label="Pagination"', second)
        _, first = self.request(self.base + "/commit/" + sha)
        _, second = self.request(self.base + "/commit/" + sha + "?page=2")
        self.assertIn('rel="next"', first)
        self.assertIn('rel="prev"', second)
        _, expanded = self.request(self.base + "?per_page=100")
        table = expanded.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertIn("file-00.txt", table)
        self.assertIn("file-29.txt", table)
        self.assertEqual(table.count('class="repo-entry-message"><a'), 33)

    def test_wide_directories_are_paginated_per_page(self):
        (self.source / "wide").mkdir()
        for index in range(150):
            (self.source / "wide" / f"wide-{index:03}.txt").write_text("wide")
            (self.source / f"root-{index:03}.txt").write_text("root")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Wide folder")
        self.git("-C", self.source, "push", self.bare, "main")
        # The repository root also pages once it holds more than 100 entries
        # (150 root files + the README and the wide folder).
        _, first = self.request(self.base)
        table = first.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertEqual(table.count('<td class="repo-entry-name">'), 100)
        self.assertIn('aria-label="Pagination"', first)
        self.assertIn("per_page=100", first)
        _, second = self.request(self.base + "?page=2")
        table = second.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertGreater(table.count('<td class="repo-entry-name">'), 0)
        self.assertLess(table.count('<td class="repo-entry-name">'), 100)
        self.assertIn('rel="prev"', second)
        # Folder pages keep the ref and subpath in pagination links.
        _, first = self.request(self.base + "/tree/main/wide/")
        table = first.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertEqual(table.count('<td class="repo-entry-name">'), 100)
        self.assertIn("/tree/main/wide/?page=2", first)
        _, second = self.request(self.base + "/tree/main/wide/?page=2")
        table = second.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertEqual(table.count('<td class="repo-entry-name">'), 50)
        self.assertIn('rel="prev"', second)
        _, small = self.request(self.base + "/tree/main/wide/?per_page=10&page=2")
        table = small.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertEqual(table.count('<td class="repo-entry-name">'), 10)
        # Out-of-range pages clamp to the last page instead of rendering empty.
        _, clamped = self.request(self.base + "/tree/main/wide/?page=9999")
        table = clamped.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        self.assertEqual(table.count('<td class="repo-entry-name">'), 50)

    def test_pull_requests_and_artifacts_are_paginated(self):
        user_id = self.fixture_user()
        for index in range(30):
            database.db_pr_create(
                FLAT_OWNER_UI, "project", f"Request {index:02}", "", "feature/api", "main", user_id
            )
            run_id = database.db_ci_run_create(
                FLAT_OWNER_UI, "project", "push", "main", self.sha, "{}"
            )
            database.db_ci_artifact_set(run_id, b"zip")
            database.db_ci_run_update(run_id, status="success")
        for suffix in ("/pulls?status=open", "/artifacts?"):
            _, first = self.request(self.base + suffix)
            _, second = self.request(self.base + suffix + "&page=2")
            self.assertIn('rel="next"', first)
            self.assertIn('rel="prev"', second)
            self.assertNotIn('rel="next"', second)
        _, second = self.request(self.base + "/pulls?status=open&page=2")
        self.assertIn("Request 00", second)
        self.assertNotIn("Request 29", second)
        self.assertIn("status=open&amp;page=1", second)

    def test_branch_pagination_preserves_sort_and_filter(self):
        for index in range(30):
            self.git("--git-dir", self.bare, "branch", f"topic-{index:02}", "main")
        _, first = self.request(self.base + "/branches?q=topic&sort=name")
        _, second = self.request(self.base + "/branches?q=topic&sort=name&page=2")
        self.assertIn("topic-00", first)
        self.assertNotIn('data-branch="topic-29"', first)
        self.assertIn("topic-29", second)
        self.assertIn("q=topic&amp;sort=name&amp;page=1", second)

    def test_pull_request_commit_pagination_and_history_page_links(self):
        self.git("-C", self.source, "commit", "--allow-empty", "-m", "Feature commit")
        self.git("-C", self.source, "push", self.bare, "HEAD:feature/api")
        user_id = self.fixture_user()
        pr_id = database.db_pr_create(
            FLAT_OWNER_UI, "project", "Paged PR", "", "feature/api", "main", user_id
        )
        commits = [
            {
                "hash": f"{index:040x}",
                "subject": f"Paged commit {index:02}",
                "author_name": "Test",
                "date": "2026-01-01T12:00:00+00:00",
            }
            for index in range(60)
        ]

        async def git_commits(_bare, _ref, limit=100, skip=0, **_kwargs):
            return commits[skip : skip + limit]

        with (
            mock.patch("pygithost.application._git_list_commits", side_effect=git_commits),
            mock.patch(
                "pygithost.application._git_commit_count", new=mock.AsyncMock(return_value=60)
            ),
        ):
            _, first = self.request(self.base + f"/pulls/{pr_id}?tab=commits")
            _, second = self.request(self.base + f"/pulls/{pr_id}?page=2")
            self.assertIn("Paged commit 00", first)
            self.assertNotIn("Paged commit 25", first)
            self.assertIn("Paged commit 25", second)
            self.assertNotIn("Paged commit 00", second)
            self.assertIn('rel="prev"', second)
            _, history = self.request(self.base + "/commits?ref=main&page=2")
            self.assertIn("Paged commit 50", history)
            self.assertNotIn("Paged commit 00", history)
            self.assertIn('rel="prev"', history)
            self.assertEqual(history.count('aria-label="Pagination"'), 2)
            self.assertIn('rel="prev"', history.split('<tbody id="commitRows">', 1)[0])

    def test_run_and_deployment_pagination(self):
        ids = []
        for index in range(28):
            commit = f"{index:040x}"
            run_id = database.db_ci_run_create(
                FLAT_OWNER_UI, "project", "push", "main", commit, "{}"
            )
            database.db_ci_run_update(run_id, status="success")
            database.db_deployment_claim(run_id, FLAT_OWNER_UI, "project", commit)
            database.db_deployment_finish(run_id, "success", "done")
            ids.append(run_id)
        for suffix in ("/ci?status=success", "/ci/deployments?"):
            status, first = self.request(self.base + suffix)
            self.assertEqual(status, 200)
            self.assertIn("Page 1", first)
            self.assertIn('rel="next"', first)
            _, second = self.request(self.base + suffix + "&page=2")
            self.assertIn("Page 2", second)
            self.assertIn('rel="prev"', second)
            self.assertNotIn('rel="next"', second)
        _, page = self.request(self.base + "/ci?status=success&page=2")
        self.assertIn("status=success&amp;page=1", page)

    def test_run_warning_badges_filters_pagination_and_details(self):
        warning_ids = []
        for _ in range(28):
            run_id = database.db_ci_run_create(
                FLAT_OWNER_UI, "project", "push", "main", self.sha, "{}"
            )
            database.db_ci_run_update(
                run_id,
                status="success",
                warnings="Cleanup failed: <script>unsafe</script>",
                reason="Deployment skipped: example",
            )
            warning_ids.append(run_id)
        clean = database.db_ci_run_create(FLAT_OWNER_UI, "project", "push", "main", self.sha, "{}")
        database.db_ci_run_update(clean, status="success")
        _, first = self.request(self.base + "/ci?warnings=yes&status=success")
        self.assertIn("<summary>Filters (2 active)</summary>", first)
        self.assertIn('class="ci-warning-badge"', first)
        self.assertIn("warnings=yes", first)
        self.assertIn("of 28", first)
        self.assertNotIn(f'class="ci-run-link" href="{self.base}/ci/runs/{clean}"', first)
        _, second = self.request(self.base + "/ci?warnings=yes&status=success&page=2&partial=1")
        self.assertNotIn("ci-run-filters", second)
        self.assertIn("Page 2", second)
        self.assertIn("warnings=yes", second)
        _, without = self.request(self.base + "/ci?warnings=no")
        self.assertNotIn('class="ci-warning-badge"', without)
        self.assertIn(f'class="ci-run-link" href="{self.base}/ci/runs/{clean}"', without)
        _, detail = self.request(self.base + f"/ci/runs/{warning_ids[0]}")
        self.assertIn('id="ci-run-warnings"', detail)
        self.assertIn("Deployment skipped: example", detail)
        self.assertIn("&lt;script&gt;unsafe&lt;/script&gt;", detail)
        self.assertNotIn("<script>unsafe</script>", detail)

    def test_workflow_sidebar_filters_runs_and_preserves_selection(self):
        self.save_document(
            {
                "pipelines": {
                    "lint": {"steps": [{"name": "Lint", "run": "true"}]},
                    "build": {"steps": [{"name": "Build", "run": "true"}]},
                }
            }
        )
        lint_run = database.db_ci_run_create(
            FLAT_OWNER_UI, "project", "push", "main", self.sha, '{"pipeline_id":"lint"}'
        )
        older = database.db_ci_run_create(
            FLAT_OWNER_UI, "project", "manual", "main", self.sha, '{"pipeline_id":"retired"}'
        )
        database.db_ci_run_update(lint_run, status="success")
        database.db_ci_run_update(older, status="success")
        status, page = self.request(self.base + "/ci")
        self.assertEqual(status, 200)
        self.assertIn("All workflows", page)
        self.assertIn("2 workflow runs", page)
        self.assertIn('class="ci-workflow-list"', page)
        self.assertIn("pipeline=retired", page)
        self.assertIn("pipeline=build", page)
        self.assertIn('class="ci-run-marker" data-status="success"', page)
        path = self.base + "/ci?pipeline=lint&status=success"
        status, filtered = self.request(path)
        self.assertEqual(status, 200)
        self.assertIn('name="pipeline" value="lint"', filtered)
        self.assertIn("1 workflow run", filtered)
        self.assertIn("lint #", filtered)
        self.assertIn(f'/ci/runs/{lint_run}">CI fixture</a>', filtered)
        self.assertNotIn(f"/ci/runs/{older}", filtered)
        status, fragment = self.request(path + "&partial=1")
        self.assertEqual(status, 200)
        self.assertIn("1 workflow run", fragment)
        self.assertNotIn("ci-workflow-nav", fragment)
        self.assertNotIn(f"/ci/runs/{older}", fragment)

    def test_workflow_run_title_uses_pr_head_commit_subject(self):
        self.git("-C", self.source, "commit", "--allow-empty", "-m", "Fix <runner> timeout")
        head_sha = self.git("-C", self.source, "rev-parse", "HEAD")
        self.git("-C", self.source, "push", self.bare, "HEAD:refs/heads/feature/api")
        pr_id = database.db_pr_create(
            FLAT_OWNER_UI,
            "project",
            "Improve workflow reliability",
            "",
            "feature/api",
            "main",
            self.fixture_user(),
        )
        run_id = database.db_ci_run_create(
            FLAT_OWNER_UI,
            "project",
            "pull_request",
            "main",
            self.sha,
            json.dumps({"pr_number": pr_id, "head_commit": head_sha, "head_branch": "feature/api"}),
        )
        for suffix in ("/ci", "/ci?partial=1", f"/ci/runs/{run_id}"):
            with self.subTest(suffix=suffix):
                status, body = self.request(self.base + suffix)
                self.assertEqual(status, 200)
                self.assertIn("Fix &lt;runner&gt; timeout", body)
                self.assertIn(f"/commit/{head_sha}", body)
                self.assertIn(f"/pulls/{pr_id}", body)
                self.assertIn("Improve workflow reliability", body)
                self.assertIn("Opened by pagination-user", body)
                self.assertIn("feature/api", body)

    def test_retention_and_deployment_editor_posts_are_rejected(self):
        content = 'import sys\nprint("deploying", sys.argv[1])\n'
        for document in (
            {
                "pipelines": {},
                "settings": {
                    "artifact_retention_days": 0,
                    "artifact_retention_count": 12,
                    "run_retention_count": 0,
                },
            },
            {
                "pipelines": {
                    "default": {
                        "steps": [{"name": "Tests", "run": "echo tests"}],
                        "deployment": {"run_with": "python", "script_content": content},
                    }
                }
            },
        ):
            with self.subTest(document=document):
                status, page = self.request(
                    self.base + "/ci/config",
                    {"configuration_json": json.dumps(document)},
                )
                self.assertEqual(status, 410)
                self.assertIn("ci/config.json", page)
        self.assertIsNone(database.db_ci_config_get(FLAT_OWNER_UI, "project"))

    def test_branch_to_pr_prefills_source_and_target(self):
        status, page = self.request(self.base + "/pulls?source=feature%2Fapi&target=main")
        self.assertEqual(status, 200)
        self.assertIn('href="/r/root/project/pulls/new', page)
        status, page = self.request(self.base + "/pulls/new?source=feature%2Fapi&target=main")
        self.assertEqual(status, 200)
        self.assertIn('<option value="feature/api" selected>', page)
        self.assertIn('action="/r/root/project/pulls/create"', page)

    def test_delete_rejects_changed_protected_and_default_branches(self):
        self.git("-C", self.source, "commit", "--allow-empty", "-m", "New branch work")
        new_sha = self.git("-C", self.source, "rev-parse", "HEAD")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/feature/api")
        _, page = self.request(
            self.base + "/branches/delete", {"branch": "feature/api", "expected_commit": self.sha}
        )
        self.assertIn("Branch changed", page)
        self.assertEqual(self.git("--git-dir", self.bare, "rev-parse", "feature/api"), new_sha)
        _, page = self.request(
            self.base + "/branches/delete", {"branch": "release/1", "expected_commit": self.sha}
        )
        self.assertIn("Protected branches cannot be deleted", page)
        _, page = self.request(
            self.base + "/branches/delete", {"branch": "main", "expected_commit": self.sha}
        )
        self.assertIn("Default branch is protected", page)
        _, page = self.request(
            self.base + "/branches/delete", {"branch": "feature/api", "expected_commit": new_sha}
        )
        self.assertIn("Branch deleted", page)

    def test_repository_navigation_available_on_code_views(self):
        for path in (
            "",
            "/commits?ref=main",
            "/tree/main/",
            "/blob/main/README.md",
            "/commit/" + self.sha,
        ):
            with self.subTest(path=path):
                status, page = self.request(self.base + path)
                self.assertEqual(status, 200)
                self.assertIn('aria-label="Repository navigation"', page)
                self.assertRegex(
                    page, r'aria-current="page">(<svg[^>]*>.*?</svg>)?<span>Code</span>'
                )

    def test_repository_header_is_identical_and_precedes_tab_content(self):
        headers = []
        for path in (
            "",
            "/branches",
            "/pulls",
            "/ci",
            "/ci/config",
            "/ci/docs",
            "/artifacts",
            "/commits?ref=main",
            "/tree/main/",
            "/blob/main/README.md",
        ):
            with self.subTest(path=path):
                status, page = self.request(self.base + path)
                self.assertEqual(status, 200)
                header = page.split('<header class="repo-header">', 1)[1].split("</header>", 1)[0]
                headers.append(header)
                main = page.split('<main class="', 1)[1].split(">", 1)[1]
                self.assertTrue(
                    main.startswith('<div class="repo-navigation">')
                    or main.startswith('<div class="repo-ci-navigation">')
                )
                self.assertLess(
                    page.index('<header class="repo-header">'),
                    page.index('aria-label="Repository navigation"'),
                )
        self.assertTrue(all(header == headers[0] for header in headers))

    def test_code_dropdown_uses_current_ref_and_no_redundant_all_repos_button(self):
        for path, ref in (
            ("", "main"),
            ("/tree/feature%2Fapi/", "feature%2Fapi"),
            ("/commit/" + self.sha, self.sha),
            ("/blob/main/README.md", "main"),
        ):
            with self.subTest(path=path):
                status, page = self.request(self.base + path)
                self.assertEqual(status, 200)
                self.assertIn('class="repo-code-menu"', page)
                self.assertIn(f"/archive.zip?ref={ref}", page)
                self.assertIn('aria-label="Repository clone URL"', page)
                self.assertIn('data-path="/git/project.git"', page)
                self.assertNotIn("All repos</a>", page)
                self.assertNotIn("USERNAME:PASSWORD@", page)

    def test_source_zip_exports_exact_branch_or_commit_without_git_history(self):
        (self.source / "new.txt").write_text("New branch file")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Feature snapshot")
        new_sha = self.git("-C", self.source, "rev-parse", "HEAD")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/feature/api")
        for ref, sha, has_new in (
            ("main", self.sha, False),
            ("feature/api", new_sha, True),
            (self.sha, self.sha, False),
        ):
            with self.subTest(ref=ref):
                status, archive = self.request(
                    self.base + "/archive.zip?" + urlencode({"ref": ref}), binary=True
                )
                self.assertEqual(status, 200)
                with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
                    prefix = f"project-{sha[:8]}/"
                    self.assertEqual(zipped.read(prefix + "README.md"), b"Repository fixture\n")
                    self.assertEqual(prefix + "new.txt" in zipped.namelist(), has_new)
                    self.assertFalse(any(".git" in name.split("/") for name in zipped.namelist()))
        for ref in ("", "--help", "bad\r\nref"):
            status, _ = self.request(self.base + "/archive.zip?" + urlencode({"ref": ref}))
            self.assertEqual(status, 400)
        status, _ = self.request(self.base + "/archive.zip?ref=missing")
        self.assertEqual(status, 404)

    def test_ci_run_details_have_commit_title_and_compact_disclosures(self):
        config = {"command": "echo saved command", "runner": "host", "image": "python:3.14-slim"}
        run_id = database.db_ci_run_create(
            FLAT_OWNER_UI, "project", "push", "main", self.sha, "{}", json.dumps(config)
        )
        database.db_ci_run_update(
            run_id,
            status="success",
            output="raw-output-marker\n" * 100,
            return_code=0,
            started_at="2026-01-01T12:00:00+00:00",
            finished_at="2026-01-01T12:00:10+00:00",
        )
        path = self.base + f"/ci/runs/{run_id}"
        status, page = self.request(path)
        self.assertEqual(status, 200)
        self.assertIn('id="ci-run-title">Initial UI fixture</h2>', page)
        self.assertIn(f"Run #{run_id}", page)
        self.assertIn('class="ci-run-summary"', page)
        self.assertIn('class="ci-run-sidebar" aria-label="Run navigation"', page)
        self.assertIn('href="#ci-run-overview">Summary</a>', page)
        self.assertIn('href="#ci-run-job"', page)
        self.assertIn('href="#ci-run-output">Combined log</a>', page)
        self.assertIn("This run has no recorded repository configuration commit.", page)
        self.assertNotIn('id="ci-run-artifacts"', page)
        self.assertIn('<details id="ci-run-metadata" class="ci-run-disclosure">', page)
        self.assertIn('<details id="ci-run-config" class="ci-run-disclosure">', page)
        self.assertIn('<details id="ci-run-output" class="box ci-run-output" open>', page)
        self.assertIn("saved command", page)
        self.assertIn("raw-output-marker", page)
        steps = [
            {
                "name": "Tests",
                "status": "success",
                "duration": "10s",
                "return_code": 0,
                "started_at": "2026-01-01T12:00:00+00:00",
                "finished_at": "2026-01-01T12:00:10+00:00",
                "output": "step-output-marker",
            }
        ]
        database.db_ci_steps_set(run_id, json.dumps(steps))
        database.db_ci_artifact_set(run_id, b"fixture")
        _, page = self.request(path)
        self.assertIn("Combined run log", page)
        self.assertIn('id="ci-run-job-title">default</h2>', page)
        self.assertIn('href="#ci-run-artifacts"', page)
        self.assertIn(f"ci-{run_id}-artifacts.zip", page)
        self.assertIn("Download ZIP", page)
        self.assertIn('<details id="ci-run-output" class="box ci-run-output">', page)
        self.assertIn('<details id="ci-step-0" class="ci-step">', page)
        self.assertIn("step-output-marker", page)
        self.assertIn("expanded.has(item.id)", page)
        self.assertIn("positions.get(item.id)", page)
        _, fragment = self.request(path + "?partial=1")
        self.assertIn('id="ci-run-result"', fragment)
        self.assertIn('id="ci-run-job"', fragment)
        self.assertNotIn('id="ci-run-title"', fragment)
        self.assertNotIn('class="app-header"', fragment)

    def test_ci_run_title_falls_back_when_commit_is_unavailable(self):
        run_id = database.db_ci_run_create(
            FLAT_OWNER_UI, "project", "manual", "main", "a" * 40, "{}"
        )
        _, page = self.request(self.base + f"/ci/runs/{run_id}")
        self.assertIn('id="ci-run-title">Manual run on main</h2>', page)

    def test_ci_run_links_to_full_configuration_at_recorded_commit(self):
        recorded = self.save_document(
            {
                "pipelines": {
                    "lint": {"steps": [{"name": "Lint", "run": "echo original-run-config"}]}
                }
            }
        )
        later = self.save_document(
            {
                "pipelines": {
                    "lint": {"steps": [{"name": "Lint", "run": "echo newer-branch-config"}]}
                }
            }
        )
        run_id = database.db_ci_run_create(
            FLAT_OWNER_UI,
            "project",
            "pull_request",
            "main",
            later,
            json.dumps({"configuration_commit": recorded, "head_commit": later}),
        )
        status, page = self.request(self.base + f"/ci/runs/{run_id}")
        self.assertEqual(status, 200)
        blob = f"/blob/{recorded}/ci/config.json"
        disclosure = page.split('<details id="ci-run-config"', 1)[1].split("</details>", 1)[0]
        self.assertIn(f'href="{self.base}{blob}"', disclosure)
        self.assertIn(f'href="{self.base}{blob}?raw=1"', disclosure)
        self.assertNotIn('href="#ci-run-configuration"', page)
        self.assertNotIn(f"/blob/{later}/ci/config.json", page)
        status, contents = self.request(self.base + blob + "?raw=1")
        self.assertEqual(status, 200)
        self.assertIn("original-run-config", contents)
        self.assertNotIn("newer-branch-config", contents)

    def test_file_view_has_read_only_actions_breadcrumbs_and_line_links(self):
        status, page = self.request(self.base + "/blob/main/README.md")
        self.assertEqual(status, 200)
        for label in (
            "Raw</a>",
            "Download</a>",
            "Copy contents</button>",
            "Permalink</a>",
            "History</a>",
        ):
            self.assertIn(label, page)
        self.assertIn('aria-label="File path"', page)
        self.assertIn('id="L1" href="#L1"', page)
        self.assertIn(f"/blob/{self.sha}/README.md?raw=1", page)
        self.assertIn("path=README.md", page)
        self.assertIn('id="repo-file-source"', page)
        self.assertIn('id="repo-file-viewport"', page)
        self.assertIn('aria-label="Scrollable file contents"', page)
        self.assertIn('id="repo-file-horizontal"', page)
        self.assertIn('aria-label="Scroll file horizontally"', page)
        self.assertIn("horizontalScroll.scrollLeft = fileViewport.scrollLeft", page)

    def test_file_raw_and_download_preserve_bytes_and_have_safe_headers(self):
        content = b'<script>alert("file contents")</script>\r\n'
        (self.source / "example.html").write_bytes(content)
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "HTML fixture")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
        for mode in ("raw", "download"):
            connection = http.client.HTTPConnection("127.0.0.1", self.server.port)
            try:
                connection.request("GET", self.base + f"/blob/main/example.html?{mode}=1")
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), content)
                self.assertEqual(response.getheader("X-Content-Type-Options"), "nosniff")
                self.assertIn("sandbox", response.getheader("Content-Security-Policy"))
                self.assertIn(
                    "attachment" if mode == "download" else "inline",
                    response.getheader("Content-Disposition"),
                )
                self.assertNotIn("text/html", response.getheader("Content-Type"))
            finally:
                connection.close()
        _, page = self.request(self.base + "/blob/main/example.html")
        self.assertNotIn('<script>alert("file contents")</script>', page)
        self.assertIn("&lt;script&gt;", page)

    def test_file_history_excludes_unrelated_commits(self):
        (self.source / "other.txt").write_text("unrelated")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Unrelated file change")
        (self.source / "README.md").write_text("Updated documentation\n")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Update README fixture")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
        status, page = self.request(self.base + "/commits?ref=main&path=README.md")
        self.assertEqual(status, 200)
        self.assertIn("Update README fixture", page)
        self.assertIn("Initial UI fixture", page)
        self.assertNotIn("Unrelated file change", page)
        _, response = self.request(self.base + "/commits?ref=main&path=README.md&partial=1")
        history = json.loads(response)["commits"]
        self.assertEqual(len(history), 2)

    def test_binary_file_view_avoids_text_preview(self):
        (self.source / "binary.bin").write_bytes(b"\0\xff\x01")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Binary fixture")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
        _, page = self.request(self.base + "/blob/main/binary.bin")
        self.assertIn("Binary file", page)
        self.assertNotIn('id="repo-file-source"', page)
        self.assertNotIn('id="repo-copy-file"', page)

    def test_large_files_skip_highlighting_but_keep_line_numbers_and_raw_download(self):
        for name, content in (
            ("large.py", "x" * (100 * 1024 + 1)),
            ("many-lines.py", 'print("line")\n' * 2001),
        ):
            with self.subTest(name=name):
                (self.source / name).write_text(content)
                self.git("-C", self.source, "add", ".")
                self.git("-C", self.source, "commit", "-m", "Large file fixture")
                self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
                status, page = self.request(self.base + "/blob/main/" + name)
                self.assertEqual(status, 200)
                self.assertIn('class="language-none"', page)
                self.assertNotIn("Enable highlighting anyway?", page)
                self.assertNotIn("temporarily unresponsive", page)
                self.assertIn('id="repo-highlight-file"', page)
                self.assertIn('id="L1"', page)
                self.assertIn("if (true) { updateFileScroll(); return; }", page)
                _, raw = self.request(self.base + "/blob/main/" + name + "?raw=1")
                self.assertEqual(raw, content)

    def test_file_view_has_no_line_or_byte_preview_cutoff(self):
        fixtures = (
            ("long.py", 'print("row")\n' * 6000 + "LAST_LINE_MARKER\n"),
            ("wide.py", "x" * (1024 * 1024 + 1) + "\nLAST_BYTE_MARKER\n"),
        )
        for name, content in fixtures:
            with self.subTest(name=name):
                (self.source / name).write_text(content)
                self.git("-C", self.source, "add", ".")
                self.git("-C", self.source, "commit", "-m", "Complete file fixture")
                self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
                status, page = self.request(self.base + "/blob/main/" + name)
                self.assertEqual(status, 200)
                self.assertIn(content.splitlines()[-1], page)
                self.assertNotIn("Preview limited", page)
                self.assertIn('class="language-none"', page)
                self.assertNotIn('role="note"', page)
                if name == "long.py":
                    self.assertIn('id="L6001"', page)

    def test_folder_and_file_views_share_clickable_breadcrumbs(self):
        folder = self.source / "CapaNegocio" / "Inventario"
        folder.mkdir(parents=True)
        (folder / "Productos_Datos.cs").write_text("class Productos_Datos {}\n")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Nested source fixture")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
        for kind, path in (
            ("tree", "CapaNegocio/Inventario/"),
            ("blob", "CapaNegocio/Inventario/Productos_Datos.cs"),
        ):
            with self.subTest(kind=kind):
                status, page = self.request(self.base + f"/{kind}/main/{path}")
                self.assertEqual(status, 200)
                label = "Folder path" if kind == "tree" else "File path"
                breadcrumb = page.split(f'aria-label="{label}">', 1)[1].split("</nav>", 1)[0]
                self.assertIn(f'href="{self.base}/tree/main/"', breadcrumb)
                self.assertIn(f'href="{self.base}/tree/main/CapaNegocio/"', breadcrumb)
                self.assertIn("Inventario", breadcrumb)
                if kind == "blob":
                    self.assertIn(
                        f'href="{self.base}/tree/main/CapaNegocio/Inventario/"', breadcrumb
                    )
                    self.assertIn('aria-current="page">Productos_Datos.cs', breadcrumb)
                else:
                    self.assertIn('aria-current="page">Inventario', breadcrumb)

    def test_repository_language_sidebar_uses_default_branch(self):
        (self.source / "Example.cs").write_text("class Example {}\n")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Language fixture")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
        status, page = self.request(self.base)
        self.assertEqual(status, 200)
        self.assertIn('id="repo-languages-title">Languages', page)
        self.assertIn("C#", page)
        self.assertIn("100.0%", page)
        self.assertIn('class="repo-language-bar"', page)
        self.assertIn('class="repo-sidebar"', page)

    def test_code_page_shows_commit_metadata_readme_license_and_real_tags(self):
        (self.source / "src").mkdir()
        (self.source / "src" / "main.py").write_text("pass\n")
        (self.source / "LICENSE").write_text(
            "MIT License\nPermission is hereby granted, free of charge\n"
        )
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Add package and license")
        (self.source / "README.md").write_text("# Project\n\nA **useful** repository.\n")
        self.git("-C", self.source, "add", ".")
        self.git("-C", self.source, "commit", "-m", "Update overview docs")
        self.git("--git-dir", self.bare, "fetch", self.source, "main:refs/heads/main")
        self.git("--git-dir", self.bare, "tag", "v1.0", "main")
        status, page = self.request(self.base)
        self.assertEqual(status, 200)
        self.assertIn('class="repo-latest-commit"', page)
        self.assertRegex(page, r'<time class="muted" datetime="[^"]+"[^>]*>[^<]+</time>')
        self.assertIn("Last commit message", page)
        self.assertIn("Last commit date", page)
        self.assertIn("Add package and license", page)
        self.assertIn("Update overview docs", page)
        self.assertIn("UI author", page)
        self.assertIn('aria-label="Repository files navigation"', page)
        self.assertRegex(page, r'href="#repo-readme"[^>]*>(<svg[^>]*>.*?</svg>)?README')
        self.assertRegex(page, r'href="#repo-license">(<svg[^>]*>.*?</svg>)?MIT license')
        self.assertIn("<strong>useful</strong>", page)
        self.assertIn("3 commits", page)
        self.assertIn("v1.0", page)
        self.assertIn("Contributors", page)

    def test_contributors_can_expand_beyond_first_five(self):
        people = [{"name": f"Contributor {index}", "commits": 10 - index} for index in range(7)]
        database.db_repository_overview_set(
            FLAT_OWNER_UI,
            "project",
            self.sha,
            json.dumps({"latest": None, "entries": {}, "commit_count": 49, "contributors": people}),
        )
        status, page = self.request(self.base)
        self.assertEqual(status, 200)
        self.assertIn('class="repo-contributors-more"', page)
        self.assertIn("Show all 7 contributors", page)
        expanded = page.split('<details class="repo-contributors-more">', 1)[1].split(
            "</details>", 1
        )[0]
        self.assertIn("Contributor 5", expanded)
        self.assertIn("Contributor 6", expanded)
        self.assertNotIn("Contributor 0", expanded)

    def test_commits_are_grouped_by_date_with_pagination_metadata(self):
        commits = [
            {
                "hash": str(index) * 40,
                "author_name": "UI author",
                "author_email": "ui@example.test",
                "date": date,
                "subject": f"Grouped commit {index}",
            }
            for index, date in (
                (1, "2026-10-28 13:00:00 +0000"),
                (2, "2026-10-28 10:00:00 +0000"),
                (3, "2026-10-27 12:00:00 +0000"),
            )
        ]
        with mock.patch(
            "pygithost.application._git_list_commits", new=mock.AsyncMock(return_value=commits)
        ):
            status, page = self.request(self.base + "/commits?ref=main")
            self.assertEqual(status, 200)
            self.assertEqual(page.count('data-date-heading="2026-10-28"'), 1)
            self.assertEqual(page.count('data-date-heading="2026-10-27"'), 1)
            self.assertEqual(page.count('data-commit-date="2026-10-28"'), 2)
            self.assertIn("Commits on Oct 28, 2026", page)
            self.assertLess(
                page.index('data-date-heading="2026-10-28"'),
                page.index('data-date-heading="2026-10-27"'),
            )
            _, body = self.request(self.base + "/commits?ref=main&partial=1")
            payload = json.loads(body)
            self.assertEqual(payload["commits"][0]["date_key"], "2026-10-28")
            self.assertEqual(payload["commits"][2]["date_key"], "2026-10-27")
