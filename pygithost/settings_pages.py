"""Form rendering/validation for page-managed server and repository settings."""

import hashlib
import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .ci import default_config
from .ci_preferences import DEFAULT_ENV_SCOPE, ENV_SCOPES, RETENTION, validate
from .config import AppConfig
from .rendering import SafeHTML, html_t, join_html, safe_html

# CI settings are heterogeneous JSON: retention scalars, booleans, and nested
# environment maps. ``ci_preferences.validate`` owns their schema.
SettingsValues = Mapping[str, Any]

RETENTION_FIELDS = (
    ("artifact_retention_days", "Artifact retention (days; 0 = unlimited)", 7),
    ("artifact_retention_count", "Maximum artifact bundles (0 = unlimited)", 0),
    ("run_retention_count", "Maximum completed runs (0 = unlimited)", None),
)
ENV_SCOPE_OPTIONS = (
    ("ordinary", "Ordinary non-PR runs"),
    ("protected", "Protected branches"),
    ("deployment", "Deployment only"),
)

EXECUTION_TRUST_INPUT_LIMIT = 8192


def execution_trust_form(
    action: str, token: str, saved: str, revision: str, inherited: str, *, ip_only: bool = False
) -> SafeHTML:
    ip_warning = (
        safe_html(
            '<p class="warn">IP-only mode: only trusted clients should have write access. Any client that can modify a trusted repository can change the commands it runs on the host.</p>'
        )
        if ip_only
        else safe_html("")
    )
    return safe_html(
        html_t(t'''<section class="box" id="trusted-ci-repositories"><h2>Trusted CI repositories</h2>
<p>Host jobs and deployments run as the GitHost operating-system account. Only allow repositories whose CI configuration writers you trust. Docker runner permissions are separate.</p>
{ip_warning}
<form method="POST" action="{action}" class="settings-page-form">
<input type="hidden" name="action" value="ci_execution_trust">
<input type="hidden" name="csrf" value="{token}">
<input type="hidden" name="trust_revision" value="{revision}">
<label for="ci-trusted-repositories">Page-managed repositories (exact owner/repo, comma- or newline-separated)</label>
<textarea id="ci-trusted-repositories" name="trusted_repositories" maxlength="{EXECUTION_TRUST_INPUT_LIMIT}" spellcheck="false">{saved}</textarea>
<p class="muted">Grants from <code>PYGITHOST_CI_TRUSTED_REPOSITORIES</code> also apply and cannot be removed here: <code>{inherited or "none"}</code>.</p>
<label><input type="checkbox" name="confirm_execution_trust" value="yes" required> I understand this permits Windows or Linux host execution as the GitHost account.</label>
<button type="submit">Save trusted repositories</button>
</form></section>''')
    )


RUNNER_POLICY_INPUT_LIMIT = 65536

RUNNER_POLICY_EXAMPLE = """{
  "networks": ["none", "bridge"],
  "image_pull": "missing",
  "builds": {
    "repositories": ["owner/repo"],
    "events": ["manual", "push", "pull_request_merged"],
    "networks": ["none", "bridge"],
    "max_timeout_seconds": 1800,
    "max_memory_mb": 2048,
    "max_cpus": 2
  }
}"""


def parse_runner_policy(raw: str) -> str:
    """Validate the submitted runner policy; return the JSON to store (empty clears it)."""
    from .docker_profile import server_policy

    if len(raw) > RUNNER_POLICY_INPUT_LIMIT:
        raise ValueError("The runner policy is too long.")
    if not raw.strip():
        return ""
    try:
        document = json.loads(raw)
    except ValueError as exc:
        raise ValueError(f"The runner policy is not valid JSON: {exc}") from None
    return json.dumps(server_policy(document), indent=2)


def runner_policy_form(action: str, token: str, saved: str) -> SafeHTML:
    status = (
        safe_html(
            "<p>Docker runners apply this policy to every job they claim. It replaces the "
            "ceilings in their local <code>--policy-file</code>; secrets stay in that file.</p>"
        )
        if saved
        else safe_html(
            '<p class="muted">Not set: each runner uses its local <code>--policy-file</code>, '
            "or the built-in defaults (no network, no image builds) without one.</p>"
        )
    )
    return safe_html(
        html_t(t'''<section class="box" id="docker-runner-policy"><h2>Docker runner policy</h2>
{status}
<form method="POST" action="{action}" class="settings-page-form">
<input type="hidden" name="action" value="ci_runner_policy">
<input type="hidden" name="csrf" value="{token}">
<label for="ci-runner-policy">Policy JSON (leave empty to use each runner's local file)</label>
<textarea id="ci-runner-policy" name="runner_policy" rows="16" maxlength="{RUNNER_POLICY_INPUT_LIMIT}" spellcheck="false" placeholder="{RUNNER_POLICY_EXAMPLE}">{saved}</textarea>
<p class="muted">Fields left out take the runner defaults: 1 CPU, 1024 MiB, 128 processes, 256 MiB tmpfs, 1800 s, network <code>none</code>, read-only root, non-root user, <code>image_pull: missing</code>, no image builds. A network allowlist is not a firewall: <code>bridge</code> gives jobs outbound access. Runners pick up changes with their next job; no restart is needed. Field reference: the "Docker limits and policy" guide in any repository's CI documentation.</p>
<button type="submit">Save runner policy</button>
</form></section>''')
    )


def preferences_forms(
    action: str,
    token: str,
    global_values: SettingsValues,
    local_values: SettingsValues | None = None,
    *,
    legacy: SettingsValues | None = None,
    pipelines: Iterable[str] = (),
    submitted: Mapping[str, str] | None = None,
) -> SafeHTML:
    repository = local_values is not None
    local: dict[str, Any] = dict(local_values or {}) if repository else dict(global_values)
    legacy = legacy or {}
    for key in RETENTION:
        if key not in local and key in legacy:
            local[key] = legacy[key]
    forms: list[str] = []
    retention_forms = () if repository else (("retention", "Runs and artifacts", RETENTION_FIELDS),)
    for kind, title, fields in retention_forms:
        controls: list[str] = []
        for key, label, builtin in fields:
            builtin = default_config()[key] if builtin is None else builtin
            inherited = global_values.get(key)
            inherited = builtin if inherited is None else inherited
            value = local.get(key)
            inherit = repository and value is None
            if submitted and submitted.get("action") == "ci_" + kind:
                inherit = repository and bool(submitted.get("inherit_" + key))
                value = None if inherit else submitted.get(key, "")
                if key == "cancel_superseded" and value is not None:
                    value = value == "true"
            if value is None:
                value = inherited if repository else builtin
            inheritance = (
                safe_html(
                    html_t(
                        t'<label class="settings-inherit"><input type="checkbox" name="inherit_{key}" data-inherits="{key}"{safe_html(" checked" if inherit else "")}> Use server default ({str(inherited)})</label>'
                    )
                )
                if repository
                else safe_html("")
            )
            if key == "runner":
                control = html_t(
                    t'<select id="pref-{key}" name="{key}"><option value="docker"{safe_html(" selected" if value == "docker" else "")}>Docker</option><option value="remote-docker"{safe_html(" selected" if value == "remote-docker" else "")}>Remote Docker (HTTP runner)</option><option value="host"{safe_html(" selected" if value == "host" else "")}>Host (trusted code only)</option></select>'
                )
            elif key == "cancel_superseded":
                control = html_t(
                    t'<select id="pref-{key}" name="{key}"><option value="false"{safe_html(" selected" if not value else "")}>No</option><option value="true"{safe_html(" selected" if value else "")}>Yes</option></select>'
                )
            else:
                kind_type = "text" if key == "image" else "number"
                control = html_t(
                    t'<input id="pref-{key}" name="{key}" type="{kind_type}" value="{value}">'
                )
            controls.append(
                html_t(
                    t'<div class="settings-field" data-setting="{key}"><label for="pref-{key}">{label}</label>{safe_html(control)}{inheritance}</div>'
                )
            )
        confirmation = (
            safe_html(
                '<label><input type="checkbox" name="confirm_retention" value="yes" required> Apply retention limits; this may permanently delete existing data immediately (completed runs and artifacts).</label>'
            )
            if kind == "retention"
            else safe_html("")
        )
        forms.append(
            html_t(
                t'<section class="box"><h2>{title}</h2><form method="POST" action="{action}" class="settings-page-form"><input type="hidden" name="action" value="ci_{kind}"><input type="hidden" name="csrf" value="{token}"><div class="settings-grid">{join_html(controls)}</div>{confirmation}<button type="submit">Save {title.lower()}</button></form></section>'
            )
        )
    values: Mapping[str, str] = local.get("env", legacy.get("env", {})) or {}
    pipeline_values: Mapping[str, Mapping[str, str]] = (
        local.get("pipeline_env", legacy.get("pipeline_env", {})) or {}
    )
    names: list[str] = sorted(set(pipelines) | set(pipeline_values))
    restrictions: Mapping[str, Mapping[str, str]] = local.get("env_scopes") or {}

    def row(
        index: int | str,
        name: str = "",
        value: str = "",
        pipeline: str = "",
        access: str | None = None,
    ) -> str:
        options = join_html(
            [
                html_t(
                    t'<option value="{item}"{safe_html(" selected" if item == pipeline else "")}>{item}</option>'
                )
                for item in names
            ]
        )
        scope = (
            safe_html(
                html_t(
                    t'<label>Pipeline<select name="env_pipeline_{index}"><option value="">All pipelines</option>{options}</select></label>'
                )
            )
            if repository
            else safe_html("")
        )
        access = access or restrictions.get(pipeline, {}).get(name, DEFAULT_ENV_SCOPE)
        access_options = join_html(
            html_t(
                t'<option value="{key}"{safe_html(" selected" if access == key else "")}>{label}</option>'
            )
            for key, label in ENV_SCOPE_OPTIONS
        )
        access_control = safe_html(
            html_t(
                t'<label>Available to<select name="env_access_{index}" data-env-scope="{index}">{access_options}</select><input type="hidden" name="env_scope_{index}" value="{access}"></label>'
            )
            if repository
            else ""
        )
        return html_t(
            t'<div class="settings-env-row"><label>Name<input name="env_name_{index}" value="{name}" autocomplete="off" spellcheck="false"></label><label>Value<input class="settings-env-value" type="password" name="env_value_{index}" value="{value}" autocomplete="off" spellcheck="false"></label>{scope}{access_control}<label class="settings-remove"><input type="checkbox" name="env_remove_{index}"> Remove</label></div>'
        )

    rows: list[str]
    if submitted and submitted.get("action") == "ci_environment":
        try:
            count = min(256, max(0, int(submitted.get("env_count", "0"))))
        except ValueError:
            count = 0
        rows = [
            row(
                index,
                submitted.get(f"env_name_{index}", ""),
                submitted.get(f"env_value_{index}", ""),
                submitted.get(f"env_pipeline_{index}", ""),
                submitted.get(f"env_access_{index}"),
            )
            for index in range(count)
        ]
    else:
        rows = [
            row(index, name, value) for index, (name, value) in enumerate(sorted(values.items()))
        ]
        for pipeline, env in sorted(pipeline_values.items()):
            for name, value in sorted(env.items()):
                rows.append(row(len(rows), name, value, pipeline))
    if len(rows) < 256:
        rows.append(row(len(rows)))
    inherited_names = ", ".join(sorted(global_values.get("env") or {})) or "None"
    inherited_note = (
        safe_html(
            html_t(
                t'<p class="muted">Inherited server variables: {inherited_names}. Repository values override matching names; removing an override restores inheritance.</p>'
            )
        )
        if repository
        else safe_html("")
    )
    forms.append(
        html_t(
            t'<section class="box"><h2>Environment variables</h2>{inherited_note}<form method="POST" action="{action}" class="settings-page-form settings-env-form"><input type="hidden" name="action" value="ci_environment"><input type="hidden" name="csrf" value="{token}"><input type="hidden" name="env_count" value="{len(rows)}"><div class="settings-env-rows">{join_html(rows)}</div><template>{safe_html(row("__index__"))}</template><div class="row"><button type="button" class="settings-add-env">Add variable</button><button type="button" class="settings-show-env">Show values</button><button type="submit">Save variables</button></div><p class="muted">Choose ordinary non-PR runs, protected branches, or deployments only for each value. Unmerged pull requests never receive page-managed or server-wide values. Stored in plaintext. CI logs are not secret-redacted. Reserved runner variables are rejected.</p></form></section>'
        )
    )
    return safe_html(join_html(forms))


def parse_preferences(
    form: Mapping[str, str], previous: SettingsValues, *, repository: bool = False
) -> dict[str, Any]:
    values: dict[str, Any] = dict(previous)
    action = form.get("action")
    if action == "ci_retention":
        if action == "ci_retention" and form.get("confirm_retention") != "yes":
            raise ValueError("Confirm applying retention limits before saving.")
        fields = RETENTION_FIELDS
        for key, _label, _builtin in fields:
            if repository and form.get("inherit_" + key):
                values[key] = None
            elif key in ("runner", "image"):
                values[key] = form.get(key, "").strip()
            elif key == "cancel_superseded":
                if form.get(key) not in ("true", "false"):
                    raise ValueError("Select Yes or No for cancellation.")
                values[key] = form[key] == "true"
            else:
                text = form.get(key, "")
                if not text.isascii() or not text.isdecimal():
                    raise ValueError(f"Enter a nonnegative whole number for {_label}.")
                values[key] = int(text)
    elif action == "ci_environment":
        count = int(form.get("env_count", "0"))
        if not 0 <= count <= 256:
            raise ValueError("At most 256 variable rows are supported.")
        env: dict[str, str] = {}
        pipeline_env: dict[str, dict[str, str]] = {}
        scopes: dict[str, dict[str, str]] = {}
        previous_scopes = previous.get("env_scopes") or {}
        seen: set[tuple[str, str]] = set()
        for index in range(count):
            if form.get(f"env_remove_{index}"):
                continue
            name, value = (
                form.get(f"env_name_{index}", "").strip(),
                form.get(f"env_value_{index}", ""),
            )
            pipeline = form.get(f"env_pipeline_{index}", "") if repository else ""
            if not name and not value:
                continue
            if (pipeline, name) in seen:
                raise ValueError(f"Duplicate variable: {name}.")
            seen.add((pipeline, name))
            (pipeline_env.setdefault(pipeline, {}) if pipeline else env)[name] = value
            if repository:
                previous_access = previous_scopes.get(pipeline, {}).get(name, DEFAULT_ENV_SCOPE)
                access = form.get(f"env_access_{index}")
                if access is None:
                    access = form.get(f"env_scope_{index}", previous_access)
                if access not in ENV_SCOPES:
                    raise ValueError("Select a valid availability scope for each variable.")
                if access != DEFAULT_ENV_SCOPE:
                    scopes.setdefault(pipeline, {})[name] = access
        values["env"] = env
        if repository:
            values["pipeline_env"] = pipeline_env
            if scopes:
                values["env_scopes"] = scopes
            else:
                values.pop("env_scopes", None)
    else:
        raise ValueError("Unknown settings action.")
    return validate(values)


BASIC_GROUPS = {
    "Network": ("host", "port", "url_prefix", "realm"),
    "Storage and Git": (
        "git_project_root",
        "git_http_backend",
        "db_path",
        "trace_log",
        "flat_owner_ui",
        "deleted_repos_root",
    ),
    "Security": (
        "require_auth",
        "filter_ips",
        "allowed_client_ips",
        "session_cookie_secure",
        "session_ttl_seconds",
        "static_requires_auth",
    ),
    "Logging": (
        "log_level",
        "log_format",
        "log_file",
        "log_max_bytes",
        "log_backup_count",
        "access_log",
        "audit_log",
    ),
    "Advanced": (
        "session_cookie_name",
        "login_path",
        "static_url_prefix",
        "static_root",
        "static_cache_seconds",
        "pr_patch_max_bytes",
        "prism_diff_highlight_max_bytes",
        "max_header_bytes",
        "read_chunk",
    ),
}
LABELS = {
    "host": "Bind address",
    "port": "HTTP port",
    "url_prefix": "Git URL prefix",
    "realm": "Authentication realm",
    "git_project_root": "Repository storage directory",
    "git_http_backend": 'Git HTTP backend executable (or "builtin")',
    "db_path": "Database path",
    "trace_log": "Git trace log (optional)",
    "deleted_repos_root": "Deleted repositories folder (optional; default <storage>-deleted)",
    "require_auth": "Require authentication",
    "filter_ips": "Restrict client IPs",
    "allowed_client_ips": "Allowed IP addresses (one per line)",
    "session_cookie_secure": "HTTPS-only session cookies",
    "static_requires_auth": "Require authentication for static files",
    "log_level": "Log level (DEBUG, INFO, WARNING, ERROR, CRITICAL)",
    "log_format": "Log format (json or text)",
    "log_file": "Log file (optional; empty logs to stderr only)",
    "log_max_bytes": "Rotate after bytes (minimum 1024)",
    "log_backup_count": "Rotated files to keep (0-100; 0 disables rotation)",
    "access_log": "Write one access record per request",
    "audit_log": "Record web security events in SQLite",
}


def basic_form(
    action: str, token: str, running: SettingsValues, config_path: str | Path | None
) -> SafeHTML:
    values: Mapping[str, Any] = (
        AppConfig.from_file(config_path).to_dict() if config_path else running
    )
    revision = hashlib.sha256(Path(config_path).read_bytes()).hexdigest() if config_path else ""
    groups: list[str] = []
    for title, fields in BASIC_GROUPS.items():
        controls: list[str] = []
        for key in fields:
            value = values[key]
            if isinstance(value, bool):
                control = html_t(
                    t'<input type="checkbox" name="basic_{key}" value="yes"{safe_html(" checked" if value else "")}>'
                )
            elif key == "allowed_client_ips":
                control = html_t(
                    t'<textarea name="basic_{key}" rows="4">{"\n".join(value)}</textarea>'
                )
            else:
                control = html_t(
                    t'<input name="basic_{key}" type="{"number" if isinstance(value, int) else "text"}" value="{value if value is not None else ""}">'
                )
            controls.append(
                html_t(
                    t"<label>{LABELS.get(key, key.replace('_', ' ').capitalize())}{safe_html(control)}</label>"
                )
            )
        groups.append(
            html_t(
                t'<fieldset><legend>{title}</legend><div class="settings-grid">{join_html(controls)}</div></fieldset>'
            )
        )
    disabled = safe_html("" if config_path else " disabled")
    location = (
        str(config_path)
        if config_path
        else "No startup configuration file was supplied (read-only)."
    )
    return safe_html(
        html_t(
            t'<section class="box"><h2>Basic server configuration</h2><p class="muted">{location}</p><p>Changes are written to the startup configuration file and require a server restart. They do not change the running listener, security settings, database or storage paths immediately.</p><form method="POST" action="{action}"><input type="hidden" name="action" value="basic"><input type="hidden" name="csrf" value="{token}"><input type="hidden" name="basic_revision" value="{revision}"><fieldset{disabled}>{join_html(groups)}<label><input type="checkbox" name="confirm_restart" value="yes" required> I will restart the server and have reviewed authentication, allowed IPs, paths and cookie settings.</label><button type="submit">Save configuration for next restart</button></fieldset></form></section>'
        )
    )


def save_basic(config_path: str | Path | None, form: Mapping[str, str]) -> None:
    if not config_path:
        raise ValueError("This server was not started with a configuration file.")
    if form.get("confirm_restart") != "yes":
        raise ValueError("Confirm that these changes require a restart.")
    path = Path(config_path)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != form.get("basic_revision"):
        raise ValueError("The configuration file changed. Reload settings before saving.")
    raw = json.loads(data)
    current = AppConfig.from_mapping(raw).to_dict()
    for key in (key for keys in BASIC_GROUPS.values() for key in keys):
        old = current[key]
        text = form.get("basic_" + key, "")
        if isinstance(old, bool):
            current[key] = text == "yes"
        elif isinstance(old, int):
            if not text.isascii() or not text.isdecimal():
                raise ValueError(f"{key} must be a nonnegative integer.")
            current[key] = int(text)
        elif key == "allowed_client_ips":
            import ipaddress

            current[key] = [
                str(ipaddress.ip_address(value.strip()))
                for value in text.splitlines()
                if value.strip()
            ]
        else:
            if len(text) > 4096 or any(ord(char) < 32 for char in text):
                raise ValueError(f"Invalid {key}.")
            current[key] = (
                None
                if key in ("trace_log", "log_file", "deleted_repos_root") and not text
                else text
            )
    for key in (
        "git_project_root",
        "git_http_backend",
        "db_path",
        "static_root",
        "session_cookie_name",
        "flat_owner_ui",
    ):
        if not current[key]:
            raise ValueError(f"{key} cannot be empty.")
    for key in ("session_ttl_seconds", "max_header_bytes", "read_chunk"):
        if not 1 <= current[key] <= 100000000:
            raise ValueError(f"{key} must be between 1 and 100000000.")
    if current["filter_ips"] and not current["allowed_client_ips"]:
        raise ValueError("Add an allowed IP before enabling IP restrictions.")
    AppConfig.from_mapping(current)
    raw.update(current)
    fd, temporary = tempfile.mkstemp(prefix=".server-settings-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.chmod(temporary, path.stat().st_mode & 0o777)
            json.dump(raw, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
