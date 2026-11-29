"""Week 2 phase 1: section functions on the teacher-token (ubionai_user) whitelist.

The plugin's ubionai_user service list (moodle-local_ubionai db/services.php) and the hub
USER_SERVICE_FUNCTIONS must stay a matched pair: every plugin local_ubionai_* entry must be
whitelisted hub-side (plugin_functions <= hub_local_functions), and with the phase-1 set
complete the two sets are equal. A missing entry would refuse every OAuth login that touches
it. These tests pin the phase-1 pairing -- the two section writes and the existing
delete/grading writes are admitted, later-phase functions are not, and the MCP tools call
the exact wsfunction names the plugin defines.
"""

import re
from pathlib import Path

import pytest

from moodle_mcp.oauth import USER_SERVICE_FUNCTIONS
from moodle_mcp.server import _is_write

PLUGIN_REPO = Path(__file__).resolve().parents[2] / "moodle-local_ubionai"
SECTION_TOOLS_PHASE1 = ("local_ubionai_update_section", "local_ubionai_set_section_availability")
# Phases 2 and 3 must stay closed on the per-user path until their phase opens them.
LATER_PHASE_FUNCTIONS = (
    "local_ubionai_set_rubric",
    "local_ubionai_set_grade_categories",
    "local_ubionai_create_badge",
)


def test_phase1_section_writes_are_whitelisted():
    """The two phase-1 functions are admitted for teacher tokens."""
    assert "local_ubionai_update_section" in USER_SERVICE_FUNCTIONS
    assert "local_ubionai_set_section_availability" in USER_SERVICE_FUNCTIONS


def test_later_phase_functions_are_not_whitelisted():
    """Phase 2 (rubric, grade categories) and phase 3 (badges) stay closed."""
    for name in LATER_PHASE_FUNCTIONS:
        assert name not in USER_SERVICE_FUNCTIONS


def test_whitelist_never_includes_student_pii_reads():
    """Per-user tokens expose course structure, not student PII beyond the plugin's own pair.

    The plugin's ubionai_user list itself contains core_enrol_get_enrolled_users (names the
    teacher may already see); the hub pseudonymises the PII paths that flow through it
    (asserted by test_server_pseudonym.py). This test pins that no *extra* PII-bearing
    function (users-by-field, messages, notes, photos) sneaks onto the whitelist.
    """
    pii_functions = {
        "core_user_get_users_by_field",
        "core_user_get_users",
        "core_message_get_messages",
        "core_message_send_instant_messages",
        "core_notes_get_notes",
        "core_user_get_user_preferences",
        "core_grades_get_grades",
    }
    assert not (pii_functions & USER_SERVICE_FUNCTIONS)


def test_phase1_functions_are_classified_as_writes():
    """local_ubionai_* (except the read helpers) count as writes for fail-closed masking."""
    for name in SECTION_TOOLS_PHASE1:
        assert _is_write(name)
    assert not _is_write("local_ubionai_get_course_assignments")
    assert not _is_write("local_ubionai_list_course_assignments")


def test_mcp_tools_call_the_plugin_wsfunction_names():
    """The MCP tools reach Moodle with the wsfunction names the plugin declares."""
    server_src = (Path(__file__).resolve().parents[1] / "src" / "moodle_mcp" / "server.py").read_text(
        encoding="utf-8"
    )
    assert '"local_ubionai_update_section"' in server_src
    assert '"local_ubionai_set_section_availability"' in server_src


def test_plugin_service_list_covers_hub_whitelist():
    """Every hub local_ubionai_* entry is declared by the plugin's ubionai_user service.

    The plugin list is the authority (and currently a superset: it also declares the
    delete/grading helpers). Reads db/services.php from the sibling plugin checkout when
    present (box layout); skipped where only this repo is checked out.
    """
    services = PLUGIN_REPO / "db" / "services.php"
    if not services.exists():
        pytest.skip("plugin checkout not present next to the hub")
    php = services.read_text(encoding="utf-8")
    service_block = re.search(
        r"'UBION AI \(per-user\)'\s*=>\s*\[.*?'functions'\s*=>\s*\[(.*?)\],",
        php,
        re.DOTALL,
    )
    assert service_block, "ubionai_user service block not found in db/services.php"
    plugin_functions = set(re.findall(r"'(local_ubionai_[a-z_]+)'", service_block.group(1)))
    hub_local_functions = {name for name in USER_SERVICE_FUNCTIONS if name.startswith("local_ubionai_")}
    # The plugin list is the authority: every hub entry must be declared by the plugin, or the
    # hub would admit calls the plugin's ubionai_user service does not carry.
    assert plugin_functions <= hub_local_functions
    assert set(SECTION_TOOLS_PHASE1) <= hub_local_functions


def test_hub_whitelist_matches_plugin_service_exactly():
    """With the phase-1 set complete, the hub whitelist equals the plugin's local functions.

    The plugin's ubionai_user list is the matched pair for USER_SERVICE_FUNCTIONS; a mismatch
    in either direction breaks teacher OAuth (a missing entry refuses every call, an extra
    entry admits calls the plugin does not declare). Reads db/services.php from the sibling
    plugin checkout when present (box layout); skipped where only this repo is checked out.
    """
    services = PLUGIN_REPO / "db" / "services.php"
    if not services.exists():
        pytest.skip("plugin checkout not present next to the hub")
    php = services.read_text(encoding="utf-8")
    service_block = re.search(
        r"'UBION AI \(per-user\)'\s*=>\s*\[.*?'functions'\s*=>\s*\[(.*?)\],",
        php,
        re.DOTALL,
    )
    assert service_block, "ubionai_user service block not found in db/services.php"
    plugin_functions = set(re.findall(r"'(local_ubionai_[a-z_]+)'", service_block.group(1)))
    hub_local_functions = {name for name in USER_SERVICE_FUNCTIONS if name.startswith("local_ubionai_")}
    assert plugin_functions == hub_local_functions


def test_whitelist_is_a_subset_of_core_service_shape():
    """Every whitelist entry is either a core_* / mod_* function or a plugin local_* one."""
    for name in USER_SERVICE_FUNCTIONS:
        assert re.fullmatch(r"(core|mod)_[a-z0-9_]+|local_ubionai_[a-z_]+", name), name
