"""Week 2 phases 1-3: section, grading-structure and badge functions on the teacher-token whitelist.

The plugin's ubionai_user service list (moodle-local_ubionai db/services.php) and the hub
USER_SERVICE_FUNCTIONS must stay a matched pair: every plugin local_ubionai_* entry must be
whitelisted hub-side (plugin_functions <= hub_local_functions), and with the phase-3 badge
creation included the two sets are equal. A missing entry would refuse every OAuth login that
touches it. These tests pin the phase-1 section writes, the phase-2 grading-structure writes
and the phase-3 badge creation (definition only, never awarding) as admitted, and the MCP
tools call the exact wsfunction names the plugin defines.
"""

import re
from pathlib import Path

from moodle_mcp.oauth import USER_SERVICE_FUNCTIONS
from moodle_mcp.server import _is_write

PLUGIN_REPO = Path(__file__).resolve().parents[2] / "moodle-local_ubionai"
SECTION_TOOLS_PHASE1 = ("local_ubionai_update_section", "local_ubionai_set_section_availability")
GRADE_TOOLS_PHASE2 = ("local_ubionai_set_rubric", "local_ubionai_set_grade_categories")
BADGE_TOOL_PHASE3 = "local_ubionai_create_badge"


def test_phase1_section_writes_are_whitelisted():
    """The two phase-1 section functions are admitted for teacher tokens."""
    assert "local_ubionai_update_section" in USER_SERVICE_FUNCTIONS
    assert "local_ubionai_set_section_availability" in USER_SERVICE_FUNCTIONS


def test_phase2_grade_structure_writes_are_whitelisted():
    """The two phase-2 grading-structure functions are admitted for teacher tokens."""
    for name in GRADE_TOOLS_PHASE2:
        assert name in USER_SERVICE_FUNCTIONS


def test_phase3_badge_creation_is_whitelisted():
    """Phase 3 (badge definition creation, never awarding) is admitted for teacher tokens."""
    assert BADGE_TOOL_PHASE3 in USER_SERVICE_FUNCTIONS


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


def test_phase1_phase2_and_phase3_functions_are_classified_as_writes():
    """local_ubionai_* (except the read helpers) count as writes for fail-closed masking."""
    for name in SECTION_TOOLS_PHASE1 + GRADE_TOOLS_PHASE2 + (BADGE_TOOL_PHASE3,):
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
    assert '"local_ubionai_set_rubric"' in server_src
    assert '"local_ubionai_set_grade_categories"' in server_src
    assert '"local_ubionai_create_badge"' in server_src


def test_plugin_service_list_covers_hub_whitelist():
    """The hub whitelist includes every local_ubionai_* function the plugin's service declares.

    Every local_ubionai_* entry in the plugin's ubionai_user service list must also appear
    in USER_SERVICE_FUNCTIONS (assertion: plugin_functions <= hub_local_functions), so the
    hub admits each function the plugin offers. Reads db/services.php from the sibling plugin
    checkout when present (box layout); skipped where only this repo is checked out.
    """
    services = PLUGIN_REPO / "db" / "services.php"
    if not services.exists():
        import pytest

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
    # The hub whitelist carries every local_ubionai_* function the plugin's service declares.
    assert plugin_functions <= hub_local_functions
    assert BADGE_TOOL_PHASE3 in hub_local_functions


def test_hub_whitelist_matches_plugin_service_exactly():
    """With the phase-3 badge function included, the hub whitelist equals the plugin's locals.

    The plugin's ubionai_user list is the matched pair for USER_SERVICE_FUNCTIONS; a mismatch
    in either direction breaks teacher OAuth (a missing entry refuses every call, an extra
    entry admits calls the plugin does not declare). Reads db/services.php from the sibling
    plugin checkout when present (box layout); skipped where only this repo is checked out.
    """
    services = PLUGIN_REPO / "db" / "services.php"
    if not services.exists():
        import pytest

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
