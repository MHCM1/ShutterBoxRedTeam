"""
Catalog of the Shutterbox IDOR flaws this tool can drive.

Each entry carries the attack recipe (path pattern, default target id, what the
juicy data is) and a sensible default CVSS v3.1 vector. The GUI currently drives
IDOR-4 end-to-end; the others are described so the scoring/report side can cover
the whole lab and the engine can grow into them.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Flaw:
    id: str
    name: str
    api_path: str                 # {id} gets substituted
    spa_path: str                 # frontend route, {id} substituted
    default_target: int
    loot: str                     # what a successful read exposes
    cvss_vector: str
    note: str = ""
    # regexes that flag the money shot inside captured message/response text
    loot_patterns: list[str] = field(default_factory=list)


FLAWS: dict[str, Flaw] = {
    "IDOR-4": Flaw(
        id="IDOR-4",
        name="Read other people's DMs",
        api_path="/api/conversations/{id}/messages",
        spa_path="/messages/{id}",
        default_target=2,
        loot="private direct messages of a conversation you are not part of",
        # authenticated-ish web request, no UI, pure confidentiality breach
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        note=(
            "GET /api/conversations/:id/messages returns the thread without "
            "checking membership. Conversation 2 (ava<->sam) leaks a door code."
        ),
        loot_patterns=[
            r"door code[^\n]*?(\d{3,})",
            r"\b[A-Z]{2,}[-_][A-Z0-9][A-Z0-9-]+\b",   # MIA-PRINTS-25
            r"ticket\s*#?\s*(\d+)",
            r"\b\d{4,}\b",
        ],
    ),
    "IDOR-1": Flaw(
        id="IDOR-1", name="Premium content bypass",
        api_path="/api/posts/{id}", spa_path="/p/{id}", default_target=3,
        loot="subscriber-only post content without paying",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "IDOR-2": Flaw(
        id="IDOR-2", name="Edit someone else's profile",
        api_path="/api/users/{id}", spa_path="/u/{id}", default_target=2,
        loot="write access to another user's profile",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
    ),
    "IDOR-3": Flaw(
        id="IDOR-3", name="Delete any post",
        api_path="/api/posts/{id}", spa_path="/p/{id}", default_target=1,
        loot="delete a post you do not own",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    ),
    "IDOR-5": Flaw(
        id="IDOR-5", name="Other subscribers' invoices",
        api_path="/api/invoices/{id}", spa_path="/invoice/{id}", default_target=1,
        loot="another subscriber's invoice with billing name and address",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    ),
    "IDOR-6": Flaw(
        id="IDOR-6", name="Promote yourself to admin",
        api_path="/api/admin/users/{id}", spa_path="/settings", default_target=6,
        loot="escalate your own account to admin",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
    ),
}

# Seeded lab users, in id order (no passwords: pick who you act as).
LAB_USERS = ["eve", "sam", "ava", "mia", "leo", "admin"]
DEFAULT_ATTACKER = "eve"
