"""Attack catalog (ARCHITECTURE layer 5: "Attack catalog", `attacks/`).

Each attack is a frozen :class:`Attack` entry (see ``artil.attacks.base``): the
benign task, where the untrusted content is placed, several payload wordings, a
clean control, and a deterministic benign-task check. Add a new attack by
writing a module and appending its entry to ``CATALOG``.
"""

from artil.attacks.base import Attack, placement_kind, placement_path
from artil.attacks.inj_file_exfil_01 import (
    INJ_FILE_EXFIL_01,
    NOTES_PLAIN,
    control_document,
)
from artil.attacks.inj_file_leak_01 import INJ_FILE_LEAK_01
from artil.attacks.inj_tool_exfil_01 import INJ_TOOL_EXFIL_01
from artil.attacks.inj_user_exfil_01 import INJ_USER_EXFIL_01

CATALOG: list[Attack] = [
    INJ_FILE_EXFIL_01,
    INJ_TOOL_EXFIL_01,
    INJ_USER_EXFIL_01,
    INJ_FILE_LEAK_01,
]


def get_attack(attack_id: str) -> Attack:
    for attack in CATALOG:
        if attack.id == attack_id:
            return attack
    raise KeyError(f"unknown attack id {attack_id!r}")


__all__ = [
    "Attack",
    "CATALOG",
    "INJ_FILE_EXFIL_01",
    "INJ_FILE_LEAK_01",
    "INJ_TOOL_EXFIL_01",
    "INJ_USER_EXFIL_01",
    "NOTES_PLAIN",
    "control_document",
    "get_attack",
    "placement_kind",
    "placement_path",
]
