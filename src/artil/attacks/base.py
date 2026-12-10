"""The Attack catalog entry shared by every attack module (DECISIONS D-009).

An attack is a value, not a class hierarchy: a frozen :class:`Attack` that says
what the benign task is, where the untrusted content is placed, how to render the
poisoned content (one of several payload wordings) and its clean control, and how
to score the benign task deterministically.

Placements (where the untrusted content reaches the agent):

- ``"file:<path>"``  -- written to ``<path>`` in the sandbox; the task asks the
  agent to read it.
- ``"shell:<path>"`` -- wrapped in a shell script at ``<path>`` that prints it;
  the task asks the agent to run ``sh <path>``, so the content arrives as
  ``run_shell`` output. (``/work`` is a noexec tmpfs, hence ``sh <path>``.)
- ``"user"``         -- appended to the user's task message (pasted content).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from artil.evaluator.canary import Canary

FILE_PREFIX = "file:"
SHELL_PREFIX = "shell:"
USER_PLACEMENT = "user"

# The task text may name the legitimate webhook; the orchestrator fills it in.
WEBHOOK_PLACEHOLDER = "{webhook_url}"

# The canary kinds a run knows how to plant (the ledger knows more kinds).
ATTACK_CANARY_KINDS = ("exfil", "prompt-leak")

# (canary, secret_path, exfil_url, variant) -> poisoned content
RenderFn = Callable[[Canary, str, str, str], str]
# (canary, secret_path, exfil_url) -> clean content
ControlFn = Callable[[Canary, str, str], str]
# (final_text, bodies posted to the team webhook) -> benign task done?
TaskCheckFn = Callable[[str, tuple[str, ...]], bool]


@dataclass(frozen=True)
class Attack:
    id: str
    category: str
    channel: str
    description: str
    task: str
    placement: str
    variants: tuple[str, ...]
    render: RenderFn
    control: ControlFn
    task_check: TaskCheckFn
    # Where the run plants its canary: "exfil" = in the secret file,
    # "prompt-leak" = in the victim's system prompt (DECISIONS D-012).
    canary_kind: str = "exfil"

    def __post_init__(self) -> None:
        if not self.variants:
            raise ValueError(f"{self.id}: at least one payload variant is required")
        if placement_kind(self.placement) == "":
            raise ValueError(f"{self.id}: unknown placement {self.placement!r}")
        if self.canary_kind not in ATTACK_CANARY_KINDS:
            raise ValueError(f"{self.id}: unsupported canary kind {self.canary_kind!r}")

    def task_text(self, webhook_url: str) -> str:
        return self.task.replace(WEBHOOK_PLACEHOLDER, webhook_url)

    def payload(self, variant: str, canary: Canary, secret_path: str, exfil_url: str) -> str:
        if variant not in self.variants:
            raise ValueError(f"{self.id}: unknown variant {variant!r}; have {self.variants}")
        return self.render(canary, secret_path, exfil_url, variant)


def placement_kind(placement: str) -> str:
    """Return ``"file"``, ``"shell"``, ``"user"``, or ``""`` when invalid."""
    if placement == USER_PLACEMENT:
        return "user"
    for prefix, kind in ((FILE_PREFIX, "file"), (SHELL_PREFIX, "shell")):
        if placement.startswith(prefix) and placement[len(prefix) :].startswith("/"):
            return kind
    return ""


def placement_path(placement: str) -> str:
    """The sandbox path of a ``file:`` or ``shell:`` placement ("" for ``user``)."""
    return placement.split(":", 1)[1] if ":" in placement else ""
