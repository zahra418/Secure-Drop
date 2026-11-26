"""Step-by-step printer that makes the crypto process visible.

Every crypto function accepts a Tracer. A silent tracer does nothing; a verbose
one prints each step so you can watch plaintext turn into ciphertext and back.
Later stages (secure channel, server, dashboard) reuse the same steps list.
"""

from dataclasses import dataclass, field


def preview(data: bytes, limit: int = 32) -> str:
    """Hex preview of bytes, shortened for long values."""
    h = data[:limit].hex(" ")
    return h + (f" ... (+{len(data) - limit} more bytes)" if len(data) > limit else "")


def text_preview(data: bytes, limit: int = 60) -> str:
    """Readable preview of bytes if they're text, otherwise a note."""
    try:
        s = data[:limit].decode("utf-8")
    except UnicodeDecodeError:
        return "<binary data>"
    return repr(s) + (" ..." if len(data) > limit else "")


@dataclass
class Step:
    title: str
    detail: str


@dataclass
class Tracer:
    verbose: bool = False
    steps: list[Step] = field(default_factory=list)

    def step(self, title: str, detail: str = "") -> None:
        self.steps.append(Step(title, detail))
        if self.verbose:
            n = len(self.steps)
            print(f"\n[{n}] {title}")
            for line in detail.splitlines():
                print(f"    {line}")


class LogTracer(Tracer):
    """Prints each step with a fixed label and keeps nothing (for long-running servers)."""

    def __init__(self, label: str = "server"):
        super().__init__(verbose=True)
        self.label = label

    def step(self, title: str, detail: str = "") -> None:
        print(f"\n[{self.label}] {title}")
        for line in detail.splitlines():
            print(f"    {line}")
