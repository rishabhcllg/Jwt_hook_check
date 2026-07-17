from __future__ import annotations

import threading
from typing import Callable


def spawn(fn: Callable[[], None]) -> None:
    threading.Thread(target=fn, daemon=True).start()
