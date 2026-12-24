import threading
import time
from collections import deque
from collections.abc import Callable


class Quota:
    """Limita quantas vezes algo pode acontecer em um período"""

    def __init__(self, limit: int, seconds: float, clock: Callable[[], float] = time.monotonic) -> None:
        self._limit = limit
        self._seconds = seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._used: deque[float] = deque()

    def available(self) -> bool:
        with self._lock:
            while self._used and self._clock() - self._used[0] >= self._seconds:
                self._used.popleft()
            return len(self._used) < self._limit

    def take(self) -> bool:
        """Usa uma das vezes e diz se ainda havia alguma"""
        with self._lock:
            available = self.available()
            if available:
                self._used.append(self._clock())
            return available
