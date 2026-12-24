import threading
import time
from collections import deque


class Quota:
    """Limita quantas vezes algo pode acontecer em um período"""

    def __init__(self, limit, seconds, clock=time.monotonic):
        self._limit = limit
        self._seconds = seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._used = deque()

    def available(self):
        with self._lock:
            while self._used and self._clock() - self._used[0] >= self._seconds:
                self._used.popleft()
            return len(self._used) < self._limit

    def take(self):
        """Usa uma das vezes e diz se ainda havia alguma"""
        with self._lock:
            available = self.available()
            if available:
                self._used.append(self._clock())
            return available
