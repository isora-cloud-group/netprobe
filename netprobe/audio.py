"""Cross-platform audio alert synthesis and non-blocking playback queue (zero rich imports)."""

from __future__ import annotations

import inspect
import io
import math
import os
import queue
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import wave
from pathlib import Path
from typing import Callable

if sys.platform == "win32":
    import winsound

from netprobe.models import TONES

DEFAULT_SAMPLE_RATE = 22050
DEFAULT_FADE_MS = 10.0  # Smooth 8-12 ms fade-in / fade-out to prevent audio clicks.

EVENT_WAVEFORMS: dict[str, str] = {
    "INTERNET_DOWN": "triangle",
    "CONTINUITY_PULSE": "triangle",
    "INTERNET_RECOVERED": "sine",
    "SITE_DOWN": "sine",
    "SITE_RECOVERED": "sine",
}


def _wave_sample(phase: float, waveform: str) -> float:
    """Return normalized sample in [-1.0, 1.0] for 'sine' or 'triangle' at phase in [0, 1)."""
    if waveform == "triangle":
        return 4.0 * abs(((phase + 0.25) % 1.0) - 0.5) - 1.0
    return math.sin(2.0 * math.pi * phase)


def _synthesize_pcm_frames(
    frequency_hz: int,
    duration_ms: int,
    sample_rate: int = DEFAULT_SAMPLE_RATE,
    waveform: str = "sine",
    fade_ms: float = DEFAULT_FADE_MS,
) -> bytearray:
    """Synthesize mono 16-bit PCM frames with a smooth fade-in/fade-out envelope."""
    num_samples = max(1, int(sample_rate * max(0, duration_ms) / 1000.0))
    if frequency_hz <= 0:
        return bytearray(num_samples * 2)
    fade = max(1, min(num_samples // 2, int(sample_rate * (fade_ms / 1000.0))))
    frames = bytearray()
    for i in range(num_samples):
        if i < fade:
            env = i / fade
        elif i >= num_samples - fade:
            env = (num_samples - 1 - i) / fade
        else:
            env = 1.0
        phase = (frequency_hz * i / sample_rate) % 1.0
        sample = int(20000 * env * _wave_sample(phase, waveform))
        frames.extend(struct.pack("<h", sample))
    return frames


def _pack_wav(frames: bytes, sample_rate: int = DEFAULT_SAMPLE_RATE) -> bytes:
    """Wrap raw mono 16-bit PCM frames in a standard RIFF WAV container using wave."""
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(frames)
    return buf.getvalue()


def _generate_tone_wav(
    frequency_hz: int,
    duration_ms: int,
    sample_rate: int = DEFAULT_SAMPLE_RATE,
    waveform: str = "sine",
    fade_ms: float = DEFAULT_FADE_MS,
) -> bytes:
    """Synthesize a mono 16-bit PCM WAV tone in memory with a soft fade envelope."""
    frames = _synthesize_pcm_frames(
        frequency_hz, duration_ms, sample_rate=sample_rate, waveform=waveform, fade_ms=fade_ms
    )
    return _pack_wav(bytes(frames), sample_rate=sample_rate)


def _generate_sequence_wav(
    steps: list[tuple[int, int]],
    waveform: str = "sine",
    sample_rate: int = DEFAULT_SAMPLE_RATE,
    fade_ms: float = DEFAULT_FADE_MS,
) -> bytes:
    """Synthesize a complete multi-pulse tone + silence sequence into one WAV buffer."""
    all_frames = bytearray()
    for freq, dur_ms in steps:
        all_frames.extend(
            _synthesize_pcm_frames(freq, dur_ms, sample_rate=sample_rate, waveform=waveform, fade_ms=fade_ms)
        )
    return _pack_wav(bytes(all_frames), sample_rate=sample_rate)


def _play_wav_bytes(wav_bytes: bytes, total_duration_ms: int) -> bool:
    """Play an in-memory WAV buffer on Windows (SND_MEMORY) or Linux (paplay/aplay)."""
    if sys.platform == "win32":
        try:
            winsound.PlaySound(wav_bytes, winsound.SND_MEMORY)
            return True
        except (RuntimeError, OSError):
            return False
    player = shutil.which("paplay") or shutil.which("aplay")
    if not player:
        return False
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(suffix=".wav")
        os.close(fd)
        Path(tmp_path).write_bytes(wav_bytes)
        proc = subprocess.run(
            [player, tmp_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=max(2.0, total_duration_ms / 1000.0 + 1.5),
            shell=False,
        )
        return proc.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def play_tone(frequency_hz: int, duration_ms: int, waveform: str = "sine") -> bool:
    """Play a single synthesized tone using the OS audio facility. Return False if unavailable."""
    if frequency_hz <= 0:
        time.sleep(max(0, duration_ms) / 1000.0)
        return True
    wav_bytes = _generate_tone_wav(int(frequency_hz), int(duration_ms), waveform=waveform)
    return _play_wav_bytes(wav_bytes, int(duration_ms))


def is_audio_available() -> bool:
    """Return True if an OS audio playback mechanism appears available."""
    if sys.platform == "win32":
        return True
    return bool(shutil.which("paplay") or shutil.which("aplay"))


def _accepts_waveform_arg(fn: Callable[..., bool]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return "waveform" in sig.parameters or len(sig.parameters) >= 3


def _split_cadence_steps(steps: list[tuple[int, int]]) -> tuple[list[tuple[int, int]], int]:
    """Return (active_double_tone_steps, trailing_gap_ms) with trailing gap halved for agile cadence."""
    if not steps:
        return [], 0
    tone_durs = [d for f, d in steps if f > 0 and d > 0]
    gap_ms = max(1, tone_durs[0] // 2) if tone_durs else 0
    active = list(steps)
    while active and active[-1][0] <= 0:
        active.pop()
    return active, gap_ms


class AudioEngine:
    """Dedicated daemon-thread audio queue so alerts never block probes or the TUI."""

    def __init__(
        self,
        player_fn: Callable[..., bool] = play_tone,
        on_audio_failure: Callable[[], None] | None = None,
        check_on_init: bool = True,
    ) -> None:
        self._player_fn = player_fn
        self._takes_waveform = _accepts_waveform_arg(player_fn)
        self._on_audio_failure = on_audio_failure
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._playing = threading.Event()
        self._interrupt = threading.Event()
        self._stop_requested = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._wav_cache: dict[str, tuple[bytes, int]] = {}
        self.available = True
        if check_on_init and not is_audio_available():
            self.available = False
            if self._on_audio_failure:
                self._on_audio_failure()

    def start(self) -> None:
        if not self._thread.is_alive():
            self._thread.start()

    def stop(self) -> None:
        self._stop_requested.set()
        self._interrupt.set()
        self._queue.put(None)
        if self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def clear_active(self) -> None:
        """Drain pending queued alerts, interrupt any active gap wait, and preserve shutdown sentinel (None)."""
        self._interrupt.set()
        saw_sentinel = False
        while True:
            try:
                item = self._queue.get_nowait()
            except queue.Empty:
                break
            if item is None:
                saw_sentinel = True
        if saw_sentinel:
            self._queue.put(None)

    def enqueue(self, event_name: str, is_pulse: bool = False) -> None:
        """Queue a tone sequence without blocking; drop pulses when already busy."""
        if event_name not in TONES:
            return
        if is_pulse and (not self._queue.empty() or self._playing.is_set()):
            return
        self._queue.put_nowait(event_name)

    def enqueue_rotation(self, event_names: list[str], is_pulse: bool = True) -> None:
        """Queue multiple tone sequences back-to-back for alternating base/site alerts."""
        valid = [ev for ev in event_names if ev in TONES]
        if not valid:
            return
        if is_pulse and (not self._queue.empty() or self._playing.is_set()):
            return
        for ev in valid:
            self._queue.put_nowait(ev)

    def _loop(self) -> None:
        while not self._stop_requested.is_set():
            item = self._queue.get()
            if item is None or self._stop_requested.is_set():
                break
            self._interrupt.clear()
            self._playing.set()
            waveform = EVENT_WAVEFORMS.get(item, "sine")
            try:
                raw_steps = TONES.get(item, [])
                active_steps, tail_gap_ms = _split_cadence_steps(raw_steps)
                if self._player_fn is play_tone and active_steps:
                    cached = self._wav_cache.get(item)
                    if cached is None:
                        total_ms = sum(max(0, d) for _f, d in active_steps)
                        cached = (_generate_sequence_wav(active_steps, waveform=waveform), total_ms)
                        self._wav_cache[item] = cached
                    ok = _play_wav_bytes(cached[0], cached[1])
                    if not ok:
                        self.available = False
                        if self._on_audio_failure:
                            self._on_audio_failure()
                else:
                    for freq, dur in active_steps:
                        if self._interrupt.is_set() or self._stop_requested.is_set():
                            break
                        if freq <= 0:
                            if self._interrupt.wait(timeout=max(0, dur) / 1000.0):
                                break
                            continue
                        ok = self._player_fn(freq, dur, waveform) if self._takes_waveform else self._player_fn(freq, dur)
                        if not ok:
                            self.available = False
                            if self._on_audio_failure:
                                self._on_audio_failure()
                            break
                if tail_gap_ms > 0 and not self._interrupt.is_set() and not self._stop_requested.is_set():
                    self._interrupt.wait(timeout=tail_gap_ms / 1000.0)
            finally:
                self._playing.clear()
