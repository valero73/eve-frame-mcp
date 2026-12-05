"""EVE client window capture (Windows only).

Captures ONE top-level window, identified by HWND + PID, with PrintWindow
(PW_RENDERFULLCONTENT). It never grabs the desktop and never crops a desktop
grab. If the EVE window is not found, is minimized, or is overlapped by another
visible top-level window, it raises CaptureError.

Read-only by design:
- Uses only window-query APIs (EnumWindows, GetWindowText, GetWindowRect, ...)
  and the Toolhelp process snapshot to map PID -> exe name.
- Never calls OpenProcess, never reads process memory, never sends input.
"""
from __future__ import annotations

import ctypes
import io
import sys
import threading
import time
from dataclasses import dataclass

from PIL import Image

EVE_EXE = "exefile.exe"
EVE_TITLE_PREFIX = "eve"
MAX_LONG_EDGE = 1280          # hard cap; config may lower it, never raise it
MIN_CAPTURE_INTERVAL = 1.0    # seconds => max 1 fps


class CaptureError(Exception):
    """Capture refused or failed. The message is safe to return to a client."""


@dataclass
class WindowInfo:
    hwnd: int
    pid: int
    exe: str
    title: str
    rect: tuple[int, int, int, int]
    minimized: bool
    z_index: int


# ---------------------------------------------------------------- Win32 setup
if sys.platform == "win32":
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    dwmapi = ctypes.WinDLL("dwmapi", use_last_error=True)

    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.IsIconic.argtypes = [wintypes.HWND]
    user32.IsIconic.restype = wintypes.BOOL
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.GetWindowRect.restype = wintypes.BOOL
    user32.GetWindowDC.argtypes = [wintypes.HWND]
    user32.GetWindowDC.restype = wintypes.HDC
    user32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    user32.ReleaseDC.restype = ctypes.c_int
    user32.PrintWindow.argtypes = [wintypes.HWND, wintypes.HDC, wintypes.UINT]
    user32.PrintWindow.restype = wintypes.BOOL
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int

    gdi32.CreateCompatibleDC.argtypes = [wintypes.HDC]
    gdi32.CreateCompatibleDC.restype = wintypes.HDC
    gdi32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
    gdi32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
    gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    gdi32.SelectObject.restype = wintypes.HGDIOBJ
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    gdi32.DeleteObject.restype = wintypes.BOOL
    gdi32.DeleteDC.argtypes = [wintypes.HDC]
    gdi32.DeleteDC.restype = wintypes.BOOL
    gdi32.GetDIBits.argtypes = [wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT,
                                ctypes.c_void_p, ctypes.c_void_p, wintypes.UINT]
    gdi32.GetDIBits.restype = ctypes.c_int

    dwmapi.DwmGetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    dwmapi.DwmGetWindowAttribute.restype = ctypes.c_long

    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32FirstW.restype = wintypes.BOOL
    kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    kernel32.Process32NextW.restype = wintypes.BOOL

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    TH32CS_SNAPPROCESS = 0x00000002
    DWMWA_CLOAKED = 14
    DWMWA_EXTENDED_FRAME_BOUNDS = 9
    PW_RENDERFULLCONTENT = 0x00000002
    DIB_RGB_COLORS = 0
    BI_RGB = 0

    _SHELL_CLASSES = {"Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"}

    def set_dpi_awareness() -> None:
        """Per-monitor DPI awareness so window rects are in physical pixels."""
        try:
            user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
            user32.SetProcessDpiAwarenessContext.restype = wintypes.BOOL
            if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):  # PER_MONITOR_AWARE_V2
                return
        except Exception:
            pass
        try:
            ctypes.WinDLL("shcore").SetProcessDpiAwareness(2)
        except Exception:
            pass

    def process_names() -> dict[int, str]:
        """PID -> exe name via Toolhelp snapshot (no OpenProcess)."""
        snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == wintypes.HANDLE(-1).value or not snap:
            return {}
        out: dict[int, str] = {}
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                out[int(entry.th32ProcessID)] = entry.szExeFile.lower()
                ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            kernel32.CloseHandle(snap)
        return out

    def _is_cloaked(hwnd) -> bool:
        val = wintypes.DWORD(0)
        hr = dwmapi.DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, ctypes.byref(val), ctypes.sizeof(val))
        return hr == 0 and val.value != 0

    def _frame_rect(hwnd) -> tuple[int, int, int, int]:
        r = wintypes.RECT()
        hr = dwmapi.DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, ctypes.byref(r), ctypes.sizeof(r))
        if hr != 0:
            user32.GetWindowRect(hwnd, ctypes.byref(r))
        return (r.left, r.top, r.right, r.bottom)

    def _class_name(hwnd) -> str:
        buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, buf, 256)
        return buf.value

    def _title(hwnd) -> str:
        n = user32.GetWindowTextLengthW(hwnd)
        if n <= 0:
            return ""
        buf = ctypes.create_unicode_buffer(n + 1)
        user32.GetWindowTextW(hwnd, buf, n + 1)
        return buf.value

    def list_top_level_windows() -> list[dict]:
        """Visible (or minimized) top-level windows in z-order, top first."""
        procs = process_names()
        wins: list[dict] = []

        def cb(hwnd, _lp):
            visible = bool(user32.IsWindowVisible(hwnd))
            minimized = bool(user32.IsIconic(hwnd))
            if not visible:
                return True
            if not minimized and _is_cloaked(hwnd):
                return True
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            wins.append({
                "hwnd": int(hwnd),
                "pid": int(pid.value),
                "exe": procs.get(int(pid.value), ""),
                "title": _title(hwnd),
                "class": _class_name(hwnd),
                "rect": _frame_rect(hwnd),
                "minimized": minimized,
                "z_index": len(wins),
            })
            return True

        user32.EnumWindows(WNDENUMPROC(cb), 0)
        return wins


def _intersects(a, b) -> bool:
    return a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]


def _is_eve(w: dict) -> bool:
    if w["exe"] == EVE_EXE:
        return True
    # Title fallback only when the exe name could not be resolved.
    return w["exe"] == "" and w["title"].strip().lower().startswith(EVE_TITLE_PREFIX)


def find_eve_window() -> tuple[WindowInfo, list[WindowInfo]]:
    """Return (EVE window, windows above it in z-order that overlap it)."""
    if sys.platform != "win32":
        raise CaptureError("capture is only supported on Windows")
    wins = list_top_level_windows()
    cands = [w for w in wins if _is_eve(w)]
    if not cands:
        raise CaptureError("EVE client window not found (exefile.exe not running or no visible EVE window)")
    # Prefer the largest candidate (the main client window).
    def area(w):
        r = w["rect"]
        return max(0, r[2] - r[0]) * max(0, r[3] - r[1])
    eve = max(cands, key=area)
    if eve["minimized"]:
        raise CaptureError("EVE client window is minimized")
    above = []
    for w in wins:
        if w["z_index"] >= eve["z_index"]:
            break
        if w["minimized"] or w["class"] in _SHELL_CLASSES or w["hwnd"] == eve["hwnd"]:
            continue
        if _intersects(w["rect"], eve["rect"]):
            above.append(w)
    info = WindowInfo(eve["hwnd"], eve["pid"], eve["exe"], eve["title"], eve["rect"], eve["minimized"], eve["z_index"])
    overlappers = [WindowInfo(w["hwnd"], w["pid"], w["exe"], w["title"], w["rect"], w["minimized"], w["z_index"]) for w in above]
    return info, overlappers


# ------------------------------------------------------------- rate limiting
_rate_lock = threading.Lock()
_last_capture = 0.0


def _throttle() -> None:
    global _last_capture
    with _rate_lock:
        now = time.monotonic()
        wait = MIN_CAPTURE_INTERVAL - (now - _last_capture)
        if wait > 0:
            time.sleep(wait)
        _last_capture = time.monotonic()


# ------------------------------------------------------------------ capture
def _print_window(hwnd: int) -> Image.Image:
    """Render one window into a memory bitmap with PrintWindow."""
    r = wintypes.RECT()
    if not user32.GetWindowRect(hwnd, ctypes.byref(r)):
        raise CaptureError("could not read EVE window size")
    w, h = r.right - r.left, r.bottom - r.top
    if w <= 0 or h <= 0 or w > 16384 or h > 16384:
        raise CaptureError("EVE window has an invalid size")

    hdc_win = user32.GetWindowDC(hwnd)
    if not hdc_win:
        raise CaptureError("could not get EVE window DC")
    hdc_mem = gdi32.CreateCompatibleDC(hdc_win)
    hbmp = gdi32.CreateCompatibleBitmap(hdc_win, w, h)
    old = gdi32.SelectObject(hdc_mem, hbmp)
    try:
        if not user32.PrintWindow(hwnd, hdc_mem, PW_RENDERFULLCONTENT):
            raise CaptureError("PrintWindow failed for the EVE window")
        bmi = BITMAPINFOHEADER()
        bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        bmi.biWidth = w
        bmi.biHeight = -h  # top-down
        bmi.biPlanes = 1
        bmi.biBitCount = 32
        bmi.biCompression = BI_RGB
        buf = ctypes.create_string_buffer(w * h * 4)
        got = gdi32.GetDIBits(hdc_mem, hbmp, 0, h, buf, ctypes.byref(bmi), DIB_RGB_COLORS)
        if got == 0:
            raise CaptureError("could not read captured pixels")
        return Image.frombuffer("RGB", (w, h), buf.raw, "raw", "BGRX", 0, 1)
    finally:
        gdi32.SelectObject(hdc_mem, old)
        gdi32.DeleteObject(hbmp)
        gdi32.DeleteDC(hdc_mem)
        user32.ReleaseDC(hwnd, hdc_win)


def _looks_blank(img: Image.Image) -> bool:
    small = img.convert("L").resize((64, 36))
    lo, hi = small.getextrema()
    return hi <= 8 or (hi - lo) <= 2


@dataclass
class Frame:
    jpeg: bytes
    width: int
    height: int
    source_width: int
    source_height: int
    captured_at: float


def capture_eve_frame(max_long_edge: int = MAX_LONG_EDGE, jpeg_quality: int = 80,
                      refuse_if_overlapped: bool = True) -> Frame:
    """Capture the EVE window only. Raises CaptureError instead of falling back."""
    max_long_edge = max(320, min(int(max_long_edge), MAX_LONG_EDGE))
    _throttle()
    eve, overlappers = find_eve_window()
    if overlappers and refuse_if_overlapped:
        names = sorted({o.exe or "unknown" for o in overlappers})
        raise CaptureError("another window overlaps the EVE window (%s); not capturing" % ", ".join(names))
    img = _print_window(eve.hwnd)
    if _looks_blank(img):
        raise CaptureError("captured EVE window is blank (exclusive fullscreen can cause this; use windowed or borderless)")
    sw, sh = img.size
    long_edge = max(sw, sh)
    if long_edge > max_long_edge:
        scale = max_long_edge / float(long_edge)
        img = img.resize((max(1, round(sw * scale)), max(1, round(sh * scale))), Image.LANCZOS)
    bio = io.BytesIO()
    img.save(bio, format="JPEG", quality=int(jpeg_quality), optimize=True)
    return Frame(bio.getvalue(), img.size[0], img.size[1], sw, sh, time.time())


def eve_status() -> dict:
    """Non-image status about the EVE window."""
    if sys.platform != "win32":
        return {"supported": False}
    procs = process_names()
    running = any(n == EVE_EXE for n in procs.values())
    out = {"supported": True, "eve_process_running": running}
    try:
        eve, overlappers = find_eve_window()
        r = eve.rect
        out.update({
            "eve_window_found": True,
            "eve_window_minimized": eve.minimized,
            "window_size": [r[2] - r[0], r[3] - r[1]],
            "overlapped_by_other_window": bool(overlappers),
        })
    except CaptureError as e:
        out.update({"eve_window_found": False, "detail": str(e)})
    return out
