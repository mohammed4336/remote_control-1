# -*- coding: utf-8 -*-
"""
Remote Control Agent
Windows Agent - Multi Monitor + Automatic Audio + Licensing
"""

import asyncio
import concurrent.futures
import base64
import ctypes
import io
import json
import platform
import os
import sys
import subprocess
import threading
import time
import webbrowser
import uuid
from ctypes import wintypes

from webrtc_stream import answer_offer, close_peer

import aiohttp
import pyautogui
import soundcard as sc
import numpy as np

from PIL import Image, ImageDraw, ImageGrab
from updater import start_auto_updater

try:
    import pystray
except Exception:
    pystray = None

APP_VERSION = "1.2.29"  # Restore time import and automatic unlinked startup QR [release]
# v1.2.22: keep a persistent WASAPI recorder on a dedicated COM-initialized thread.
# v1.2.21: use 48 kHz audio and avoid periodic device re-enumeration during playback.
# v1.2.20: initialize COM for WASAPI enumeration and capture on every worker thread.
# v1.2.19: automatically capture and mix audio from all available Windows output devices.
# v1.2.17 DXcam NumPy processor fix.


# =========================================================
# GLOBAL SETTINGS
# =========================================================

try:
    ctypes.windll.user32.SetProcessDPIAware()
except Exception:
    pass

pyautogui.FAILSAFE = False
pyautogui.PAUSE = 0

BASE_DIR = (
    os.path.dirname(sys.executable)
    if getattr(sys, "frozen", False)
    else os.path.dirname(os.path.abspath(__file__))
)

CONFIG_PATH = os.path.join(BASE_DIR, "agent_config.json")
LOG_PATH = os.path.join(BASE_DIR, "agent.log")


_LOG_HANDLE = None


def setup_file_logging():
    """Keep Agent output in a file; the optional CMD window only views this log."""
    global LOG_PATH, _LOG_HANDLE
    if not getattr(sys, "frozen", False):
        return
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        _LOG_HANDLE = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
    except OSError:
        fallback = os.path.join(
            os.environ.get("LOCALAPPDATA", BASE_DIR),
            "RemoteControlAgent",
            "agent.log"
        )
        os.makedirs(os.path.dirname(fallback), exist_ok=True)
        LOG_PATH = fallback
        _LOG_HANDLE = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
    sys.stdout = _LOG_HANDLE
    sys.stderr = _LOG_HANDLE


DEFAULT_RELAY = "https://remote-control-by-akira.onrender.com"

streaming = {"on": False}
audio_streaming = {"on": False}
# One dedicated worker keeps a single WASAPI loopback recorder alive; no multi-output mixing.
_AUDIO_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="AudioCapture")
_AUDIO_THREAD_STATE = threading.local()
selected_monitor = {"index": 0}
stream_settings = {"width": 1920, "quality": 85, "fps": 60}

flow = {
    "sent": [],
    "rtt": 0.0
}


# =========================================================
# MONITOR DETECTION
# =========================================================

def get_monitors():
    monitors = []

    class RECT(ctypes.Structure):
        _fields_ = [
            ("left", wintypes.LONG),
            ("top", wintypes.LONG),
            ("right", wintypes.LONG),
            ("bottom", wintypes.LONG),
        ]

    MONITORENUMPROC = ctypes.WINFUNCTYPE(
        wintypes.BOOL,
        wintypes.HMONITOR,
        wintypes.HDC,
        ctypes.POINTER(RECT),
        wintypes.LPARAM
    )

    def callback(hMonitor, hdcMonitor, rect_ptr, data):
        rect = rect_ptr.contents

        monitors.append({
            "left": rect.left,
            "top": rect.top,
            "right": rect.right,
            "bottom": rect.bottom,
            "width": rect.right - rect.left,
            "height": rect.bottom - rect.top,
        })

        return True

    callback_func = MONITORENUMPROC(callback)

    ctypes.windll.user32.EnumDisplayMonitors(
        None, None, callback_func, 0
    )

    return monitors


# =========================================================
# SCREEN CAPTURE
# =========================================================

def draw_cursor(img, scale, monitor=None):
    try:
        pt = wintypes.POINT()

        ctypes.windll.user32.GetCursorPos(
            ctypes.byref(pt)
        )

        if monitor:
            x = (pt.x - monitor["left"]) * scale
            y = (pt.y - monitor["top"]) * scale
        else:
            x = pt.x * scale
            y = pt.y * scale

        if not (
            0 <= x < img.size[0]
            and 0 <= y < img.size[1]
        ):
            return

        arrow = [
            (0, 0), (0, 17), (4, 13),
            (7, 20), (10, 19), (7, 12), (12, 12)
        ]

        d = ImageDraw.Draw(img)

        d.polygon(
            [(x + a, y + b) for a, b in arrow],
            fill="white",
            outline="black"
        )

    except Exception:
        pass


def grab_frame(width, quality, monitor_index=0):
    monitors = get_monitors()

    if not monitors:
        img = ImageGrab.grab()
        monitor = None

    else:
        monitor_index = max(
            0,
            min(int(monitor_index), len(monitors) - 1)
        )

        monitor = monitors[monitor_index]

        img = ImageGrab.grab(
            bbox=(
                monitor["left"],
                monitor["top"],
                monitor["right"],
                monitor["bottom"]
            ),
            all_screens=True
        )

    w, h = img.size
    scale = width / w

    img = img.resize(
        (width, max(1, int(h * scale))),
        Image.Resampling.BILINEAR
    ).convert("RGB")

    draw_cursor(img, scale, monitor)

    buf = io.BytesIO()

    img.save(
        buf,
        format="JPEG",
        quality=quality
    )

    return base64.b64encode(
        buf.getvalue()
    ).decode("ascii")


# =========================================================
# KEYBOARD
# =========================================================

KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
ULONG_PTR = ctypes.c_size_t


class _KI(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class _MI(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class _IU(ctypes.Union):
    _fields_ = [
        ("ki", _KI),
        ("mi", _MI),
    ]


class _INPUT(ctypes.Structure):
    _fields_ = [
        ("type", wintypes.DWORD),
        ("u", _IU),
    ]


def type_unicode(text):
    for ch in text:

        if ch in "\r\n":
            if ch == "\n":
                pyautogui.press("enter")
            continue

        data = ch.encode("utf-16-le")

        for i in range(0, len(data), 2):
            unit = int.from_bytes(
                data[i:i + 2], "little"
            )

            events = []

            for flags in (
                KEYEVENTF_UNICODE,
                KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
            ):
                inp = _INPUT(type=1)

                inp.u.ki = _KI(
                    0, unit, flags, 0, 0
                )

                events.append(inp)

            arr = (_INPUT * 2)(*events)

            ctypes.windll.user32.SendInput(
                2, arr, ctypes.sizeof(_INPUT)
            )


# =========================================================
# POWER ACTIONS
# =========================================================

def power_action(action):

    if action == "sleep":
        ok = ctypes.windll.powrprof.SetSuspendState(
            0, 1, 0
        )

        print(
            "Sleep requested" if ok else "Sleep failed"
        )
        return

    flag = {
        "shutdown": "/s",
        "restart": "/r",
    }.get(action)

    if not flag:
        return

    r = subprocess.run(
        ["shutdown", flag, "/f", "/t", "0"],
        capture_output=True,
        text=True
    )

    print(
        f"{action}:",
        "OK" if r.returncode == 0
        else (r.stderr or r.stdout).strip()
    )


# =========================================================
# COMMAND MAPS
# =========================================================

KEY_MAP = {
    "enter": "enter",
    "backspace": "backspace",
    "space": "space",
    "tab": "tab",
    "esc": "esc",
    "up": "up",
    "down": "down",
    "left": "left",
    "right": "right",
}

MEDIA_MAP = {
    "volume_up": "volumeup",
    "volume_down": "volumedown",
    "mute": "volumemute",
    "play_pause": "playpause",
    "next": "nexttrack",
    "prev": "prevtrack",
}

REASONS = {
    "bad_credentials": "Wrong username or password.",
    "revoked": "This account was suspended. Contact the seller.",
    "expired": "This account has expired. Contact the seller.",
    "pending": "Your account is waiting for activation.",
    "device_mismatch": "This account is linked to another computer.",
    "locked": "Too many wrong attempts.",
    "rate_limited": "Too many attempts. Wait a few minutes.",
    "bad_request": "Could not request a pairing code.",
    "server_busy": "The pairing server is busy. Try again shortly.",
    "already_registered": "This Agent is already registered. Check its saved account link.",
    "bad_device": "The Agent device identity could not be read.",
}

FATAL = {
    "bad_credentials",
    "revoked",
    "expired",
    "device_mismatch",
    "locked",
}


# =========================================================
# CLIPBOARD / SCREENSHOT HELPERS
# =========================================================
def clipboard_set(text):
    # Windows clipboard via Tk (built into standard Python installations).
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    root.clipboard_clear()
    root.clipboard_append(str(text)[:20000])
    root.update()
    root.destroy()


def clipboard_get():
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    try:
        value = root.clipboard_get()
    finally:
        root.destroy()
    return str(value)[:20000]


# =========================================================
# COMMAND HANDLER
# =========================================================

def handle_command(msg: dict):

    t = msg.get("type")

    if t == "move":
        pyautogui.moveRel(
            float(msg.get("dx", 0)),
            float(msg.get("dy", 0)),
            duration=0
        )

    elif t == "click":
        button = msg.get("button", "left")

        if button not in ("left", "right", "middle"):
            return

        if msg.get("double"):
            pyautogui.doubleClick(button=button)
        else:
            pyautogui.click(button=button)

    elif t == "scroll":
        pyautogui.scroll(int(msg.get("dy", 0)))

    elif t == "key":
        key = KEY_MAP.get(msg.get("key"))

        if key:
            pyautogui.press(key)

    elif t == "type":
        text = str(msg.get("text", ""))[:500]

        if text:
            type_unicode(text)

    elif t == "media":
        key = MEDIA_MAP.get(msg.get("action"))

        if key:
            pyautogui.press(key)

    elif t == "system":
        action = msg.get("action")

        if action == "lock":
            ctypes.windll.user32.LockWorkStation()

        elif action == "logout":
            subprocess.Popen(["shutdown", "/l"], shell=False)

        elif action in ("sleep", "shutdown", "restart"):
            power_action(action)

    elif t == "clipboard_set":
        try:
            clipboard_set(msg.get("text", ""))
        except Exception as e:
            print("[CLIPBOARD] Set failed:", e, flush=True)

    elif t == "quality":
        # Values are clamped to protect CPU and bandwidth.
        stream_settings["width"] = max(480, min(1920, int(msg.get("width", 1920))))
        stream_settings["quality"] = max(35, min(90, int(msg.get("quality", 85))))
        stream_settings["fps"] = max(5, min(60, int(msg.get("fps", 60))))
        print("[SCREEN] Quality:", stream_settings, flush=True)

    elif t == "stream":
        streaming["on"] = bool(msg.get("on"))
        flow["sent"].clear()

    elif t == "frame_ack":
        if flow["sent"]:
            flow["rtt"] = (
                0.7 * flow["rtt"]
                + 0.3 * (
                    asyncio.get_running_loop().time()
                    - flow["sent"].pop(0)
                )
            )


# =========================================================
# SCREEN STREAM
# =========================================================

async def frame_sender(ws):

    loop = asyncio.get_running_loop()

    failing = False
    width = stream_settings["width"]
    quality = stream_settings["quality"]

    while True:

        if not streaming["on"]:
            flow["sent"].clear()
            await asyncio.sleep(0.2)
            continue

        waited = 0.0

        while (
            len(flow["sent"]) >= 2
            and waited < 2.0
            and streaming["on"]
        ):
            await asyncio.sleep(0.01)
            waited += 0.01

        if waited >= 2.0:
            flow["sent"].clear()

        t0 = loop.time()
        width = stream_settings["width"]
        quality = stream_settings["quality"]

        try:
            monitor_index = selected_monitor["index"]

            data = await asyncio.wait_for(
                loop.run_in_executor(
                    None,
                    grab_frame,
                    width,
                    quality,
                    monitor_index
                ),
                timeout=4
            )

            await asyncio.wait_for(
                ws.send_json({
                    "type": "frame",
                    "data": data,
                    "monitor": monitor_index
                }),
                timeout=6
            )

            flow["sent"].append(loop.time())
            failing = False

        except asyncio.TimeoutError:
            width = 560
            quality = 42

        except asyncio.CancelledError:
            raise

        except Exception as e:
            if not failing:
                print(
                    "[SCREEN] Capture error:",
                    e,
                    flush=True
                )

            failing = True
            await asyncio.sleep(0.5)

        took = loop.time() - t0
        rtt = flow["rtt"]

        # Persist adaptive changes; local-only values were overwritten at
        # the start of the next loop and therefore had no lasting effect.
        if took > 0.35 or rtt > 0.7:
            stream_settings["width"] = max(
                480, int(stream_settings["width"] * 0.90)
            )
            stream_settings["quality"] = max(
                35, stream_settings["quality"] - 4
            )

        elif (
            took < 0.12
            and rtt < 0.3
            and stream_settings["width"] < 900
        ):
            stream_settings["width"] = min(
                900, stream_settings["width"] + 40
            )
            stream_settings["quality"] = min(
                70, stream_settings["quality"] + 3
            )

        target_fps = stream_settings["fps"]
        await asyncio.sleep(max(0.005, 1 / target_fps - took))


# =========================================================
# AUTOMATIC AUDIO DEVICE DETECTION
# =========================================================

def _run_with_windows_com(function, *args, **kwargs):
    """
    SoundCard/WASAPI calls COM internally. asyncio worker threads are not
    guaranteed to have COM initialized, so initialize it on the calling
    worker thread for the complete lifetime of each audio operation.
    """
    initialized_here = False
    ole32 = ctypes.windll.ole32

    ole32.CoInitialize.argtypes = [ctypes.c_void_p]
    ole32.CoInitialize.restype = ctypes.c_long
    ole32.CoUninitialize.argtypes = []
    ole32.CoUninitialize.restype = None

    hr = ole32.CoInitialize(None)
    unsigned_hr = hr & 0xFFFFFFFF

    # S_OK and S_FALSE both require a matching CoUninitialize.
    if unsigned_hr in (0x00000000, 0x00000001):
        initialized_here = True
    # RPC_E_CHANGED_MODE means this thread already has COM initialized
    # in a different apartment; COM is usable, but must not be uninitialized here.
    elif unsigned_hr != 0x80010106:
        raise OSError(
            "Windows COM initialization failed: 0x%08X" % unsigned_hr
        )

    try:
        return function(*args, **kwargs)
    finally:
        if initialized_here:
            ole32.CoUninitialize()


def _enumerate_loopback_devices():
    """
    Capture only the current Windows default playback endpoint.
    Every app routed through the default output is captured, regardless of
    which app or audio-device manufacturer produced the sound.
    """
    errors = []
    try:
        speaker = sc.default_speaker()
    except Exception as exc:
        speaker = None
        errors.append("default speaker: " + str(exc))

    if speaker is None:
        raise RuntimeError(
            "Windows default playback device is unavailable"
            + (": " + "; ".join(errors) if errors else "")
        )

    name = str(getattr(speaker, "name", "")).strip()
    if not name:
        raise RuntimeError("Windows default playback device has no name")

    try:
        loopback = sc.get_microphone(id=name, include_loopback=True)
    except Exception as exc:
        raise RuntimeError("Default output loopback unavailable for "
                           + name + ": " + str(exc))

    print("[AUDIO] Default Windows output selected:", name, flush=True)
    return [(loopback, name)]


def get_loopback_devices():
    return _run_with_windows_com(_enumerate_loopback_devices)


def _record_loopback(microphone, sample_rate, frame_samples):
    """
    Record from a persistent SoundCard recorder. Calling microphone.record()
    for every 40 ms packet repeatedly opens/closes WASAPI and can introduce
    audible gaps. This function always runs on the dedicated audio thread.
    """
    state = _AUDIO_THREAD_STATE
    ole32 = ctypes.windll.ole32

    # Keep COM initialized for the lifetime of this dedicated worker thread.
    if not getattr(state, "com_initialized", False):
        ole32.CoInitialize.argtypes = [ctypes.c_void_p]
        ole32.CoInitialize.restype = ctypes.c_long
        ole32.CoUninitialize.argtypes = []
        ole32.CoUninitialize.restype = None
        hr = ole32.CoInitialize(None)
        unsigned_hr = hr & 0xFFFFFFFF
        if unsigned_hr not in (0x00000000, 0x00000001, 0x80010106):
            raise OSError("Windows COM initialization failed: 0x%08X" % unsigned_hr)
        state.com_initialized = True

    # A worker can service more than one endpoint; retain a recorder per endpoint
    # instead of replacing the previous one on every call.
    recorders = getattr(state, "recorders", None)
    if recorders is None:
        recorders = {}
        state.recorders = recorders

    device_key = str(getattr(microphone, "id", None) or getattr(microphone, "name", None) or id(microphone))
    recorder = recorders.get(device_key)
    if recorder is None:
        recorder = microphone.recorder(samplerate=sample_rate)
        recorder.__enter__()
        recorders[device_key] = recorder
        print("[AUDIO] Persistent WASAPI recorder opened:", device_key, flush=True)

    return recorder.record(numframes=frame_samples)


# =========================================================
# AUDIO STREAM
# =========================================================

async def audio_sender(ws):
    devices = []
    sample_rate = 48000
    frame_samples = 1920  # 40 ms at 48 kHz
    last_error = None

    print("[AUDIO] Single Windows default-output capture started", flush=True)
    print("[AUDIO] Stream format: 48000 Hz, mono, 40 ms; persistent WASAPI recorder", flush=True)

    while not ws.closed:
        if not audio_streaming["on"]:
            devices = []
            last_error = None
            await asyncio.sleep(0.1)
            continue

        try:
            # Discover once when streaming starts or after a capture failure.
            # Do not enumerate devices or combine multiple endpoints per frame.
            if not devices:
                devices = await asyncio.to_thread(get_loopback_devices)
                if not devices:
                    raise RuntimeError("No Windows default playback loopback device")
                await ws.send_json({
                    "type": "audio_status",
                    "status": "ready",
                    "device": devices[0][1][:180]
                })

            loop = asyncio.get_running_loop()
            microphone, name = devices[0]
            result = await loop.run_in_executor(
                _AUDIO_EXECUTOR,
                _record_loopback,
                microphone,
                sample_rate,
                frame_samples
            )

            if result is None or len(result) == 0:
                await asyncio.sleep(0.005)
                continue

            audio = np.asarray(result, dtype=np.float32)
            mono = audio.mean(axis=1) if audio.ndim > 1 else audio
            if mono.size == 0:
                await asyncio.sleep(0.005)
                continue

            # No mixing or summing across endpoints: preserve the original
            # default-output waveform and avoid duplicate/overlapping audio.
            pcm = np.clip(mono * 32767, -32768, 32767).astype("<i2")
            await ws.send_json({
                "type": "audio_frame",
                "data": base64.b64encode(pcm.tobytes()).decode("ascii"),
                "rate": sample_rate,
                "channels": 1
            })
            last_error = None

        except asyncio.CancelledError:
            raise

        except Exception as exc:
            error_text = str(exc)[:180]
            print("[AUDIO] Capture error:", error_text, flush=True)
            devices = []

            if error_text != last_error:
                try:
                    await ws.send_json({
                        "type": "audio_status",
                        "status": "error",
                        "error": error_text
                    })
                except Exception:
                    pass
                last_error = error_text

            await asyncio.sleep(0.5)


# =========================================================
# MACHINE ID
# =========================================================

def machine_id():

    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        ) as k:

            return str(
                winreg.QueryValueEx(k, "MachineGuid")[0]
            )

    except Exception:
        import uuid
        return "mac-" + str(uuid.getnode())


# =========================================================
# CONFIG
# =========================================================

def load_config():

    try:
        with open(CONFIG_PATH, encoding="utf-8") as f:
            return json.load(f)

    except Exception:
        return {}


def save_config(cfg):

    try:
        with open(
            CONFIG_PATH,
            "w",
            encoding="utf-8"
        ) as f:

            json.dump(cfg, f)

    except Exception as e:
        print("Could not save config:", e)


# =========================================================
# PAIRING
# =========================================================

def show_pair_code(code, ttl, pair_url=""):
    """Remember the current one-time pairing details and show them immediately."""
    PAIRING_DATA.update({
        "code": str(code),
        "ttl": max(0, int(ttl)),
        "expires_at": time.time() + max(0, int(ttl)),
        "url": str(pair_url or "")
    })
    pretty = f"\u200e{str(code)[:4]} - {str(code)[4:]}\u200e"
    if pair_url:
        show_qr_window(str(code), int(ttl), pair_url)
    print(f"[PAIR] Manual fallback code: {pretty}", flush=True)


def show_pairing_from_tray(icon=None, item=None):
    """Open the current pairing QR, waiting briefly for the async server response if needed."""
    # The tray menu can be clicked before the first WebSocket pair_code arrives.
    data = dict(PAIRING_DATA)
    if (
        data.get("code")
        and data.get("url")
        and float(data.get("expires_at", 0)) > time.time()
    ):
        remaining = max(1, int(float(data["expires_at"]) - time.time()))
        show_qr_window(data["code"], remaining, data["url"])
        return

    cfg = load_config()
    if str(cfg.get("agent_token", "")).strip():
        message = (
            "هذا الكمبيوتر مربوط بحسابك بالفعل. لا يحتاج إلى QR مرة أخرى. "
            "افتح الموقع من الجوال وسجّل الدخول بنفس الحساب، ثم اضغط «اتصال بالكمبيوتر»."
        )
        _show_pairing_status(message)
        return

    print("[PAIR] QR requested from tray; waiting for server pairing response...", flush=True)

    def wait_for_pair_code():
        deadline = time.time() + 25
        while time.time() < deadline:
            current = dict(PAIRING_DATA)
            if (
                current.get("code")
                and current.get("url")
                and float(current.get("expires_at", 0)) > time.time()
            ):
                remaining = max(1, int(float(current["expires_at"]) - time.time()))
                print("[PAIR] Server pairing code received; opening QR window.", flush=True)
                show_qr_window(current["code"], remaining, current["url"])
                return
            time.sleep(0.25)

        message = (
            "ما وصل رمز الربط من الخادم خلال 25 ثانية.\n"
            "تحقق من اتصال Agent، ثم افتح سجل Agent وابحث عن [PAIR]. "
            "إذا ظهر Pairing request failed فسيظهر سبب الرفض في السجل."
        )
        _show_pairing_status(message)

    threading.Thread(
        target=wait_for_pair_code,
        daemon=True,
        name="PairingCodeWait"
    ).start()


def _show_pairing_status(message):
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo("Remote Control - حالة الربط", message)
        root.destroy()
    except Exception as exc:
        print("[PAIR] Pairing status:", message, "| UI error:", exc, flush=True)


# =========================================================
# MAIN CONNECTION
# =========================================================

async def run(
    relay_addr: str,
    username: str,
    agent_token: str,
    password: str = "",
):

    scheme = (
        "wss"
        if relay_addr.startswith(("https://", "wss://"))
        else "ws"
    )

    host = (
        relay_addr.replace("https://", "")
        .replace("http://", "")
        .replace("wss://", "")
        .replace("ws://", "")
    )

    url = f"{scheme}://{host.rstrip('/')}/ws"

    hwid = machine_id()
    name = platform.node()[:60]
    mac = ":".join(f"{(uuid.getnode() >> shift) & 0xff:02x}" for shift in range(40, -1, -8))

    print("=" * 50)
    print("  Remote Control Agent")
    print("=" * 50)
    print(f"  Server  : {host.rstrip('/')}")
    print(f"  Account : {username or '(not linked yet)'}")
    print("=" * 50)

    def hello():

        if agent_token or password:

            return {
                "type": "register_agent",
                "username": username,
                "hwid": hwid,
                "name": name,
                "mac": mac,

                **(
                    {"agent_token": agent_token}
                    if agent_token
                    else {"password": password}
                ),
            }

        return {
            "type": "pair_request",
            "hwid": hwid,
            "name": name,
        }

    while True:

        sender_task = None
        audio_task = None
        refresh_task = None
        webrtc_pc = None
        webrtc_track = None

        wait = 5

        try:

            async with aiohttp.ClientSession() as session:

                async with session.ws_connect(
                    url,
                    heartbeat=20
                ) as ws:

                    await ws.send_json(hello())

                    async def refresh_code(ttl):

                        await asyncio.sleep(max(30, ttl - 10))

                        await ws.send_json({
                            "type": "pair_request",
                            "hwid": hwid,
                            "name": name
                        })

                    try:

                        async for raw in ws:

                            if raw.type != aiohttp.WSMsgType.TEXT:
                                continue

                            try:
                                msg = json.loads(raw.data)

                            except json.JSONDecodeError:
                                continue

                            t = msg.get("type")

                            # CLIPBOARD REQUEST (controller only)
                            if t == "clipboard_get":
                                try:
                                    await ws.send_json({"type": "clipboard_result", "text": clipboard_get()})
                                except Exception as e:
                                    await ws.send_json({"type": "clipboard_result", "error": str(e)[:160]})
                                continue

                            # ONE-SHOT SCREENSHOT
                            if t == "screenshot_request":
                                try:
                                    data = await asyncio.to_thread(
                                        grab_frame, 1600, 85, selected_monitor["index"]
                                    )
                                    await ws.send_json({"type": "screenshot_result", "data": data})
                                except Exception as e:
                                    await ws.send_json({"type": "screenshot_result", "error": str(e)[:160]})
                                continue

                            # AUDIO
                            if t == "audio_stream":

                                audio_streaming["on"] = bool(
                                    msg.get("on")
                                )

                                print(
                                    "[AUDIO] Streaming:",
                                    audio_streaming["on"],
                                    flush=True
                                )

                                continue

                            # MONITOR SELECTION
                            if t == "select_monitor":

                                try:

                                    monitors = get_monitors()

                                    index = int(
                                        msg.get("index", 0)
                                    )

                                    if monitors:
                                        index = max(
                                            0,
                                            min(
                                                index,
                                                len(monitors) - 1
                                            )
                                        )

                                        selected_monitor["index"] = index

                                    else:
                                        index = 0

                                    flow["sent"].clear()

                                    print(
                                        f"[SCREEN] Selected monitor: {index + 1}",
                                        flush=True
                                    )

                                    await ws.send_json({
                                        "type": "monitor_selected",
                                        "index": index
                                    })

                                except Exception as e:
                                    print(
                                        "[SCREEN] Selection error:",
                                        e,
                                        flush=True
                                    )

                                continue

                            # GET MONITORS
                            if t == "get_monitors":

                                monitors = get_monitors()

                                await ws.send_json({
                                    "type": "monitors",
                                    "monitors": [
                                        {
                                            "index": i,
                                            "name": f"الشاشة {i + 1}",
                                            "width": m["width"],
                                            "height": m["height"]
                                        }
                                        for i, m in enumerate(monitors)
                                    ]
                                })

                                continue

                            # PAIRING CODE
                            if t == "pair_code":

                                if msg.get("ok") is False:

                                    reason = msg.get(
                                        "reason", "unknown"
                                    )

                                    print(
                                        "Pairing request failed:",
                                        REASONS.get(reason, reason)
                                    )

                                    wait = 120 if reason in ("too_many_attempts", "rate_limited") else 30
                                    print(f"[PAIR] Retry paused for {wait} seconds after server rejection.", flush=True)
                                    break

                                code = str(msg.get("code", ""))
                                print("[PAIR] Server issued a pairing code; preparing QR display.", flush=True)

                                if (
                                    len(code) != 8
                                    or not code.isdigit()
                                ):

                                    print(
                                        "Invalid pairing code received."
                                    )

                                    wait = 30
                                    break

                                pair_origin = relay_addr.strip().rstrip("/")
                                pair_origin = pair_origin.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
                                if not pair_origin.startswith(("https://", "http://")):
                                    pair_origin = "https://" + pair_origin
                                pair_url = f"{pair_origin}/?pair={code}"
                                show_pair_code(
                                    code,
                                    int(msg.get("ttl", 600)),
                                    pair_url
                                )

                                if refresh_task:
                                    refresh_task.cancel()

                                refresh_task = asyncio.create_task(
                                    refresh_code(
                                        int(msg.get("ttl", 600))
                                    )
                                )

                                continue

                            # PAIRING ERROR
                            if t == "pair_error":

                                reason = msg.get(
                                    "reason", "unknown"
                                )

                                print(
                                    "Pairing request failed:",
                                    REASONS.get(reason, reason)
                                )

                                wait = 120 if reason in ("too_many_attempts", "rate_limited") else 30
                                print(f"[PAIR] Retry paused for {wait} seconds after server rejection.", flush=True)
                                break

                            # PAIRING COMPLETED
                            if t == "pair_done":

                                if refresh_task:
                                    refresh_task.cancel()

                                username = msg["username"]
                                agent_token = msg["agent_token"]

                                save_config({
                                    "relay": relay_addr,
                                    "username": username,
                                    "agent_token": agent_token
                                })

                                print(
                                    f"Linked to account '{username}' successfully."
                                )

                                await ws.send_json(hello())
                                continue

                            # AGENT REGISTRATION
                            if t == "registered_agent":

                                if msg.get("ok"):

                                    if msg.get("agent_token"):

                                        agent_token = msg["agent_token"]

                                        save_config({
                                            "relay": relay_addr,
                                            "username": username,
                                            "agent_token": agent_token
                                        })

                                    print(
                                        "Connected. Open the app on your phone and tap Connect."
                                    )

                                    monitors = get_monitors()

                                    print(
                                        f"[SCREEN] Detected {len(monitors)} monitor(s)",
                                        flush=True
                                    )

                                    sender_task = asyncio.create_task(
                                        frame_sender(ws)
                                    )

                                    audio_task = asyncio.create_task(
                                        audio_sender(ws)
                                    )

                                    print(
                                        "[AUDIO] Automatic sender started",
                                        flush=True
                                    )

                                    continue

                                reason = msg.get("reason")

                                print(
                                    "Rejected:",
                                    REASONS.get(reason, reason)
                                )

                                if reason in FATAL:
                                    return reason

                                if reason == "pending":
                                    wait = 30

                                break

                            # WAIT UNTIL REGISTERED
                            if sender_task is None:
                                continue

                            # WEBRTC VIDEO: browser offer -> agent answer
                            if t == "webrtc_offer":
                                try:
                                    if webrtc_pc is not None:
                                        await close_peer(webrtc_pc, webrtc_track)
                                        webrtc_pc = None
                                        webrtc_track = None

                                    monitor_index = max(0, int(msg.get("monitor", selected_monitor["index"])))
                                    selected_monitor["index"] = monitor_index
                                    monitors = get_monitors()
                                    monitor_rect = None
                                    if monitors and monitor_index < len(monitors):
                                        m = monitors[monitor_index]
                                        monitor_rect = (m["left"], m["top"], m["right"], m["bottom"])

                                    webrtc_pc, webrtc_track, answer = await answer_offer(
                                        msg.get("sdp", ""),
                                        msg.get("sdp_type", "offer"),
                                        monitor_index=monitor_index,
                                        fps=int(msg.get("fps", 30)),
                                        width=int(msg.get("width", 1280)),
                                        monitor_rect=monitor_rect,
                                        ice_servers=msg.get("ice_servers"),
                                    )
                                    streaming["on"] = False
                                    await ws.send_json({"type": "webrtc_answer", "sdp_type": answer["type"], "sdp": answer["sdp"]})
                                    print("[WEBRTC] Video peer negotiated", flush=True)
                                except Exception as e:
                                    if webrtc_pc is not None:
                                        await close_peer(webrtc_pc, webrtc_track)
                                        webrtc_pc = None
                                        webrtc_track = None
                                    print("[WEBRTC] Negotiation failed:", e, flush=True)
                                    await ws.send_json({"type": "webrtc_error", "error": str(e)[:180]})
                                continue

                            if t == "webrtc_stop":
                                streaming["on"] = False
                                if webrtc_pc is not None:
                                    await close_peer(webrtc_pc, webrtc_track)
                                    webrtc_pc = None
                                    webrtc_track = None
                                print("[WEBRTC] Video peer stopped", flush=True)
                                continue

                            # CONTROLLER STATUS
                            if t == "controller":

                                print(
                                    "Phone connected - remote control is ACTIVE"
                                    if msg.get("connected")
                                    else "Phone disconnected"
                                )

                            elif t == "license_ended":

                                print(
                                    "Account ended or was changed by the seller."
                                )

                                return "ended"

                            else:

                                try:
                                    handle_command(msg)

                                except Exception as e:
                                    print("Command error:", e)

                    finally:

                        streaming["on"] = False
                        audio_streaming["on"] = False
                        if webrtc_pc is not None:
                            await close_peer(webrtc_pc, webrtc_track)
                            webrtc_pc = None
                            webrtc_track = None

                        tasks = [
                            task
                            for task in (
                                sender_task,
                                audio_task,
                                refresh_task
                            )
                            if task is not None
                        ]

                        for task in tasks:
                            task.cancel()

                        if tasks:
                            await asyncio.gather(
                                *tasks,
                                return_exceptions=True
                            )

        except asyncio.CancelledError:
            raise

        except Exception as e:

            print(
                "Connection lost, retrying in 5 seconds...",
                e,
                flush=True
            )

        await asyncio.sleep(wait)



# =========================================================
# WINDOWS BACKGROUND / SYSTEM TRAY
# =========================================================

TRAY_ICON = None
QR_WINDOW_LOCK = threading.Lock()
PAIRING_DATA = {"code": "", "ttl": 0, "expires_at": 0, "url": ""}
QR_WINDOW_STATE = {
    "root": None,
    "image_label": None,
    "code_label": None,
    "ttl_label": None,
    "photo": None,
    "signature": None,
}


def register_startup():
    """Start this installed Agent automatically when the current Windows user signs in."""
    if os.name != "nt" or not getattr(sys, "frozen", False):
        return
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0,
            winreg.KEY_SET_VALUE
        )
        winreg.SetValueEx(key, "RemoteControlAgent", 0, winreg.REG_SZ,
                          '"' + sys.executable + '" --background')
        winreg.CloseKey(key)
    except Exception as exc:
        print("[TRAY] Could not register Windows startup:", exc, flush=True)


def show_qr_window(code, ttl, pair_url):
    """Show one pairing QR and refresh it live whenever the one-time code rotates."""
    if not QR_WINDOW_LOCK.acquire(blocking=False):
        # The open window polls PAIRING_DATA, so renewed codes replace stale QR images.
        return

    def display():
        root = None
        try:
            import tkinter as tk
            from tkinter import ttk
            import qrcode
            from PIL import ImageTk

            root = tk.Tk()
            root.title("Remote Control - Link this computer")
            root.resizable(False, False)
            root.attributes("-topmost", True)
            root.configure(background="white")
            frame = ttk.Frame(root, padding=18)
            frame.pack_configure()
            frame.configure()
            frame.pack()
            ttk.Label(
                frame,
                text="امسح الرمز بالجوال لربط الكمبيوتر",
                font=("Segoe UI", 12, "bold")
            ).pack(pady=(0, 10))

            image_label = ttk.Label(frame, anchor="center", text="جاري إنشاء رمز الربط...", width=34)
            image_label.pack(padx=8, pady=6)
            code_label = ttk.Label(
                frame,
                font=("Segoe UI", 13, "bold"),
                anchor="center",
                justify="center"
            )
            code_label.pack(pady=(10, 2), fill="x")
            ttl_label = ttk.Label(frame, anchor="center", justify="center")
            ttl_label.pack(fill="x")
            ttk.Label(
                frame,
                text="بعد الربط يمكنك إغلاق هذه النافذة؛ سيبقى البرنامج بالخلفية.",
                wraplength=330
            ).pack(pady=(8, 0))
            ttk.Button(frame, text="إخفاء", command=root.destroy).pack(pady=(12, 0))

            QR_WINDOW_STATE.update({
                "root": root,
                "image_label": image_label,
                "code_label": code_label,
                "ttl_label": ttl_label,
                "photo": None,
                "signature": None,
            })

            def refresh_display():
                try:
                    if not root.winfo_exists():
                        return

                    data = dict(PAIRING_DATA)
                    current_code = str(data.get("code", ""))
                    current_url = str(data.get("url", ""))
                    signature = (current_code, current_url)

                    if current_code and current_url and signature != QR_WINDOW_STATE.get("signature"):
                        # Build a high-contrast QR image and keep the Tk image alive.
                        qr = qrcode.QRCode(
                            version=None,
                            error_correction=qrcode.constants.ERROR_CORRECT_M,
                            box_size=9,
                            border=4
                        )
                        qr.add_data(current_url)
                        qr.make(fit=True)
                        qr_image = qr.make_image(
                            fill_color="#000000",
                            back_color="#ffffff"
                        ).convert("RGB")
                        photo = ImageTk.PhotoImage(qr_image, master=root)
                        image_label.configure(image=photo, text="")
                        image_label.image = photo
                        QR_WINDOW_STATE["photo"] = photo
                        QR_WINDOW_STATE["signature"] = signature
                        code_label.configure(
                            text=f"رمز الربط: \u200e{current_code[:4]} - {current_code[4:]}\u200e"
                        )

                    remaining = max(
                        0,
                        int(float(data.get("expires_at", 0)) - time.time())
                    )
                    if not current_code or not current_url:
                        ttl_label.configure(text="جاري الاتصال بالخادم وإنشاء رمز الربط...")
                    elif remaining:
                        ttl_label.configure(
                            text=f"صالح لمدة {remaining // 60} دقيقة و{remaining % 60} ثانية"
                        )
                    else:
                        ttl_label.configure(
                            text="انتهت صلاحية الرمز — جاري انتظار رمز جديد"
                        )

                    root.after(1000, refresh_display)
                except Exception as exc:
                    print("[PAIR] QR refresh error:", exc, flush=True)

            root.protocol("WM_DELETE_WINDOW", root.destroy)
            root.update_idletasks()
            root.update()
            refresh_display()
            root.mainloop()
        except Exception as exc:
            print("[TRAY] QR window error:", exc, flush=True)
        finally:
            QR_WINDOW_STATE.update({
                "root": None,
                "image_label": None,
                "code_label": None,
                "ttl_label": None,
                "photo": None,
                "signature": None,
            })
            QR_WINDOW_LOCK.release()

    threading.Thread(target=display, daemon=True, name="PairingQR").start()


def open_log_console():
    """Open a separate live log window without shell metacharacter/quoting issues."""
    if os.name != "nt":
        return
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        if not os.path.exists(LOG_PATH):
            with open(LOG_PATH, "a", encoding="utf-8"):
                pass
        ps_path = LOG_PATH.replace("'", "''")
        ps_script = (
            "$host.UI.RawUI.WindowTitle = 'Remote Control Agent - Live Log'; "
            "Write-Host 'Remote Control Agent - Live Log' -ForegroundColor Cyan; "
            "Write-Host ('Log file: " + ps_path + "') -ForegroundColor DarkGray; "
            "Write-Host 'Showing the latest 100 lines; new entries appear automatically.'; "
            "Write-Host ''; "
            "Get-Content -LiteralPath '" + ps_path + "' -Tail 100 -Wait"
        )
        powershell = os.path.join(
            os.environ.get("WINDIR", r"C:\Windows"),
            "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
        )
        subprocess.Popen(
            [powershell, "-NoLogo", "-NoProfile", "-NoExit", "-Command", ps_script],
            creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10),
            close_fds=True
        )
    except Exception as exc:
        print("[TRAY] Could not open log window:", exc, flush=True)



def start_tray():
    """Create a notification-area icon with show-site and exit actions."""
    global TRAY_ICON
    if os.name != "nt" or pystray is None:
        return

    def make_image():
        from PIL import Image, ImageDraw
        image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        draw = ImageDraw.Draw(image)
        draw.ellipse((5, 5, 59, 59), fill=(20, 145, 105, 255))
        draw.rounded_rectangle((17, 18, 47, 44), radius=5,
                               fill=(255, 255, 255, 255))
        draw.rectangle((22, 24, 42, 38), fill=(20, 145, 105, 255))
        draw.line((24, 31, 40, 31), fill=(255, 255, 255, 255), width=2)
        return image

    def show_agent_window(icon, item):
        open_log_console()

    def open_site(icon, item):
        webbrowser.open(DEFAULT_RELAY)

    def exit_agent(icon, item):
        try:
            icon.stop()
        finally:
            os._exit(0)

    menu = pystray.Menu(
        pystray.MenuItem("عرض سجل Agent في CMD", show_agent_window, default=True),
        pystray.MenuItem("عرض الباركود ورقم الربط", show_pairing_from_tray),
        pystray.MenuItem("فتح لوحة التحكم", open_site),
        pystray.MenuItem("إنهاء التشغيل", exit_agent)
    )
    TRAY_ICON = pystray.Icon("RemoteControlAgent", make_image(),
                             "Remote Control Agent - يعمل بالخلفية", menu)
    threading.Thread(target=TRAY_ICON.run, daemon=True, name="AgentTray").start()


# =========================================================
# MAIN
# =========================================================

def _signal_update_startup():
    """Tell the replacement helper that the PyInstaller child reached Python."""
    marker = os.environ.pop("RC_UPDATE_HEALTH_FILE", "")
    if marker:
        try:
            with open(marker, "w", encoding="ascii") as stream:
                stream.write("started")
        except OSError as exc:
            print("[UPDATE] Could not write startup health marker:", exc, flush=True)


def main():

    setup_file_logging()
    print("=" * 58, flush=True)
    print(f"  Remote Control Agent | Version {APP_VERSION}", flush=True)
    print(f"  Log file: {LOG_PATH}", flush=True)
    print("  Automatic updates: enabled (checks immediately, then every 15 minutes)", flush=True)
    print("=" * 58, flush=True)
    _signal_update_startup()
    start_auto_updater(APP_VERSION)
    register_startup()
    start_tray()
    # Manual launch opens a disposable CMD log viewer. Windows startup stays silent.
    if "--background" not in sys.argv:
        open_log_console()
    cfg = load_config()

    relay = (
        os.environ.get("RC_RELAY")
        or cfg.get("relay")
        or DEFAULT_RELAY
    ).strip()

    username = cfg.get(
        "username", ""
    ).strip().lower()

    token = cfg.get(
        "agent_token", ""
    )

    # Show the pairing window immediately on launch when this PC has no saved link.
    if not str(token).strip():
        show_qr_window("", 0, "")

    try:

        if not relay:
            relay = input(
                "Server address: "
            ).strip()

        while True:

            if not token:
                username = ""

            result = asyncio.run(
                run(
                    relay,
                    username,
                    token
                )
            )

            if result in FATAL and token:

                token = ""

                save_config({
                    "relay": relay
                })

                print(
                    "This computer was unlinked. Pairing again...", flush=True
                )
                # Reuse the waiting QR window or open it now for an expired/revoked token.
                show_qr_window("", 0, "")

                continue

            break

    except KeyboardInterrupt:
        pass

    # In packaged mode, the tray menu owns the Agent lifetime.
    if not getattr(sys, "frozen", False):
        input("\nPress Enter to close...")


if __name__ == "__main__":
    main()