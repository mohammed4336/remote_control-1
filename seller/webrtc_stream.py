# -*- coding: utf-8 -*-
"""Low-latency WebRTC desktop video track for the Windows agent.

Output is normalized to 1920x1080 and reports measured frame cadence.
DXcam is preferred for Windows desktop capture. Pillow ImageGrab is retained
as a compatibility fallback. Frames are sent as a real-time video track rather
than JPEG/Base64 messages through the relay.
"""
import asyncio
import ctypes
from ctypes import wintypes
import logging
import time
from fractions import Fraction

import numpy as np
from aiortc import RTCPeerConnection, RTCConfiguration, RTCIceServer, RTCSessionDescription, VideoStreamTrack, RTCRtpSender
import os
from av import VideoFrame

log = logging.getLogger("remote-control.webrtc")


def _enable_low_latency_h264():
    """Prefer NVIDIA NVENC hardware H.264; fall back to zero-latency libx264."""
    try:
        from aiortc.codecs import h264 as h264_codec
        h264_codec.MAX_FRAME_RATE = 60

        def encode_frame(self, frame, *, force_keyframe, target_bitrate):
            if self.codec and (
                frame.width != self.codec.width
                or frame.height != self.codec.height
                or abs(target_bitrate - self.codec.bit_rate) / max(1, self.codec.bit_rate) > 0.1
            ):
                self.reset()

            av = __import__("av")
            frame.pict_type = (
                av.video.frame.PictureType.I
                if force_keyframe
                else av.video.frame.PictureType.NONE
            )

            if self.codec is None:
                from fractions import Fraction

                common = {
                    "width": frame.width,
                    "height": frame.height,
                    "bit_rate": target_bitrate,
                    "pix_fmt": "yuv420p",
                    "framerate": Fraction(60, 1),
                    "time_base": Fraction(1, 60),
                    "gop_size": 120,
                    "profile": "Baseline",
                }
                candidates = (
                    (
                        "h264_nvenc",
                        {
                            "preset": "p1",
                            "tune": "ull",
                            "rc": "cbr",
                            "zerolatency": "1",
                            "delay": "0",
                            "bf": "0",
                            "rc-lookahead": "0",
                            "spatial_aq": "0",
                            "temporal_aq": "0",
                            "gpu": "0",
                        },
                    ),
                    (
                        "libx264",
                        {
                            "preset": "ultrafast",
                            "tune": "zerolatency",
                            "profile": "baseline",
                            "level": "40",
                            "x264-params": "bframes=0:rc-lookahead=0:sync-lookahead=0:scenecut=0:keyint=120:min-keyint=60",
                        },
                    ),
                )
                last_error = None
                for codec_name, options in candidates:
                    try:
                        codec = av.CodecContext.create(codec_name, "w")
                        codec.width = common["width"]
                        codec.height = common["height"]
                        codec.bit_rate = common["bit_rate"]
                        codec.pix_fmt = common["pix_fmt"]
                        codec.framerate = common["framerate"]
                        codec.time_base = common["time_base"]
                        codec.gop_size = common["gop_size"]
                        codec.profile = common["profile"]
                        codec.options = options
                        codec.open()
                        self.codec = codec
                        self._remote_encoder_name = codec_name
                        log.info(
                            "Active H.264 encoder: %s (%dx%d, 60 FPS target, low latency)",
                            codec_name, frame.width, frame.height,
                        )
                        break
                    except Exception as exc:
                        last_error = exc
                        log.warning("H.264 encoder %s unavailable: %s", codec_name, exc)
                if self.codec is None:
                    raise RuntimeError(f"No usable H.264 encoder: {last_error}")

            encode_started = time.perf_counter()
            encoded = b"".join(bytes(packet) for packet in self.codec.encode(frame))
            encode_elapsed = time.perf_counter() - encode_started
            if not hasattr(self, "_remote_encode_window_start"):
                self._remote_encode_window_start = encode_started
                self._remote_encode_window_frames = 0
                self._remote_encode_window_ms = 0.0
            self._remote_encode_window_frames += 1
            self._remote_encode_window_ms += encode_elapsed * 1000
            window_elapsed = encode_started - self._remote_encode_window_start
            if window_elapsed >= 5.0:
                measured = self._remote_encode_window_frames / max(0.001, window_elapsed)
                average_ms = self._remote_encode_window_ms / max(1, self._remote_encode_window_frames)
                log.info(
                    "Encoder performance: %s %.1f FPS, average encode %.1f ms",
                    getattr(self, "_remote_encoder_name", "unknown"),
                    measured, average_ms,
                )
                self._remote_encode_window_start = encode_started
                self._remote_encode_window_frames = 0
                self._remote_encode_window_ms = 0.0
            if encoded:
                yield from self._split_bitstream(encoded)

        h264_codec.H264Encoder._encode_frame = encode_frame
        h264_codec.clamp_bitrate = lambda bitrate: max(2_000_000, min(int(bitrate or 8_000_000), 16_000_000))
        log.info("H.264 encoder policy loaded: NVIDIA NVENC first, libx264 fallback, 60 FPS")
        return True
    except Exception:
        log.exception("Could not enable optimized H.264 encoder; using aiortc defaults")
        return False


_H264_OPTIMIZED = _enable_low_latency_h264()

# Import DXcam before legacy desktop-control/audio libraries initialize COM.
try:
    import dxcam as _dxcam
except Exception as _dxcam_import_error:
    _dxcam = None
    log.warning("DXcam import unavailable; ImageGrab fallback will be used: %s", _dxcam_import_error)


class DesktopVideoTrack(VideoStreamTrack):
    def __init__(self, monitor_index=0, fps=60, width=1920, monitor_rect=None):
        super().__init__()
        self.monitor_index = max(0, int(monitor_index))
        self.fps = max(5, min(60, int(fps)))
        self.width = max(640, min(1920, int(width)))
        self.monitor_rect = monitor_rect
        self.camera = None
        self._dxcam = False
        self._last_capture = 0.0
        self._video_pts = 0
        self._video_started = None
        self._frame_index = 0
        self._fps_window_started = 0.0
        self._fps_window_frames = 0
        self._capture_window_started = 0.0
        self._capture_window_frames = 0
        self._capture_window_ms = 0.0

    def _start_camera(self):
        try:
            if _dxcam is None:
                raise RuntimeError("DXcam is not available")
            self.camera = _dxcam.create(
                output_idx=self.monitor_index,
                output_color="RGB",
                processor_backend="numpy",
            )
            self.camera.start(target_fps=self.fps, video_mode=True)
            self._dxcam = True
            log.info("DXcam capture started: monitor=%s fps=%s", self.monitor_index, self.fps)
        except Exception as exc:
            self.camera = None
            self._dxcam = False
            log.warning("DXcam unavailable; using ImageGrab fallback: %s", exc)

    def _capture(self):
        if self.camera is None and self._last_capture == 0.0:
            self._start_camera()

        frame = None
        if self.camera is not None:
            try:
                frame = self.camera.get_latest_frame()
            except Exception as exc:
                log.warning("DXcam frame failed, switching to ImageGrab: %s", exc)
                camera = self.camera
                try:
                    camera.stop()
                except Exception:
                    pass
                self.camera = None
                self._dxcam = False
                del camera

        if frame is None:
            from PIL import ImageGrab
            if self.monitor_rect:
                left, top, right, bottom = self.monitor_rect
                image = ImageGrab.grab(bbox=(left, top, right, bottom), all_screens=True)
            else:
                image = ImageGrab.grab(all_screens=True)
            image = image.convert("RGB")
            frame = np.asarray(image, dtype=np.uint8)
        else:
            frame = np.asarray(frame)
            if frame.ndim == 3 and frame.shape[2] == 4:
                frame = frame[:, :, :3]
        # Resize only once. The old path downscaled wide monitors here and
        # then resized/letterboxed again in _fit_1080p, wasting CPU every frame.
        # Always deliver a 1920x1080 frame while preserving the source aspect. 
        fit_started = time.perf_counter()
        frame = self._fit_1080p(frame)
        capture_elapsed = time.perf_counter() - fit_started
        self._last_capture = time.monotonic()

        # Separate capture/resize timing from encoder timing so the real
        # bottleneck is visible in the Agent log instead of guessing at FPS.
        if not self._capture_window_started:
            self._capture_window_started = time.monotonic()
        self._capture_window_frames += 1
        self._capture_window_ms += capture_elapsed * 1000
        window_elapsed = time.monotonic() - self._capture_window_started
        if window_elapsed >= 5.0:
            log.info(
                "Capture performance: %s %.1f FPS, frame processing %.1f ms average",
                "DXcam" if self._dxcam else "ImageGrab",
                self._capture_window_frames / max(0.001, window_elapsed),
                self._capture_window_ms / max(1, self._capture_window_frames),
            )
            self._capture_window_started = time.monotonic()
            self._capture_window_frames = 0
            self._capture_window_ms = 0.0
        return np.ascontiguousarray(frame, dtype=np.uint8)

    @staticmethod
    def _fit_1080p(frame):
        frame = np.asarray(frame, dtype=np.uint8)
        source_h, source_w = frame.shape[:2]
        if source_w == 1920 and source_h == 1080 and frame.flags.c_contiguous:
            return frame
        scale = min(1920 / max(1, source_w), 1080 / max(1, source_h))
        target_w = max(1, min(1920, int(round(source_w * scale))))
        target_h = max(1, min(1080, int(round(source_h * scale))))
        from PIL import Image
        resized = np.asarray(
            Image.fromarray(frame).resize(
                (target_w, target_h), Image.Resampling.BILINEAR
            ),
            dtype=np.uint8,
        )
        output = np.zeros((1080, 1920, 3), dtype=np.uint8)
        left = (1920 - target_w) // 2
        top = (1080 - target_h) // 2
        output[top:top + target_h, left:left + target_w] = resized
        return output

    def _draw_cursor(self, frame):
        """Overlay a high-contrast cursor, even when monitor bounds are unavailable."""
        try:
            point = wintypes.POINT()
            if not ctypes.windll.user32.GetCursorPos(ctypes.byref(point)):
                return frame

            if self.monitor_rect:
                left, top, right, bottom = self.monitor_rect
            else:
                # Use the full virtual desktop as a safe fallback instead of
                # silently omitting the cursor when monitor enumeration fails.
                user32 = ctypes.windll.user32
                left = user32.GetSystemMetrics(76)  # SM_XVIRTUALSCREEN
                top = user32.GetSystemMetrics(77)   # SM_YVIRTUALSCREEN
                right = left + user32.GetSystemMetrics(78)
                bottom = top + user32.GetSystemMetrics(79)

            source_w = max(1, right - left)
            source_h = max(1, bottom - top)
            cursor_x = point.x - left
            cursor_y = point.y - top
            if not (0 <= cursor_x < source_w and 0 <= cursor_y < source_h):
                return frame

            scale = min(frame.shape[1] / source_w, frame.shape[0] / source_h)
            offset_x = (frame.shape[1] - source_w * scale) / 2
            offset_y = (frame.shape[0] - source_h * scale) / 2
            x = int(cursor_x * scale + offset_x)
            y = int(cursor_y * scale + offset_y)

            # Draw only a tiny cropped region to avoid copying the full 1080p frame.
            points = [
                (x, y), (x, y + 17), (x + 4, y + 13),
                (x + 8, y + 21), (x + 11, y + 19),
                (x + 7, y + 12), (x + 14, y + 12)
            ]
            x0 = max(0, min(p[0] for p in points))
            y0 = max(0, min(p[1] for p in points))
            x1 = min(frame.shape[1] - 1, max(p[0] for p in points))
            y1 = min(frame.shape[0] - 1, max(p[1] for p in points))
            if x0 > x1 or y0 > y1:
                return frame

            from PIL import Image, ImageDraw
            crop = Image.fromarray(frame[y0:y1 + 1, x0:x1 + 1])
            local_points = [(px - x0, py - y0) for px, py in points]
            ImageDraw.Draw(crop).polygon(
                local_points, fill=(255, 255, 255), outline=(0, 0, 0), width=1
            )
            frame[y0:y1 + 1, x0:x1 + 1] = np.asarray(crop, dtype=np.uint8)
            return frame
        except Exception as exc:
            log.debug("Cursor overlay skipped: %s", exc)
            return frame

    async def recv(self):
        # Pace frames at the requested rate, but timestamp them from real
        # elapsed wall time so slow capture/encoding cannot create fake 60 FPS.
        if self._video_started is None:
            self._video_started = time.monotonic()
            self._fps_window_started = self._video_started
        else:
            self._frame_index += 1
            deadline = self._video_started + (self._frame_index / self.fps)
            delay = deadline - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)

        frame = await asyncio.to_thread(self._capture)
        frame = self._draw_cursor(frame)
        now = time.monotonic()
        self._video_pts = max(
            self._video_pts + 1,
            int((now - self._video_started) * 90000),
        )
        self._fps_window_frames += 1
        elapsed = now - self._fps_window_started
        if elapsed >= 5.0:
            actual_fps = self._fps_window_frames / elapsed
            log.info(
                "Actual video output: %.1f FPS, %dx%d, capture=%s",
                actual_fps, frame.shape[1], frame.shape[0],
                "DXcam" if self._dxcam else "ImageGrab",
            )
            self._fps_window_started = now
            self._fps_window_frames = 0

        video = VideoFrame.from_ndarray(np.ascontiguousarray(frame), format="rgb24")
        video.pts = self._video_pts
        video.time_base = Fraction(1, 90000)
        return video

    def stop(self):
        camera = self.camera
        self.camera = None
        self._dxcam = False
        if camera is not None:
            try:
                camera.stop()
            except Exception as exc:
                log.debug("DXcam stop cleanup: %s", exc)
            del camera
        super().stop()


async def answer_offer(sdp, sdp_type, monitor_index=0, fps=60, width=1920, monitor_rect=None, ice_servers=None):
    """Create an aiortc peer and return (peer, track, answer SDP)."""
    configured = []
    for item in (ice_servers or []):
        if not isinstance(item, dict) or not item.get("urls"):
            continue
        kwargs = {"urls": item["urls"]}
        if item.get("username"):
            kwargs["username"] = item["username"]
        if item.get("credential"):
            kwargs["credential"] = item["credential"]
        configured.append(RTCIceServer(**kwargs))
    if not configured:
        configured = [RTCIceServer(urls=["stun:stun.l.google.com:19302"])]

    pc = RTCPeerConnection(RTCConfiguration(iceServers=configured))
    track = DesktopVideoTrack(
        monitor_index=monitor_index,
        fps=fps,
        width=width,
        monitor_rect=monitor_rect,
    )
    # Create the DXGI capture device on the agent's main thread; DXcam owns
    # its capture thread and exposes only the newest frame to the encoder.
    track._start_camera()
    pc.addTrack(track)
    try:
        transceiver = next(t for t in pc.getTransceivers() if t.kind == "video")
        codecs = RTCRtpSender.getCapabilities("video").codecs
        h264 = [codec for codec in codecs if codec.mimeType.lower() == "video/h264"]
        vp8 = [codec for codec in codecs if codec.mimeType.lower() == "video/vp8"]
        rtx = [codec for codec in codecs if codec.mimeType.lower() == "video/rtx"]
        if h264:
            transceiver.setCodecPreferences(h264 + vp8 + rtx)
            log.info("Video codec preference: H.264 first, VP8 fallback")
    except Exception:
        log.exception("Could not set video codec preference; browser negotiation defaults will be used")
    await pc.setRemoteDescription(RTCSessionDescription(sdp=sdp, type=sdp_type))
    answer = await pc.createAnswer()
    await pc.setLocalDescription(answer)
    # aiortc gathers ICE candidates as part of setLocalDescription.
    local = pc.localDescription
    return pc, track, {"type": local.type, "sdp": local.sdp}


async def close_peer(pc, track=None):
    if track is not None:
        try:
            track.stop()
        except Exception:
            pass
    if pc is not None:
        try:
            await pc.close()
        except Exception:
            pass
