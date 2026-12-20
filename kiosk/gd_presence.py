#!/usr/bin/python3 -I
"""Golden Dome kiosk: is someone looking at the iMac screen?

Frames are checked in memory and discarded: nothing is saved, logged or sent, and nobody is recognised.
The only output is /run/gd-presence/state, e.g. {"t": 1234.5, "looking": true} (t = seconds since boot).
Runs as the locked-down user gdcam with no network. If anything fails it exits, the file goes stale,
and gd_screen.py leaves the screen on.

--probe [seconds]  prints numbers for tuning (score, face width, turn, tilt). Never pictures.
"""
import glob
import json
import os
import sys
import time

MODEL = os.environ.get('GD_MODEL', '/opt/gd-presence/face_detection_yunet_2026may.onnx')
STATE = os.environ.get('GD_STATE', '/run/gd-presence/state')
CHECK_S = float(os.environ.get('GD_CHECK_S', '0.33'))
MIN_SCORE = float(os.environ.get('GD_MIN_SCORE', '0.75'))
MIN_FACE = float(os.environ.get('GD_MIN_FACE', '28'))      # face width in pixels of a 640-wide frame
MAX_TURN = float(os.environ.get('GD_MAX_TURN', '0.35'))    # nose offset from mid-eyes, in eye distances
W, H = 640, 480


def pose(f):
    """(turn, tilt) from YuNet's landmarks: eyes 4-7, nose 8-9, mouth corners 10-13.
    turn: 0 = facing the camera, about 0.5 or more = side-on. tilt: nose position from eyes (0) to mouth (1)."""
    ex, ey = (f[4] + f[6]) / 2, (f[5] + f[7]) / 2
    dx, dy = f[6] - f[4], f[7] - f[5]
    dist = (dx * dx + dy * dy) ** 0.5
    if dist < 1:
        return 9.0, 9.0
    ux, uy = dx / dist, dy / dist                # along the eyes, so a tilted head still works
    nx, ny = f[8] - ex, f[9] - ey
    mx, my = (f[10] + f[12]) / 2 - ex, (f[11] + f[13]) / 2 - ey
    down_mouth = -mx * uy + my * ux
    if abs(down_mouth) < 1:
        return 9.0, 9.0
    return abs(nx * ux + ny * uy) / dist, (-nx * uy + ny * ux) / down_mouth


def is_looking(f):
    if f[14] < MIN_SCORE or f[2] < MIN_FACE:
        return False
    turn, tilt = pose(f)
    return turn <= MAX_TURN and 0.15 <= tilt <= 0.9


def write_state(looking):
    tmp = STATE + '.tmp'
    with open(tmp, 'w') as f:
        json.dump({'t': round(time.monotonic(), 2), 'looking': bool(looking)}, f)
    os.replace(tmp, STATE)


def main():
    sys.path.insert(0, '/opt/gd-presence/lib')
    import cv2
    cv2.setNumThreads(1)
    probe = '--probe' in sys.argv
    stop_at = time.monotonic() + float(sys.argv[2]) if probe and len(sys.argv) > 2 else None
    devices = sorted(glob.glob('/dev/v4l/by-id/*FaceTime*index0')) or ['/dev/video0']
    cap = cv2.VideoCapture(devices[0], cv2.CAP_V4L2)
    cap.set(cv2.CAP_PROP_FRAME_WIDTH, W)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, H)
    cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
    if not cap.isOpened():
        sys.exit('camera could not be opened')
    det = cv2.FaceDetectorYN.create(MODEL, '', (W, H), 0.6, 0.3, 50)
    size, due, recent, first = None, 0.0, [], True
    while stop_at is None or time.monotonic() < stop_at:
        if not cap.grab():
            sys.exit('camera stopped sending frames')
        now = time.monotonic()
        if now < due:
            continue
        due = now + CHECK_S
        ok, frame = cap.retrieve()
        if not ok:
            sys.exit('camera frame could not be read')
        if size != (frame.shape[1], frame.shape[0]):
            size = (frame.shape[1], frame.shape[0])
            det.setInputSize(size)
        t0 = time.monotonic()
        faces = det.detect(frame)[1]
        ms = (time.monotonic() - t0) * 1000
        faces = [] if faces is None else [[float(v) for v in f] for f in faces]
        light = float(frame.mean()) if probe or first else 0
        del frame
        if first:
            print(f'camera running at {size[0]}x{size[1]}', flush=True)
            first = False
        recent = (recent + [any(is_looking(f) for f in faces)])[-3:]
        looking = sum(recent) >= 2               # two of the last three checks, about half a second
        if probe:
            info = [dict(score=round(f[14], 2), width=round(f[2]), turn=round(pose(f)[0], 2),
                         tilt=round(pose(f)[1], 2), ok=is_looking(f)) for f in faces]
            print(json.dumps({'looking': looking, 'ms': round(ms), 'light': round(light), 'faces': info}), flush=True)
        else:
            write_state(looking)


if __name__ == '__main__':
    main()
