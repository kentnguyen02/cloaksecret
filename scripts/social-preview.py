"""Render the GitHub social preview card for Cloak.

Builds a self-contained HTML card (real C·L·O·A·K wordmark pulled from the app's
own header SVG, gold tile icon, dashboard shot) and screenshots it with headless
Edge at 1280x640. Deterministic and local - no network, no API key.

    python scripts/social-preview.py
    -> assets/social-preview.png   (1280x640)
"""

import base64
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
ICON = ROOT / "src" / "composer" / "icon.png"
# Prefer the dedicated card capture (consumer app pinned in "Send to"); fall back to
# the README shot, whose bottom caption strip is trimmed below.
CARD_SHOT = ROOT / "assets" / "social-preview-shot.png"
DASH = ROOT / "assets" / "dashboard.png"
OUT = ROOT / "assets" / "social-preview.png"
SHOT_WIDTH = 600

EDGE = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

CARD = """<!doctype html>
<html><head><meta charset="utf-8">
<style>
  * { margin:0; padding:0; box-sizing:border-box; }
  body {
    width:1280px; height:640px; overflow:hidden; position:relative;
    background:
      radial-gradient(760px 520px at 12% 8%, rgba(226,146,110,.16), transparent 62%),
      radial-gradient(700px 480px at 96% 92%, rgba(60,110,220,.14), transparent 60%),
      linear-gradient(180deg,#0a0f1c 0%,#040917 100%);
    font-family:'Segoe UI',system-ui,sans-serif;
  }
  .frame { position:absolute; inset:0; border:2px solid #1c2436; }

  .left { position:absolute; left:84px; top:0; height:640px; width:520px; display:flex;
          flex-direction:column; justify-content:center; }

  .lockup { display:flex; align-items:center; gap:10px; }
  .tile { width:104px; height:104px; border-radius:26px; overflow:hidden; flex:none;
          box-shadow:0 14px 34px rgba(0,0,0,.55); }
  .tile img { width:100%; height:100%; object-fit:cover; display:block; }
  .word { height:60px; width:auto; display:block; margin-left:-6px;
          filter: drop-shadow(0 -1px 1px rgba(0,0,0,.85)) drop-shadow(0 1px 0 rgba(226,146,110,.38)); }
  .word .letter { fill:url(#engraveDark); }
  .word .dot { fill:url(#gold); }
  .word .ghost { fill:#d68f58; mix-blend-mode:screen; }
  .ghost-a { opacity:.55; transform:translate(-0.9px,-0.55px); }
  .ghost-b { opacity:.42; transform:translate(0.9px,0.55px); }

  .hook { margin-top:34px; font-size:41px; line-height:1.22; font-weight:600; color:#f3f6fc;
          letter-spacing:-.5px; }
  .hook em { font-style:normal; color:#f0c24b; }
  .rule { width:104px; height:4px; background:#d4af37; border-radius:2px; margin-top:26px; }
  .sub { margin-top:22px; font-size:23px; line-height:1.45; color:#94a3b8; }

  /* height is computed per capture so the frame aspect matches the image */
  .shot { position:absolute; right:62px; top:50%; transform:translateY(-50%);
          width:600px; height:__SHOT_H__px; border-radius:16px; overflow:hidden;
          border:1px solid #2c364e; box-shadow:0 30px 70px rgba(0,0,0,.7); }
  .shot img { width:100%; display:block; }
</style></head>
<body>
<div class="frame"></div>

<div class="left">
  <div class="lockup">
    <div class="tile"><img src="__ICON__" alt=""></div>
    <svg class="word" viewBox="-0.5 0 570.5 100" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id="engraveDark" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="#39455e"/><stop offset="1" stop-color="#202a3e"/>
        </linearGradient>
        <linearGradient id="gold" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stop-color="#f4d799"/><stop offset="1" stop-color="#a87d1c"/>
        </linearGradient>
        <g id="letters" fill-rule="evenodd">
          <path transform="translate(31.5 0)" d="M 0,0 H 17 V 73 A 10 10 0 0 0 27,83 H 100 V 100 H 26 A 26 26 0 0 1 0,74 Z"/>
          <path transform="translate(177.5 0)" d="M 26,0 H 74 A 26 26 0 0 1 100,26 V 74 A 26 26 0 0 1 74,100 H 26 A 26 26 0 0 1 0,74 V 26 A 26 26 0 0 1 26,0 Z M 27,17 H 73 A 10 10 0 0 1 83,27 V 73 A 10 10 0 0 1 73,83 H 27 A 10 10 0 0 1 17,73 V 27 A 10 10 0 0 1 27,17 Z"/>
          <path transform="translate(323.5 0)" d="M 26,0 H 74 A 26 26 0 0 1 100,26 V 100 H 83 V 83 A 10 10 0 0 0 73,75 H 27 A 10 10 0 0 0 17,83 V 100 H 0 V 26 A 26 26 0 0 1 26,0 Z M 27,17 H 73 A 10 10 0 0 1 83,27 V 48 A 10 10 0 0 1 73,58 H 27 A 10 10 0 0 1 17,48 V 27 A 10 10 0 0 1 27,17 Z"/>
          <path transform="translate(469.5 0)" d="M 0,0 H 17 V 10 Q 17,20 26.72,17.66 L 100,0 V 17 L 26.72,34.66 Q 17,37 17,47 V 53 Q 17,63 26.72,65.34 L 100,83 V 100 L 26.72,82.34 Q 17,80 17,90 V 100 H 0 Z"/>
        </g>
      </defs>
      <g fill-rule="evenodd">
        <path class="dot" transform="translate(0 0)" d="M 4,41.5 H 13 A 4 4 0 0 1 17,45.5 V 54.5 A 4 4 0 0 1 13,58.5 H 4 A 4 4 0 0 1 0,54.5 V 45.5 A 4 4 0 0 1 4,41.5 Z"/>
        <use href="#letters" class="letter"/>
        <path class="dot" transform="translate(146 0)" d="M 4,41.5 H 13 A 4 4 0 0 1 17,45.5 V 54.5 A 4 4 0 0 1 13,58.5 H 4 A 4 4 0 0 1 0,54.5 V 45.5 A 4 4 0 0 1 4,41.5 Z"/>
        <path class="dot" transform="translate(292 0)" d="M 4,41.5 H 13 A 4 4 0 0 1 17,45.5 V 54.5 A 4 4 0 0 1 13,58.5 H 4 A 4 4 0 0 1 0,54.5 V 45.5 A 4 4 0 0 1 4,41.5 Z"/>
        <path class="dot" transform="translate(438 0)" d="M 4,41.5 H 13 A 4 4 0 0 1 17,45.5 V 54.5 A 4 4 0 0 1 13,58.5 H 4 A 4 4 0 0 1 0,54.5 V 45.5 A 4 4 0 0 1 4,41.5 Z"/>
      </g>
      <g class="ghost ghost-a"><use href="#letters"/></g>
      <g class="ghost ghost-b"><use href="#letters"/></g>
    </svg>
  </div>

  <div class="hook">Your agent can use<br>your keys. <em>But</em> it can&rsquo;t <em>read</em> them.</div>
  <div class="rule"></div>
  <div class="sub">Local encrypted vault &middot; proxy-routed requests &middot; Windows</div>
</div>

<div class="shot"><img src="__SHOT__" alt=""></div>
</body></html>
"""


def find_edge():
    for path in EDGE:
        if pathlib.Path(path).exists():
            return path
    sys.exit("Edge not found - install Microsoft Edge or edit EDGE in this script")


def shot_size(path):
    """PNG width/height straight from the IHDR chunk - no imaging library needed."""
    blob = path.read_bytes()
    if blob[:8] != b"\x89PNG\r\n\x1a\n":
        sys.exit(f"not a PNG: {path}")
    width = int.from_bytes(blob[16:20], "big")
    height = int.from_bytes(blob[20:24], "big")
    return width, height


def main():
    shot_path = CARD_SHOT if CARD_SHOT.exists() else DASH
    for src in (ICON, shot_path):
        if not src.exists():
            sys.exit(f"missing source image: {src}")

    width, height = shot_size(shot_path)
    # dashboard.png carries a caption strip at the bottom; the card capture does not.
    visible = height - 38 if shot_path == DASH else height
    frame_h = round(SHOT_WIDTH * visible / width)

    icon = base64.b64encode(ICON.read_bytes()).decode()
    shot = base64.b64encode(shot_path.read_bytes()).decode()
    html = CARD.replace("__ICON__", "data:image/png;base64," + icon) \
               .replace("__SHOT__", "data:image/png;base64," + shot) \
               .replace("__SHOT_H__", str(frame_h))

    with tempfile.TemporaryDirectory() as tmp:
        page = pathlib.Path(tmp) / "card.html"
        page.write_text(html, encoding="utf-8")
        out = OUT
        subprocess.run([
            find_edge(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
            "--force-device-scale-factor=1", "--window-size=1280,640",
            f"--screenshot={out}", page.as_uri(),
        ], check=True, timeout=180)

    print(f"wrote {OUT.relative_to(ROOT)}  {OUT.stat().st_size // 1024} KB  1280x640")


if __name__ == "__main__":
    main()
