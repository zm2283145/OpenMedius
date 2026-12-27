#!/usr/bin/env python3
import sys, os, io, re, json, base64, hashlib, datetime, urllib.request, urllib.parse
from PIL import Image, ImageDraw, ImageFont, ImageFilter, ImageEnhance

SCALE = 2
CARD_W = 660

DEFAULT_FIELD_ORDER = [
    ("status", "Status"),
    ("server_region", "Server Region"),
    ("max_agents", "Max Agents"),
    ("par_time", "Team Par Time"),
    ("filter", "Join Filter"),
    ("runtime", "Session Duration"),
    ("agency_cell", "Agency Cell"),
    ("roster", "Players"),
    ("mission", "Mission"),
    ("mission_location", "Location"),
    ("game_region", "Game Region"),
    ("agents_count", "Active Agents"),
    ("host", "Host"),
    ("players_only", "Players"),
    ("room_name", "Room Name"),
    ("world_id", "World ID"),
    ("password", "Password"),
    ("cheats", "Cheats"),
    ("mod_policy", "Mod Policy"),
    ("end_reason", "Match Result"),
    ("host_kd", "Host K/D"),
    ("host_accuracy", "Host Accuracy"),
    ("host_combat", "Host Combat Breakdown"),
    ("host_missions", "Host Missions Completed"),
    ("match_deltas", "Match Stat Changes"),
]

EMOJI_TWEMOJI = {
    "\U0001f7e2": ("1f7e2", (120, 177, 89)),   # 🟢 #78b159
    "\U0001f7e0": ("1f7e0", (244, 144, 12)),   # 🟠 #f4900c
    "\U0001f7e1": ("1f7e1", (253, 203, 88)),   # 🟡 #fdcb58
    "\U0001f535": ("1f535", (85, 172, 238)),   # 🔵 #55acee
    "\U0001f534": ("1f534", (221, 46, 68)),    # 🔴 #dd2e44
    "\U0001f465": ("1f465", (88, 101, 242)),   # 👥
    "\U0001f6ab": ("1f6ab", (231, 76, 60)),    # 🚫
    "\U0001f3ae": ("1f3ae", (155, 89, 182)),   # 🎮
    "\U0001f3c1": ("1f3c1", (236, 240, 241)),  # 🏁
    "\u2205":     ("empty_set", (255, 255, 255)),  # ∅ Empty Set
}

FULL_BLUE_ICON_B64 = (
    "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"
)

CACHE_DIR = "/var/lib/omega_server" if os.path.isdir("/var/lib/omega_server") else os.path.dirname(os.path.abspath(__file__))

def load_font(bold=False, size_px=26):
    candidates = (
        [
            "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "C:\\Windows\\Fonts\\seguisb.ttf",
            "C:\\Windows\\Fonts\\arialbd.ttf",
        ]
        if bold
        else [
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "C:\\Windows\\Fonts\\segoeui.ttf",
            "C:\\Windows\\Fonts\\arial.ttf",
        ]
    )
    for p in candidates:
        if os.path.isfile(p):
            try:
                return ImageFont.truetype(p, size_px)
            except Exception:
                pass
    return ImageFont.load_default()

def parse_card_spec(spec_text):
    cfg = {
        "thumbnail_mode": "right_bottom",
        "show_top_logo": True,
        "grid_lock": True,
        "render_card_image": False,
        "cover_w": 136,
        "cover_h": 192,
        "logo_w": 104,
        "logo_h": 50,
        "free_layout": "",
        "logo_url": "",
        "image_us": "",
        "image_pal": "",
        "image_jp": "",
        "fields": [],
        "plat_icons": {},
        "plat_imgs": {},
    }
    for item in spec_text.split(";"):
        item = item.strip()
        if not item or "=" not in item:
            continue
        k, v = item.split("=", 1)
        if k in ("grid_lock", "render_card_image", "show_top_logo"):
            cfg[k] = (v == "1")
        elif k in ("cover_w", "cover_h", "logo_w", "logo_h"):
            try:
                cfg[k] = int(v)
            except Exception:
                pass
        elif k == "field":
            parts = v.split(":", 3)
            if len(parts) == 4:
                fid = urllib.parse.unquote(parts[0])
                en = (parts[1] == "1")
                inl = (parts[2] == "1")
                lbl = urllib.parse.unquote(parts[3])
                cfg["fields"].append({"id": fid, "enabled": en, "inline": inl, "label": lbl})
        elif k == "plat":
            parts = v.split(":", 3)
            if len(parts) == 4:
                pid = urllib.parse.unquote(parts[0])
                pico = urllib.parse.unquote(parts[2])
                pimg = urllib.parse.unquote(parts[3])
                if pico:
                    cfg["plat_icons"][pid] = pico
                if pimg:
                    cfg["plat_imgs"][pid] = pimg
        elif k.startswith("icon_img_"):
            pid = k[len("icon_img_"):]
            cfg["plat_imgs"][pid] = urllib.parse.unquote(v)
        elif k.startswith("icon_"):
            pid = k[len("icon_"):]
            cfg["plat_icons"][pid] = urllib.parse.unquote(v)
        else:
            cfg[k] = urllib.parse.unquote(v)
    return cfg

def parse_free_map(raw):
    out = {}
    for part in (raw or "").split("|"):
        if not part:
            continue
        seg = part.split(":")
        if len(seg) >= 3:
            try:
                fid = seg[0]
                x = int(float(seg[1]))
                y = int(float(seg[2]))
                w = int(float(seg[3])) if len(seg) >= 4 and seg[3] else 0
                out[fid] = {"x": x, "y": y, "w": w}
            except Exception:
                pass
    return out

def decode_data_uri(uri):
    if not uri or not uri.startswith("data:image/"):
        return None
    pos = uri.find(",")
    if pos < 0:
        return None
    try:
        raw = base64.b64decode(uri[pos + 1 :])
        return Image.open(io.BytesIO(raw)).convert("RGBA")
    except Exception:
        return None

def fetch_cached_image(url, cache_name):
    cache_path = os.path.join(CACHE_DIR, cache_name)
    if os.path.isfile(cache_path):
        try:
            return Image.open(cache_path).convert("RGBA")
        except Exception:
            pass
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            raw = resp.read()
        im = Image.open(io.BytesIO(raw)).convert("RGBA")
        try:
            im.save(cache_path, "PNG")
        except Exception:
            pass
        return im
    except Exception:
        return None

def get_twemoji_icon(ch, size_px):
    if ch == "\U0001f6ab":
        try:
            im = Image.open(io.BytesIO(base64.b64decode(FULL_BLUE_ICON_B64))).convert("RGBA")
            bbox = im.getbbox()
            if bbox:
                im = im.crop(bbox)
            draw_sz = max(size_px, int(round(size_px * 1.12)))
            return im.resize((draw_sz, draw_sz), Image.LANCZOS)
        except Exception:
            pass
    if ch == "\u2205":
        ss = 4
        s = max(16, size_px * ss)
        im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        pad = int(round(s * 0.14))
        lw = max(ss, int(round(s * 0.11)))
        d.ellipse((pad, pad, s - pad - 1, s - pad - 1), outline=(255, 255, 255, 255), width=lw)
        sp = int(round(s * 0.22))
        d.line((s - sp - 1, sp, sp, s - sp - 1), fill=(255, 255, 255, 255), width=lw)
        return im.resize((size_px, size_px), Image.LANCZOS)
    info = EMOJI_TWEMOJI.get(ch)
    if not info:
        return None
    code, fallback_rgb = info
    url = f"https://cdn.jsdelivr.net/gh/twitter/twemoji@14.0.2/assets/72x72/{code}.png"
    im = fetch_cached_image(url, f"twemoji_{code}.png")
    if im is not None:
        return im.resize((size_px, size_px), Image.LANCZOS)
    # Crisp vector fallback
    im = Image.new("RGBA", (size_px, size_px), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.ellipse((2, 2, size_px - 3, size_px - 3), fill=fallback_rgb + (255,))
    return im

def load_logo_image(cfg):
    im = decode_data_uri(cfg.get("logo_url", ""))
    if im is not None:
        return im
    for p in [
        os.path.join(CACHE_DIR, "sfos_logo.png"),
        os.path.join(CACHE_DIR, "sfos_logo_hi.png"),
        os.path.join(CACHE_DIR, "sfos_logo_small.png"),
    ]:
        if os.path.isfile(p):
            try:
                return Image.open(p).convert("RGBA")
            except Exception:
                pass
    return None

def cover_region(embed):
    # The server selects the attachment by game ID even when the title is customized or hidden.
    url = (embed.get("image") or {}).get("url", "")
    for reg in ("us", "pal", "jp"):
        if url == f"attachment://right_{reg}.png":
            return reg
    title = embed.get("title", "")
    if "(PAL)" in title:
        return "pal"
    if "(NTSC-J)" in title or "Omega Virus" in title:
        return "jp"
    return "us"

def load_cover_image(cfg, reg):
    uri = cfg.get(f"image_{reg}", "")
    im = decode_data_uri(uri)
    if im is not None:
        return im
    local_cov = os.path.join(CACHE_DIR, f"sfos_cover_{reg}.png")
    if cfg.get("game_id", "sfos") == "sfos" and os.path.isfile(local_cov):
        try:
            return Image.open(local_cov).convert("RGBA")
        except Exception:
            pass
    # Also check right_<reg>.png and crop the right-aligned cover (x = 345..600)
    local_right = os.path.join(CACHE_DIR, f"sfos_right_{reg}.png")
    if cfg.get("game_id", "sfos") == "sfos" and os.path.isfile(local_right):
        try:
            rimg = Image.open(local_right).convert("RGBA")
            if rimg.size == (600, 360):
                return rimg.crop((345, 0, 600, 360))
        except Exception:
            pass
    if uri.startswith("http"):
        h = hashlib.sha1(uri.encode("utf-8")).hexdigest()[:12]
        im = fetch_cached_image(uri, f"cover_{reg}_{h}.png")
        if im is not None:
            return im
    return None

def round_corners(im, radius):
    mask = Image.new("L", im.size, 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle((0, 0, im.size[0] - 1, im.size[1] - 1), radius=radius, fill=255)
    out = im.copy()
    out.putalpha(mask)
    return out

def tokenize_line(line, cfg):
    # Replace configured platform text tags that have uploaded icon_img with <:plat_img:pid>
    for pid, pimg in cfg.get("plat_imgs", {}).items():
        tag = cfg.get("plat_icons", {}).get(pid, "")
        if pimg and tag and tag in line and not tag.startswith("<"):
            line = line.replace(tag, f"<:plat_img:{pid}>")
    # Split out custom emojis <:name:id>, <a:name:id>, <:plat_img:pid>, Twemoji chars, and **bold**
    pattern = re.compile(
        r"(<:plat_img:[a-zA-Z0-9_-]+>|<a?:[a-zA-Z0-9_]+:\d{15,22}>|[\U0001f7e2\U0001f7e0\U0001f7e1\U0001f535\U0001f534\U0001f465\U0001f6ab\U0001f3ae\U0001f3c1\u2205]|\*\*[^*]+\*\*)"
    )
    tokens = []
    pos = 0
    for m in pattern.finditer(line):
        if m.start() > pos:
            tokens.append(("text", line[pos : m.start()]))
        tok = m.group(0)
        if tok.startswith("<:plat_img:"):
            pid = tok[len("<:plat_img:") : -1]
            tokens.append(("plat_img", pid))
        elif tok.startswith("<"):
            eid = tok.rsplit(":", 1)[-1][:-1]
            tokens.append(("discord_emoji", eid))
        elif tok in EMOJI_TWEMOJI:
            tokens.append(("twemoji", tok))
        elif tok.startswith("**") and tok.endswith("**"):
            tokens.append(("bold", tok[2:-2]))
        pos = m.end()
    if pos < len(line):
        tokens.append(("text", line[pos:]))
    return tokens

def inline_icon(kind, val, size, cfg):
    # Measure and paint the same cropped image, even if the CDN is unavailable on a later pass.
    cache = cfg.setdefault("_inline_icons", {})
    key = (kind, val, size)
    if key not in cache:
        if kind == "discord_emoji":
            icon = fetch_cached_image(f"https://cdn.discordapp.com/emojis/{val}.png", f"emoji_{val}.png")
            platform = any(val in tag for tag in cfg["plat_icons"].values())
        else:
            icon = decode_data_uri(cfg["plat_imgs"].get(val, ""))
            platform = True
        if icon is not None:
            if platform and cfg.get("game_id", "sfos") == "sfos":
                # Discord pads wide wordmarks such as PS2 to a square.
                icon = icon.crop(icon.getbbox())
                scale = min(48 * SCALE / icon.width, 24 * SCALE / icon.height)
                dims = (max(1, round(icon.width * scale)), max(1, round(icon.height * scale)))
            else:
                dims = (size, size)
            icon = icon.resize(dims, Image.LANCZOS)
        cache[key] = icon
    return cache[key]

def draw_rich_text(canvas, draw, x, y, max_w, text, font_reg, font_bold, color, line_h, cfg, dry_run=False):
    cur_y = y
    for raw_line in (text or "").split("\n"):
        tokens = tokenize_line(raw_line, cfg)
        cx = x
        ico_sz = int(round(line_h * 0.82))
        prev_was_icon = False
        for kind, val in tokens:
            if kind in ("twemoji", "discord_emoji", "plat_img"):
                ico = None if kind == "twemoji" else inline_icon(kind, val, ico_sz, cfg)
                icon_w = ico.width if ico is not None else ico_sz
                if cx + icon_w > x + max_w and cx > x:
                    cx = x
                    cur_y += line_h
                if not dry_run:
                    if kind == "twemoji":
                        ico = get_twemoji_icon(val, ico_sz)
                    if ico is not None:
                        iy = cur_y + max(0, (line_h - ico.height) // 2)
                        canvas.alpha_composite(ico, (int(cx), int(iy)))
                cx += icon_w + int(4 * SCALE)
                prev_was_icon = True
            else:
                if prev_was_icon and val.startswith(" "):
                    val = val[1:]
                prev_was_icon = False
                if not val:
                    continue
                fnt = font_bold if kind == "bold" else font_reg
                full_bbox = draw.textbbox((0, 0), val, font=fnt)
                full_w = full_bbox[2] - full_bbox[0]
                if cx + full_w <= x + max_w:
                    if not dry_run:
                        draw.text((cx, cur_y), val, font=fnt, fill=color)
                    cx += full_w
                else:
                    words = val.split(" ")
                    for wi, w in enumerate(words):
                        piece = (" " + w) if wi > 0 else (w if not val.startswith(" ") else " " + w)
                        bbox = draw.textbbox((0, 0), piece, font=fnt)
                        pw = bbox[2] - bbox[0]
                        if cx + pw > x + max_w and cx > x:
                            cx = x
                            cur_y += line_h
                            piece = piece.lstrip(" ")
                            bbox = draw.textbbox((0, 0), piece, font=fnt)
                            pw = bbox[2] - bbox[0]
                        if not dry_run and piece:
                            draw.text((cx, cur_y), piece, font=fnt, fill=color)
                        cx += pw
        cur_y += line_h
    return cur_y - y

def sfos_agent_line(line, cfg):
    # Normalize both legacy ("Cobra: **Leyo** - T4 | <:pcsx2:...>") and new ("**Cobra:** Leyo <:pcsx2:...>") lines.
    if line.startswith("**"):
        return line.replace(" | ", " ")
    prefix, marker, details = line.partition("**")
    if not marker:
        return line.replace(" | ", " ")
    prefix = re.sub(r"^((?:Cobra|Python|Viper|Dragon)(?: \([^)]*\))?):? ", r"**\1:** ", prefix)
    if prefix.startswith("Host: "):
        prefix = "**Host:** " + prefix[len("Host: "):]
    name_part, _, rest = details.partition("**")
    icons = [tag.strip() for tag in cfg["plat_icons"].values() if tag.strip()]
    emoji = re.search(r"<a?:[a-zA-Z0-9_]+:\d{15,22}> $", prefix)
    if emoji:
        icons.append(emoji.group().strip())
    for icon in sorted(icons, key=len, reverse=True):
        if prefix.endswith(icon + " "):
            return prefix[:-len(icon) - 1] + name_part + rest.replace(" | ", " ") + " " + icon
    return prefix + name_part + rest.replace(" | ", " ")

def assign_field_ids(embed_fields, cfg):
    # Match embed_fields in order against cfg["fields"] or DEFAULT_FIELD_ORDER
    spec_fields = cfg.get("fields") or [{"id": k, "label": v, "enabled": True, "inline": True} for k, v in DEFAULT_FIELD_ORDER]
    default_labels = dict(DEFAULT_FIELD_ORDER)
    used = set()
    out = []
    for ef in embed_fields:
        ename = ef.get("name", "")
        if ename == "\u200b" and "DNS:" in ef.get("value", ""):
            continue
        matched_id = None
        for sf in spec_fields:
            fid = sf["id"]
            if fid in used:
                continue
            lbl = sf.get("label") or default_labels.get(fid, fid)
            if ename == lbl or (fid in ("roster", "players_only") and ename.startswith(lbl + " (")):
                matched_id = fid
                used.add(fid)
                break
        if not matched_id:
            for fid, dlbl in DEFAULT_FIELD_ORDER:
                if fid not in used and (ename == dlbl or ename.startswith(dlbl + " (")):
                    matched_id = fid
                    used.add(fid)
                    break
        if not matched_id:
            matched_id = f"custom_{len(out)}"
        value = ef.get("value", "")
        if cfg.get("game_id", "sfos") == "sfos" and matched_id in ("roster", "host", "players_only"):
            value = "\n".join(sfos_agent_line(line, cfg) for line in value.split("\n"))
        out.append({
            "id": matched_id,
            "name": ename,
            "value": value,
            "inline": bool(ef.get("inline", True)),
        })
    return out

OB_CHARS = [
    "Kevin Ryman", "Mark Wilkins", "Jim Chapman", "George Hamilton",
    "David King", "Alyssa Ashcroft", "Yoko Suzuki", "Cindy Lennox",
]
OB_STD_HP = [2300, 3000, 1800, 2100, 2200, 2000, 1300, 1500]
OB_DEFAULT_GEAR = [
    ("personal_kevin", "Kevin's .45"),
    ("personal_mark", "Mark's Handgun"),
    ("personal_jim", "Jim's Coin"),
    ("personal_george", "Medical Set"),
    ("personal_david", "Tool Kit"),
    ("personal_alyssa", "Picking Set"),
    ("personal_yoko", "Knapsack"),
    ("personal_cindy", "Herb Case"),
]

def ob_fmt_clock(sec):
    s = max(0, int(sec or 0))
    h = s // 3600
    m = (s % 3600) // 60
    r = s % 60
    return f"{h}:{m:02d}:{r:02d}" if h > 0 else f"{m:02d}:{r:02d}"

def draw_outbreak_portrait(canvas, x, y, sz, char_id, npc_model=0):
    im = Image.new("RGBA", (sz, sz), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    def sc(v):
        return int(round(v * sz / 48.0))
    cid = -1 if (npc_model and int(npc_model) > 0) else int(char_id if char_id is not None else -1)
    if npc_model and int(npc_model) > 0:
        d.pieslice((sc(10), sc(28), sc(38), sc(56)), 180, 360, fill=(71, 85, 105, 255))
        d.ellipse((sc(16), sc(8), sc(32), sc(24)), fill=(148, 163, 184, 255))
        d.rectangle((sc(17), sc(13), sc(31), sc(17)), fill=(30, 41, 59, 255))
    elif cid == 0:  # Kevin — R.P.D. blue uniform + gold badge
        d.pieslice((sc(8), sc(28), sc(40), sc(58)), 180, 360, fill=(29, 78, 216, 255))
        d.polygon([(sc(19), sc(29)), (sc(24), sc(36)), (sc(29), sc(29))], fill=(15, 23, 42, 255))
        d.ellipse((sc(15.5), sc(8.5), sc(32.5), sc(25.5)), fill=(241, 194, 125, 255))
        d.pieslice((sc(15), sc(7), sc(33), sc(21)), 180, 360, fill=(59, 35, 20, 255))
        d.ellipse((sc(28), sc(34), sc(34), sc(40)), fill=(250, 204, 21, 255))
    elif cid == 1:  # Mark — security guard navy shirt + glasses
        d.pieslice((sc(6), sc(27), sc(42), sc(59)), 180, 360, fill=(30, 58, 95, 255))
        d.polygon([(sc(20), sc(28)), (sc(28), sc(28)), (sc(24), sc(36))], fill=(226, 232, 240, 255))
        d.ellipse((sc(15), sc(8), sc(33), sc(26)), fill=(141, 85, 36, 255))
        d.rectangle((sc(16), sc(9), sc(32), sc(14)), fill=(31, 41, 55, 255))
        d.rectangle((sc(17), sc(15), sc(23), sc(18.5)), outline=(226, 232, 240, 255), width=max(1, sc(1.4)))
        d.rectangle((sc(25), sc(15), sc(31), sc(18.5)), outline=(226, 232, 240, 255), width=max(1, sc(1.4)))
    elif cid == 2:  # Jim — orange subway vest + blue cap
        d.pieslice((sc(8), sc(28), sc(40), sc(58)), 180, 360, fill=(234, 88, 12, 255))
        d.ellipse((sc(15.8), sc(9.8), sc(32.2), sc(26.2)), fill=(141, 85, 36, 255))
        d.pieslice((sc(15), sc(7), sc(33), sc(21)), 180, 360, fill=(37, 99, 235, 255))
        d.rectangle((sc(14), sc(13.5), sc(35), sc(16)), fill=(30, 64, 175, 255))
    elif cid == 3:  # George — white doctor coat + stethoscope
        d.pieslice((sc(8), sc(28), sc(40), sc(58)), 180, 360, fill=(226, 232, 240, 255))
        d.polygon([(sc(20), sc(29)), (sc(24), sc(38)), (sc(28), sc(29))], fill=(2, 132, 199, 255))
        d.arc((sc(17), sc(25), sc(31), sc(39)), 0, 180, fill=(51, 65, 85, 255), width=max(1, sc(2)))
        d.ellipse((sc(15.7), sc(8.7), sc(32.3), sc(25.3)), fill=(241, 194, 125, 255))
        d.pieslice((sc(15.5), sc(7.5), sc(32.5), sc(20)), 180, 360, fill=(120, 53, 15, 255))
    elif cid == 4:  # David — dark leather vest + utility strap
        d.pieslice((sc(7), sc(28), sc(41), sc(58)), 180, 360, fill=(69, 26, 3, 255))
        d.line([(sc(15), sc(30)), (sc(30), sc(44))], fill=(161, 98, 7, 255), width=max(2, sc(3)))
        d.ellipse((sc(15.6), sc(8.6), sc(32.4), sc(25.4)), fill=(224, 172, 105, 255))
        d.pieslice((sc(15), sc(7), sc(33), sc(21)), 180, 360, fill=(39, 39, 42, 255))
    elif cid == 5:  # Alyssa — crimson suit + blonde bob
        d.pieslice((sc(9), sc(29), sc(39), sc(58)), 180, 360, fill=(190, 18, 60, 255))
        d.polygon([(sc(20), sc(29.5)), (sc(24), sc(36)), (sc(28), sc(29.5))], fill=(253, 230, 138, 255))
        d.rounded_rectangle((sc(14), sc(7), sc(34), sc(24)), radius=sc(8), fill=(250, 204, 21, 255))
        d.ellipse((sc(16.4), sc(10.4), sc(31.6), sc(25.6)), fill=(248, 213, 176, 255))
    elif cid == 6:  # Yoko — student cardigan + red knapsack straps + glasses
        d.pieslice((sc(9), sc(29), sc(39), sc(58)), 180, 360, fill=(51, 65, 85, 255))
        d.line([(sc(15), sc(31)), (sc(15), sc(44))], fill=(220, 38, 38, 255), width=max(2, sc(3)))
        d.line([(sc(33), sc(31)), (sc(33), sc(44))], fill=(220, 38, 38, 255), width=max(2, sc(3)))
        d.rounded_rectangle((sc(14), sc(7), sc(34), sc(23)), radius=sc(8), fill=(15, 23, 42, 255))
        d.ellipse((sc(16.5), sc(10.5), sc(31.5), sc(25.5)), fill=(248, 213, 176, 255))
        d.rectangle((sc(17.5), sc(16.5), sc(23), sc(19.7)), outline=(30, 41, 59, 255), width=max(1, sc(1.3)))
        d.rectangle((sc(25), sc(16.5), sc(30.5), sc(19.7)), outline=(30, 41, 59, 255), width=max(1, sc(1.3)))
    elif cid == 7:  # Cindy — teal waitress vest + bow tie + ponytail
        d.ellipse((sc(28.5), sc(9.5), sc(37.5), sc(18.5)), fill=(146, 64, 14, 255))
        d.pieslice((sc(9), sc(29), sc(39), sc(58)), 180, 360, fill=(15, 118, 110, 255))
        d.polygon([(sc(21), sc(31)), (sc(24), sc(33)), (sc(21), sc(35))], fill=(244, 63, 94, 255))
        d.polygon([(sc(27), sc(31)), (sc(24), sc(33)), (sc(27), sc(35))], fill=(244, 63, 94, 255))
        d.ellipse((sc(16.2), sc(10.2), sc(31.8), sc(25.8)), fill=(248, 213, 176, 255))
        d.pieslice((sc(15.5), sc(8), sc(32.5), sc(20)), 180, 360, fill=(146, 64, 14, 255))
    else:
        d.pieslice((sc(10), sc(29), sc(38), sc(57)), 180, 360, fill=(51, 65, 85, 255))
        d.ellipse((sc(16), sc(9), sc(32), sc(25)), fill=(100, 116, 139, 255))
    canvas.alpha_composite(im, (x, y))

def draw_outbreak_item_icon(canvas, x, y, sz, cat):
    if not cat or cat == "empty":
        return
    im = Image.new("RGBA", (sz, sz), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    def sc(v):
        return int(round(v * sz / 32.0))
    w1 = max(1, sc(1.5))
    w2 = max(2, sc(2.2))
    if cat in ("kevin45", "personal_kevin"):
        d.polygon([(sc(4), sc(11)), (sc(23), sc(11)), (sc(25), sc(14)), (sc(19), sc(14)), (sc(17), sc(23)), (sc(12), sc(23)), (sc(13.5), sc(15)), (sc(4), sc(15))], fill=(203, 213, 225, 255), outline=(56, 189, 248, 255))
        d.rectangle((sc(6), sc(12.2), sc(17), sc(14)), fill=(14, 165, 233, 255))
    elif cat in ("handgun", "personal_mark"):
        d.polygon([(sc(5), sc(11)), (sc(22), sc(11)), (sc(23.5), sc(14.5)), (sc(17), sc(14.5)), (sc(15.2), sc(23)), (sc(10.5), sc(23)), (sc(11.8), sc(15.5)), (sc(5), sc(15.5))], fill=(148, 163, 184, 255), outline=(226, 232, 240, 255))
    elif cat == "magnum":
        d.polygon([(sc(3), sc(11)), (sc(25), sc(11)), (sc(25), sc(14.5)), (sc(16), sc(14.5)), (sc(14), sc(23.5)), (sc(9.5), sc(23.5)), (sc(11), sc(15.5)), (sc(3), sc(15.5))], fill=(226, 232, 240, 255), outline=(250, 204, 21, 255))
    elif cat == "shotgun":
        d.polygon([(sc(2), sc(14)), (sc(29), sc(14)), (sc(29), sc(16.6)), (sc(12), sc(16.6)), (sc(7), sc(22)), (sc(3), sc(22)), (sc(6), sc(17.5)), (sc(2), sc(17.5))], fill=(203, 213, 225, 255))
        d.rectangle((sc(13), sc(16.5), sc(22), sc(19)), fill=(180, 83, 9, 255))
    elif cat in ("smg", "rifle"):
        d.rectangle((sc(4), sc(13), sc(27), sc(16.5)), fill=(148, 163, 184, 255))
        d.rectangle((sc(14), sc(16.5), sc(17), sc(23)), fill=(148, 163, 184, 255))
        d.rectangle((sc(7), sc(16.5), sc(10), sc(22)), fill=(100, 116, 139, 255))
        if cat == "rifle":
            d.rectangle((sc(11), sc(10.5), sc(19), sc(12.8)), fill=(56, 189, 248, 255))
    elif cat == "launcher":
        d.rounded_rectangle((sc(4), sc(11), sc(23), sc(17)), radius=sc(2), fill=(100, 116, 139, 255), outline=(249, 115, 22, 255), width=w1)
        d.rectangle((sc(23), sc(12), sc(28), sc(16)), fill=(148, 163, 184, 255))
    elif cat == "spray_weapon":
        d.rounded_rectangle((sc(10), sc(10), sc(20), sc(26)), radius=sc(2), fill=(234, 179, 8, 255))
        d.rectangle((sc(13), sc(7), sc(17), sc(10)), fill=(254, 240, 138, 255))
    elif cat == "melee_blade":
        d.line([(sc(11), sc(20)), (sc(25), sc(6))], fill=(226, 232, 240, 255), width=max(2, sc(3)))
        d.line([(sc(6), sc(25)), (sc(11), sc(20))], fill=(180, 83, 9, 255), width=max(2, sc(3.5)))
    elif cat == "melee_blunt":
        d.line([(sc(6), sc(26)), (sc(26), sc(6))], fill=(148, 163, 184, 255), width=max(2, sc(4)))
    elif cat == "thrown":
        d.rounded_rectangle((sc(11), sc(12), sc(21), sc(26)), radius=sc(3), fill=(234, 88, 12, 255))
        d.ellipse((sc(14), sc(6), sc(18), sc(12)), fill=(250, 204, 21, 255))
    elif cat == "magazine":
        d.polygon([(sc(11), sc(7)), (sc(20), sc(7)), (sc(18), sc(25)), (sc(9), sc(25))], fill=(71, 85, 105, 255), outline=(203, 213, 225, 255))
        d.line([(sc(12), sc(11)), (sc(18), sc(11))], fill=(250, 204, 21, 255), width=w1)
    elif cat == "ammo":
        d.rounded_rectangle((sc(5), sc(14), sc(27), sc(26)), radius=sc(2), fill=(30, 58, 138, 255), outline=(96, 165, 250, 255), width=w1)
        for bx in (9, 15, 21):
            d.rectangle((sc(bx), sc(8), sc(bx + 2.5), sc(14)), fill=(250, 204, 21, 255))
    elif cat in ("herb_green", "herb_blue", "herb_red"):
        col = (34, 197, 94, 255) if cat == "herb_green" else ((56, 189, 248, 255) if cat == "herb_blue" else (244, 63, 94, 255))
        d.line([(sc(16), sc(26)), (sc(16), sc(10))], fill=col, width=w2)
        d.polygon([(sc(16), sc(19)), (sc(8), sc(12)), (sc(12), sc(9))], fill=col)
        d.polygon([(sc(16), sc(17)), (sc(24), sc(10)), (sc(20), sc(8))], fill=col)
        d.ellipse((sc(14), sc(5), sc(18), sc(13)), fill=col)
    elif cat == "herb_mixed":
        d.polygon([(sc(8), sc(15)), (sc(24), sc(15)), (sc(22), sc(24)), (sc(10), sc(24))], fill=(21, 128, 61, 255), outline=(134, 239, 172, 255))
        d.pieslice((sc(11), sc(11), sc(21), sc(19)), 180, 360, fill=(253, 224, 71, 255))
    elif cat == "aid_spray":
        d.rounded_rectangle((sc(10), sc(9), sc(22), sc(27)), radius=sc(2.5), fill=(248, 250, 252, 255), outline=(34, 197, 94, 255), width=w1)
        d.rectangle((sc(13), sc(5), sc(19), sc(9)), fill=(34, 197, 94, 255))
        d.line([(sc(16), sc(14)), (sc(16), sc(22))], fill=(22, 163, 74, 255), width=w2)
        d.line([(sc(12), sc(18)), (sc(20), sc(18))], fill=(22, 163, 74, 255), width=w2)
    elif cat in ("medicine", "personal_george"):
        d.rounded_rectangle((sc(6), sc(9), sc(26), sc(24)), radius=sc(3), fill=(248, 250, 252, 255), outline=(239, 68, 68, 255), width=w1)
        d.line([(sc(16), sc(13)), (sc(16), sc(20))], fill=(220, 38, 38, 255), width=w2)
        d.line([(sc(12.5), sc(16.5)), (sc(19.5), sc(16.5))], fill=(220, 38, 38, 255), width=w2)
    elif cat == "antivirus":
        d.rounded_rectangle((sc(11), sc(7), sc(21), sc(25)), radius=sc(4), fill=(14, 165, 233, 110), outline=(56, 189, 248, 255), width=w1)
        d.rounded_rectangle((sc(12.5), sc(15), sc(19.5), sc(23.5)), radius=sc(2.5), fill=(56, 189, 248, 255))
    elif cat == "bottle":
        d.polygon([(sc(13), sc(6)), (sc(19), sc(6)), (sc(19), sc(11)), (sc(23), sc(17)), (sc(23), sc(26)), (sc(9), sc(26)), (sc(9), sc(17)), (sc(13), sc(11))], fill=(168, 85, 247, 100), outline=(216, 180, 254, 255))
    elif cat == "key":
        d.ellipse((sc(6), sc(11), sc(16), sc(21)), outline=(250, 204, 21, 255), width=w2)
        d.line([(sc(16), sc(16)), (sc(27), sc(16))], fill=(250, 204, 21, 255), width=w2)
        d.line([(sc(23), sc(16)), (sc(23), sc(20))], fill=(250, 204, 21, 255), width=w2)
        d.line([(sc(27), sc(16)), (sc(27), sc(21))], fill=(250, 204, 21, 255), width=w2)
    elif cat == "personal_jim":
        d.ellipse((sc(6), sc(6), sc(26), sc(26)), fill=(234, 179, 8, 255), outline=(254, 240, 138, 255), width=w1)
        d.ellipse((sc(12), sc(12), sc(20), sc(20)), fill=(113, 63, 18, 255))
    elif cat == "personal_david":
        d.rounded_rectangle((sc(6), sc(12), sc(26), sc(25)), radius=sc(2.5), fill=(120, 53, 15, 255), outline=(245, 158, 11, 255), width=w1)
        d.rectangle((sc(13), sc(16), sc(19), sc(19)), fill=(245, 158, 11, 255))
    elif cat == "personal_alyssa":
        for lx in (8, 14, 20):
            d.line([(sc(lx), sc(25)), (sc(lx), sc(8))], fill=(226, 232, 240, 255), width=w2)
            d.line([(sc(lx), sc(8)), (sc(lx + 3), sc(7))], fill=(56, 189, 248, 255), width=w1)
        d.line([(sc(6), sc(25)), (sc(26), sc(25))], fill=(148, 163, 184, 255), width=w1)
    elif cat == "personal_yoko":
        d.rounded_rectangle((sc(8), sc(9), sc(24), sc(26)), radius=sc(4), fill=(185, 28, 28, 255), outline=(252, 165, 165, 255), width=w1)
        d.rounded_rectangle((sc(11), sc(16), sc(21), sc(22)), radius=sc(1.5), fill=(127, 29, 29, 255))
    elif cat == "personal_cindy":
        d.rounded_rectangle((sc(5), sc(9), sc(27), sc(24)), radius=sc(2.5), fill=(20, 83, 45, 255), outline=(134, 239, 172, 255), width=w1)
        d.ellipse((sc(8.5), sc(11), sc(12.5), sc(15)), fill=(34, 197, 94, 255))
        d.ellipse((sc(19.5), sc(11), sc(23.5), sc(15)), fill=(56, 189, 248, 255))
        d.ellipse((sc(8.5), sc(18), sc(12.5), sc(22)), fill=(244, 63, 94, 255))
        d.ellipse((sc(19.5), sc(18), sc(23.5), sc(22)), fill=(253, 224, 71, 255))
    else:
        d.rounded_rectangle((sc(7), sc(7), sc(25), sc(25)), radius=sc(3), outline=(148, 163, 184, 255), width=w1)
        d.line([(sc(11), sc(21)), (sc(21), sc(11))], fill=(148, 163, 184, 255), width=w2)
    canvas.alpha_composite(im, (x, y))

def render_outbreak_card(cfg, payload, emb, out_path):
    ob = payload.get("outbreak_card") or {}
    S = SCALE
    CW = 680
    pad_l, pad_r, pad_t, pad_b = 18, 16, 14, 14
    inner_w = CW - pad_l - pad_r

    f_title = load_font(bold=True, size_px=17 * S)
    f_scen = load_font(bold=True, size_px=14 * S)
    f_meta = load_font(bold=False, size_px=11 * S)
    f_meta_b = load_font(bold=True, size_px=11 * S)
    f_clock = load_font(bold=True, size_px=13 * S)
    f_nick = load_font(bold=True, size_px=13 * S)
    f_char = load_font(bold=True, size_px=10 * S)
    f_loc = load_font(bold=False, size_px=11 * S)
    f_hp = load_font(bold=True, size_px=10 * S)
    f_pill = load_font(bold=True, size_px=9 * S)
    f_cnt = load_font(bold=True, size_px=9 * S)

    ended = bool(ob.get("ended", False))
    in_game = bool(ob.get("in_game", False))
    max_p = max(1, min(4, int(ob.get("max_players") or 4)))
    cur_p = int(ob.get("cur_players") or 0)
    launched_p = max(cur_p, int(ob.get("launched_players") or cur_p))
    is_full = (not ended) and (not in_game) and cur_p >= max_p

    if ended:
        accent = (239, 68, 68)
        st_lbl = "ENDED"
        st_bg, st_bd, st_fg = (127, 29, 29, 170), (239, 68, 68, 200), (252, 165, 165, 255)
        clk_txt = ob_fmt_clock(ob.get("duration_seconds", 0))
    elif in_game:
        accent = (245, 158, 11)
        st_lbl = "PLAYING"
        st_bg, st_bd, st_fg = (20, 83, 45, 170), (74, 222, 128, 200), (134, 239, 172, 255)
        clk_txt = ob_fmt_clock(ob.get("match_elapsed_s") or ob.get("age_s") or 0)
    else:
        accent = (56, 189, 248) if is_full else (34, 197, 94)
        st_lbl = "FULL · STARTS IN" if is_full else "STARTS IN"
        st_bg, st_bd, st_fg = (12, 74, 110, 170), (56, 189, 248, 200), (125, 211, 252, 255)
        wait_lim = int(ob.get("wait_limit_s") or 1800)
        clk_txt = ob_fmt_clock(max(0, wait_lim - int(ob.get("age_s") or 0)))

    by_slot = [None] * max_p
    for dm in (ob.get("departed_members") or []):
        si = dm.get("slot_index")
        idx = si if (isinstance(si, int) and 0 <= si < max_p) else (by_slot.index(None) if None in by_slot else -1)
        if 0 <= idx < max_p:
            cp = dict(dm)
            cp["disconnected"] = True
            by_slot[idx] = cp
    for m in (ob.get("members") or []):
        si = m.get("slot_index")
        if isinstance(si, int) and 0 <= si < max_p and (by_slot[si] is None or by_slot[si].get("disconnected")):
            by_slot[si] = m
        else:
            for k in range(max_p):
                if by_slot[k] is None or by_slot[k].get("disconnected"):
                    by_slot[k] = m
                    break

    def slot_card_height(seat):
        if seat is None:
            return 118
        if seat.get("disconnected"):
            return 118
        t = seat.get("telemetry") or {}
        cid = t.get("character_id", seat.get("character_id", -1))
        has_pack = bool(t.get("has_backpack") or cid == 6)
        has_ail = bool(t.get("poisoned") or t.get("bleeding") or (t.get("down") and not t.get("dead")) or t.get("dead") or t.get("zombified"))
        return 132 + (36 if has_pack else 0) + (18 if has_ail else 0)

    row0_h = max(slot_card_height(by_slot[0]), slot_card_height(by_slot[1] if max_p > 1 else None))
    row1_h = max(slot_card_height(by_slot[2]), slot_card_height(by_slot[3] if max_p > 3 else None)) if max_p > 2 else 0

    hdr_h = 74
    scan_h = 22
    grid_gap = 10
    grid_h = row0_h + ((grid_gap + row1_h) if max_p > 2 else 0)
    foot_h = 20
    total_h = pad_t + hdr_h + 8 + scan_h + 8 + grid_h + 10 + foot_h + pad_b

    W, H = CW * S, total_h * S
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)

    # CRT Navy background + subtle scanlines + left accent bar
    draw.rounded_rectangle((0, 0, W - 1, H - 1), radius=8 * S, fill=(6, 11, 42, 255), outline=(45, 66, 150, 255), width=S)
    for sy in range(0, H, 3 * S):
        draw.line([(4 * S, sy), (W - 2 * S, sy)], fill=(255, 255, 255, 6), width=1)
    accent_bar = Image.new("RGBA", (5 * S, H), accent + (255,))
    bar_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(bar_mask).rounded_rectangle((0, 0, W - 1, H - 1), radius=8 * S, fill=255)
    canvas.paste(accent_bar, (0, 0), bar_mask.crop((0, 0, 5 * S, H)))

    # Top Room Header Box
    hx, hy, hw, hh = pad_l * S, pad_t * S, inner_w * S, hdr_h * S
    draw.rounded_rectangle((hx, hy, hx + hw, hy + hh), radius=6 * S, fill=(12, 22, 74, 245), outline=(67, 97, 201, 220), width=S)

    raw_title = re.sub(r"^[\U0001f7e2\U0001f7e0\U0001f7e1\U0001f535\U0001f534]\s*", "", emb.get("title", "Resident Evil Outbreak"))
    draw.text((hx + 12 * S, hy + 8 * S), raw_title, font=f_title, fill=(248, 250, 252, 255))

    scen_name = ob.get("scenario_name") or "Outbreak"
    diff_idx = int(ob.get("difficulty") or 0)
    diff_name = ob.get("difficulty_name") or (["Easy", "Normal", "Hard", "Very Hard"][diff_idx] if 0 <= diff_idx < 4 else "Normal")
    diff_col = [(74, 222, 128, 255), (186, 230, 253, 255), (251, 191, 36, 255), (248, 113, 113, 255)][min(3, max(0, diff_idx))]
    room_nm = (ob.get("name") or "").strip() or f"Room #{ob.get('room_oid', 1)}"

    sy_line2 = hy + 31 * S
    draw.text((hx + 12 * S, sy_line2), scen_name, font=f_scen, fill=(226, 232, 240, 255))
    sb = draw.textbbox((0, 0), scen_name, font=f_scen)
    dx = hx + 12 * S + (sb[2] - sb[0]) + 8 * S
    draw.text((dx, sy_line2 + 2 * S), f"·  {diff_name}", font=f_meta_b, fill=diff_col)
    db = draw.textbbox((0, 0), f"·  {diff_name}", font=f_meta_b)
    mx = dx + (db[2] - db[0]) + 10 * S

    for flag_on, lbl, bgc, fgc in [
        (ob.get("friendly_fire"), "FF", (127, 29, 29, 200), (252, 165, 165, 255)),
        (ob.get("nightmare"), "NIGHTMARE", (88, 28, 135, 200), (233, 213, 255, 255)),
        (ob.get("infinity"), "INFINITY", (12, 74, 110, 200), (186, 230, 253, 255)),
        (ob.get("has_password"), "LOCKED", (120, 53, 15, 200), (253, 230, 138, 255)),
    ]:
        if flag_on:
            pb = draw.textbbox((0, 0), lbl, font=f_pill)
            pw = (pb[2] - pb[0]) + 10 * S
            draw.rounded_rectangle((mx, sy_line2 + 2 * S, mx + pw, sy_line2 + 16 * S), radius=3 * S, fill=bgc)
            draw.text((mx + 5 * S, sy_line2 + 3 * S), lbl, font=f_pill, fill=fgc)
            mx += pw + 5 * S

    town = ob.get("town_name") or "Lobby"
    area = ob.get("area_name") or "Area 1"
    meta_line = f"{room_nm}  ·  {town} / {area}  ·  {ob.get('host_region') or 'NTSC-U/C'}"
    draw.text((hx + 12 * S, hy + 52 * S), meta_line, font=f_meta, fill=(142, 164, 224, 255))

    # Right side of Header: Status pill + Clock + Connected count
    cb = draw.textbbox((0, 0), clk_txt, font=f_clock)
    cw = cb[2] - cb[0]
    clk_x = hx + hw - 12 * S - cw
    draw.text((clk_x, hy + 10 * S), clk_txt, font=f_clock, fill=(241, 245, 249, 255))
    stb = draw.textbbox((0, 0), st_lbl, font=f_pill)
    stw = (stb[2] - stb[0]) + 12 * S
    st_x = clk_x - 8 * S - stw
    draw.rounded_rectangle((st_x, hy + 10 * S, st_x + stw, hy + 26 * S), radius=3 * S, fill=st_bg, outline=st_bd, width=1)
    draw.text((st_x + 6 * S, hy + 12 * S), st_lbl, font=f_pill, fill=st_fg)

    conn_txt = (
        f"{cur_p} of {launched_p} connected"
        if (in_game and (ob.get("departed_members") or []))
        else (f"Result: {ob.get('end_reason') or 'Completed'}" if ended else f"{cur_p} / {max_p} survivors")
    )
    ctb = draw.textbbox((0, 0), conn_txt, font=f_meta_b)
    conn_col = (251, 191, 36, 255) if (in_game and (ob.get("departed_members") or [])) else (186, 230, 253, 255)
    draw.text((hx + hw - 12 * S - (ctb[2] - ctb[0]), hy + 34 * S), conn_txt, font=f_meta_b, fill=conn_col)

    # CRT Scanner Section Bar
    scy = hy + hh + 8 * S
    draw.rounded_rectangle((hx, scy, hx + hw, scy + scan_h * S), radius=4 * S, fill=(8, 32, 36, 240), outline=(31, 95, 91, 255), width=S)
    sec_hdr = "SURVIVOR TELEMETRY · FINAL ROSTER" if ended else ("SURVIVOR TELEMETRY · IN PROGRESS" if in_game else "SURVIVOR SLOTS · WAITING ROOM")
    draw.text((hx + 10 * S, scy + 4 * S), sec_hdr, font=f_char, fill=(187, 247, 208, 255))
    cnt_lbl = f"{cur_p}/{max_p}"
    cnt_b = draw.textbbox((0, 0), cnt_lbl, font=f_pill)
    cnt_w = (cnt_b[2] - cnt_b[0]) + 10 * S
    draw.rounded_rectangle((hx + hw - 8 * S - cnt_w, scy + 3 * S, hx + hw - 8 * S, scy + (scan_h - 3) * S), radius=3 * S, fill=(5, 18, 24, 230), outline=(74, 222, 128, 150), width=1)
    draw.text((hx + hw - 8 * S - cnt_w + 5 * S, scy + 4 * S), cnt_lbl, font=f_pill, fill=(134, 239, 172, 255))

    # Draw 4-Slot Survivor Cards Grid (2x2)
    gy0 = scy + (scan_h + 8) * S
    col_w = (inner_w - grid_gap) // 2

    def draw_item_slot(sx, sy, slot_sz, item_obj, is_personal=False):
        if is_personal:
            bg = (22, 24, 58, 255)
            bd = (56, 189, 248, 255) if (item_obj and item_obj.get("equipped")) else (245, 158, 11, 180)
            draw.rounded_rectangle((sx, sy, sx + slot_sz, sy + slot_sz), radius=5 * S, fill=bg, outline=bd, width=max(1, S))
            if item_obj and item_obj.get("item_category"):
                ico_sz = int(round(slot_sz * 0.72))
                off = (slot_sz - ico_sz) // 2
                draw_outbreak_item_icon(canvas, sx + off, sy + off, ico_sz, item_obj["item_category"])
                cnt = item_obj.get("count", -1)
                if isinstance(cnt, int) and cnt >= 0:
                    cs = str(cnt)
                    cbx = draw.textbbox((0, 0), cs, font=f_cnt)
                    cw_b = (cbx[2] - cbx[0]) + 5 * S
                    ch_b = 11 * S
                    draw.rounded_rectangle((sx + slot_sz - cw_b - 2 * S, sy + slot_sz - ch_b - 2 * S, sx + slot_sz - 2 * S, sy + slot_sz - 2 * S), radius=2 * S, fill=(4, 7, 26, 235), outline=(148, 163, 184, 120), width=1)
                    draw.text((sx + slot_sz - cw_b + 1 * S, sy + slot_sz - ch_b - 2 * S), cs, font=f_cnt, fill=(241, 245, 249, 255))
            return

        if not item_obj or item_obj.get("item_category") in (None, "", "empty") or not item_obj.get("slot_index"):
            draw.rounded_rectangle((sx, sy, sx + slot_sz, sy + slot_sz), radius=5 * S, fill=(7, 12, 40, 140), outline=(31, 48, 110, 190), width=1)
            return

        eq = bool(item_obj.get("equipped"))
        bd = (56, 189, 248, 255) if eq else (41, 62, 138, 255)
        draw.rounded_rectangle((sx, sy, sx + slot_sz, sy + slot_sz), radius=5 * S, fill=(9, 16, 50, 255), outline=bd, width=max(1, (2 if eq else 1) * S // 2 + 1))
        cat = item_obj.get("item_category", "tool")
        ico_sz = int(round(slot_sz * 0.72))
        off = (slot_sz - ico_sz) // 2
        draw_outbreak_item_icon(canvas, sx + off, sy + off, ico_sz, cat)
        cnt = item_obj.get("count", -1)
        show_cnt = isinstance(cnt, int) and cnt >= 0 and (
            cnt > 1 or cat in ("kevin45", "handgun", "magnum", "shotgun", "smg", "rifle", "launcher", "magazine", "ammo", "spray_weapon")
        )
        if show_cnt:
            cs = str(cnt)
            cbx = draw.textbbox((0, 0), cs, font=f_cnt)
            cw_b = (cbx[2] - cbx[0]) + 5 * S
            ch_b = 11 * S
            draw.rounded_rectangle((sx + slot_sz - cw_b - 2 * S, sy + slot_sz - ch_b - 2 * S, sx + slot_sz - 2 * S, sy + slot_sz - 2 * S), radius=2 * S, fill=(4, 7, 26, 235), outline=(148, 163, 184, 120), width=1)
            draw.text((sx + slot_sz - cw_b + 1 * S, sy + slot_sz - ch_b - 2 * S), cs, font=f_cnt, fill=(241, 245, 249, 255))

    def draw_seat(seat, cx, cy, cw_px, ch_px):
        if seat is None:
            draw.rounded_rectangle((cx, cy, cx + cw_px, cy + ch_px), radius=6 * S, fill=(6, 10, 36, 120), outline=(39, 58, 128, 190), width=S)
            lbl = "Free seat"
            lb = draw.textbbox((0, 0), lbl, font=f_meta_b)
            draw.text((cx + (cw_px - (lb[2] - lb[0])) // 2, cy + (ch_px - (lb[3] - lb[1])) // 2), lbl, font=f_meta_b, fill=(81, 104, 171, 255))
            return

        t = seat.get("telemetry") or {}
        cid = t.get("character_id", seat.get("character_id", -1))
        cid = int(cid) if cid is not None else -1
        npc = int(t.get("npc_model") or seat.get("character_kind") or 0)
        uname = seat.get("username") or seat.get("nickname") or "Survivor"
        nick = seat.get("nickname") or uname
        cname_full = t.get("character_name") or (OB_CHARS[cid] if 0 <= cid < 8 else (f"NPC #{npc}" if npc > 0 else "UNASSIGNED"))
        cfirst = cname_full.split(" ")[0].upper()
        costume = int(t.get("costume") or 0)
        ctag = f"{cfirst}:{costume}" if costume > 0 else cfirst
        if nick and nick != uname:
            ctag += f" · {nick}"
        reg_tag = f"{seat.get('region') or 'NTSC-U/C'} · {seat.get('transport') or 'SNAP'}"

        if seat.get("disconnected"):
            draw.rounded_rectangle((cx, cy, cx + cw_px, cy + ch_px), radius=6 * S, fill=(8, 12, 38, 190), outline=(31, 46, 102, 220), width=S)
            psz = 42 * S
            draw.rounded_rectangle((cx + 9 * S, cy + 9 * S, cx + 9 * S + psz, cy + 9 * S + psz), radius=6 * S, outline=(53, 77, 168, 140), width=1)
            draw_outbreak_portrait(canvas, cx + 11 * S, cy + 11 * S, psz - 4 * S, cid, npc)
            tx = cx + 9 * S + psz + 8 * S
            nm_disp = uname + (" ★" if seat.get("is_host") else "")
            draw.text((tx, cy + 10 * S), nm_disp, font=f_nick, fill=(203, 213, 225, 255))
            draw.text((tx, cy + 28 * S), f"{ctag} · {reg_tag}", font=f_char, fill=(148, 163, 184, 255))
            reason = seat.get("depart_reason") or ("died" if (t.get("dead") or t.get("zombified")) else "disconnected")
            is_died = reason == "died"
            is_qd = reason == "quit_downed"
            sec = seat.get("died_elapsed_s") if (is_died and seat.get("died_elapsed_s")) else seat.get("departed_elapsed_s", 0)
            note = (
                f"Died · {ob_fmt_clock(sec)} in" if is_died
                else (f"Quit while downed · {ob_fmt_clock(sec)} in" if is_qd else f"Disconnected · {ob_fmt_clock(sec)} in")
            )
            nbg = (127, 29, 29, 120) if (is_died or is_qd) else (15, 23, 62, 200)
            nfg = (252, 165, 165, 255) if (is_died or is_qd) else (203, 213, 225, 255)
            draw.rounded_rectangle((cx + 9 * S, cy + 60 * S, cx + cw_px - 9 * S, cy + 82 * S), radius=4 * S, fill=nbg, outline=(239, 68, 68, 120) if (is_died or is_qd) else (100, 116, 139, 110), width=1)
            draw.text((cx + 15 * S, cy + 64 * S), note, font=f_char, fill=nfg)
            return

        draw.rounded_rectangle((cx, cy, cx + cw_px, cy + ch_px), radius=6 * S, fill=(10, 17, 54, 248), outline=(43, 63, 140, 255), width=S)
        # Portrait (transparent background inside thin frame) + Identity + Location ABOVE Health & Inventory
        psz = 44 * S
        px, py = cx + 9 * S, cy + 8 * S
        draw.rounded_rectangle((px, py, px + psz, py + psz), radius=6 * S, outline=(85, 111, 209, 120), width=1)
        draw_outbreak_portrait(canvas, px + 2 * S, py + 2 * S, psz - 4 * S, cid, npc)

        tx = px + psz + 8 * S
        draw.text((tx, py + 1 * S), uname, font=f_nick, fill=(248, 250, 252, 255))
        if seat.get("is_host"):
            ub = draw.textbbox((0, 0), uname, font=f_nick)
            draw.text((tx + (ub[2] - ub[0]) + 5 * S, py + 1 * S), "★", font=f_nick, fill=(250, 204, 21, 255))
        draw.text((tx, py + 18 * S), f"{ctag} · {reg_tag}", font=f_char, fill=(203, 213, 225, 255))
        loc_name = t.get("room_name") or (f"Room {t.get('room_id', 0)}" if t.get("active") else "Waiting Room")
        draw.text((tx, py + 31 * S), loc_name, font=f_loc, fill=(125, 211, 252, 255))

        # Vitals Row: Character-scaled HP bar with reported HP number inside + Virus Pill beside health
        vy = py + psz + 7 * S
        active = bool(t.get("active"))
        std_hp = OB_STD_HP[cid] if 0 <= cid < 8 else 2000
        max_hp = max(1, int(t.get("max_hp") or std_hp))
        cur_hp = max(0, int(t.get("hp") or 0)) if active else max_hp
        dead = bool(t.get("dead"))
        hp_pct = 0.0 if dead else min(1.0, float(cur_hp) / float(max_hp))
        hp_txt = f"{max_hp} HP" if not active else ("DEAD" if dead else str(cur_hp))
        cond = t.get("condition") if active else "Fine"
        hp_col = (
            (22, 163, 74, 255) if cond == "Fine"
            else (217, 119, 6, 255) if cond == "Caution"
            else (126, 34, 206, 255) if cond == "Zombie"
            else (71, 85, 105, 255) if cond == "Dead"
            else (220, 38, 38, 255)
        )

        if not active:
            v_lbl, v_bg, v_bd, v_fg = "0%", (14, 165, 233, 45), (56, 189, 248, 120), (125, 211, 252, 255)
        elif t.get("zombified"):
            v_lbl, v_bg, v_bd, v_fg = "ZOMBIE", (168, 85, 247, 70), (168, 85, 247, 170), (243, 232, 255, 255)
        else:
            stg = min(3, max(0, int(t.get("virus_stage") or 0)))
            v_lbl = ["<50%", "50-79%", "80-89%", "90%+"][stg]
            v_bg = [(14, 165, 233, 45), (245, 158, 11, 55), (249, 115, 22, 60), (239, 68, 68, 70)][stg]
            v_bd = [(56, 189, 248, 120), (245, 158, 11, 130), (249, 115, 22, 140), (239, 68, 68, 160)][stg]
            v_fg = [(125, 211, 252, 255), (252, 211, 77, 255), (253, 186, 116, 255), (252, 165, 165, 255)][stg]

        vb = draw.textbbox((0, 0), v_lbl, font=f_pill)
        vw = (vb[2] - vb[0]) + 12 * S
        bar_h = 18 * S
        bar_x = cx + 9 * S
        bar_w = cw_px - 18 * S - vw - 6 * S
        draw.rounded_rectangle((bar_x, vy, bar_x + bar_w, vy + bar_h), radius=4 * S, fill=(11, 18, 48, 255), outline=(46, 67, 146, 255), width=1)
        fill_w = int(round((bar_w - 2) * hp_pct))
        if fill_w > 2:
            draw.rounded_rectangle((bar_x + 1, vy + 1, bar_x + 1 + fill_w, vy + bar_h - 1), radius=3 * S, fill=hp_col)
        hb = draw.textbbox((0, 0), hp_txt, font=f_hp)
        draw.text((bar_x + (bar_w - (hb[2] - hb[0])) // 2, vy + 2 * S), hp_txt, font=f_hp, fill=(248, 250, 252, 255))

        vx = bar_x + bar_w + 6 * S
        draw.rounded_rectangle((vx, vy, vx + vw, vy + bar_h), radius=4 * S, fill=v_bg, outline=v_bd, width=1)
        draw.text((vx + 6 * S, vy + 3 * S), v_lbl, font=f_pill, fill=v_fg)

        cur_iy = vy + bar_h + 6 * S
        ails = []
        if t.get("poisoned"):
            ails.append(("POISON", (168, 85, 247, 65), (233, 213, 255, 255)))
        if t.get("bleeding"):
            ails.append(("BLEED", (225, 29, 72, 70), (254, 205, 211, 255)))
        if t.get("down") and not dead:
            ails.append(("DOWN", (239, 68, 68, 70), (252, 165, 165, 255)))
        if active and (dead or t.get("zombified")):
            ails.append((f"DIED · {ob_fmt_clock(seat.get('died_elapsed_s', 0))} IN", (127, 29, 29, 130), (252, 165, 165, 255)))
        if ails:
            ax = cx + 9 * S
            for albl, abg, afg in ails:
                ab = draw.textbbox((0, 0), albl, font=f_pill)
                aw = (ab[2] - ab[0]) + 10 * S
                draw.rounded_rectangle((ax, cur_iy, ax + aw, cur_iy + 14 * S), radius=3 * S, fill=abg)
                draw.text((ax + 5 * S, cur_iy + 1 * S), albl, font=f_pill, fill=afg)
                ax += aw + 4 * S
            cur_iy += 18 * S

        # 4 Main Inventory Slots + Separator + Personal Gear Slot
        slot_sz = 32 * S
        slot_gap = 4 * S
        items = t.get("items") if isinstance(t.get("items"), list) else []
        ix = cx + 9 * S
        for si in range(4):
            it = items[si] if si < len(items) else None
            draw_item_slot(ix + si * (slot_sz + slot_gap), cur_iy, slot_sz, it, is_personal=False)
        sep_x = ix + 4 * slot_sz + 3 * slot_gap + 5 * S
        draw.line([(sep_x, cur_iy + 3 * S), (sep_x, cur_iy + slot_sz - 3 * S)], fill=(41, 62, 138, 255), width=max(1, S))

        gear_def = OB_DEFAULT_GEAR[cid] if 0 <= cid < 8 else ("tool", "Personal Gear")
        p_icon = t.get("personal_item_icon")
        if not p_icon or p_icon == "personal_none":
            p_icon = gear_def[0]
        p_eq = (int(t.get("personal_item_id") or -1) >= 0 and t.get("equipped_item_id") == t.get("personal_item_id"))
        p_cnt = int(t.get("equipped_ammo", -1)) if (cid == 0 and t.get("equipped_item_id") == 0x190 and int(t.get("equipped_ammo", -1)) >= 0) else -1
        draw_item_slot(sep_x + 5 * S, cur_iy, slot_sz, {"item_category": p_icon, "equipped": p_eq, "count": p_cnt}, is_personal=True)

        # Yoko's Separate 4-Slot Backpack Row
        if bool(t.get("has_backpack") or cid == 6):
            py_pack = cur_iy + slot_sz + 5 * S
            draw.line([(cx + 9 * S, py_pack - 2 * S), (cx + cw_px - 9 * S, py_pack - 2 * S)], fill=(67, 97, 201, 110), width=1)
            draw.text((cx + 9 * S, py_pack + 9 * S), "PACK", font=f_pill, fill=(147, 197, 253, 255))
            pack_items = t.get("pack_items") if isinstance(t.get("pack_items"), list) else []
            px_start = cx + 42 * S
            psz_p = 28 * S
            for pi in range(4):
                pit = pack_items[pi] if pi < len(pack_items) else None
                draw_item_slot(px_start + pi * (psz_p + slot_gap), py_pack + 1 * S, psz_p, pit, is_personal=False)

    for idx in range(max_p):
        r_idx = idx // 2
        c_idx = idx % 2
        sx = (pad_l + c_idx * (col_w + grid_gap)) * S
        sy = gy0 + (0 if r_idx == 0 else (row0_h + grid_gap) * S)
        sh = (row0_h if r_idx == 0 else row1_h) * S
        draw_seat(by_slot[idx], sx, sy, col_w * S, sh)

    # Footer
    fy = H - (pad_b + foot_h - 3) * S
    ts_raw = (emb.get("timestamp") or "").strip()
    ts_str = "UmbrellaNet Cross-Region Telemetry"
    if ts_raw:
        try:
            dt = datetime.datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).astimezone(datetime.timezone.utc)
            h12 = dt.hour % 12 or 12
            ampm = "AM" if dt.hour < 12 else "PM"
            ts_str = f"UmbrellaNet  ·  Updated {h12}:{dt.minute:02d}:{dt.second:02d} {ampm} UTC"
        except Exception:
            pass
    draw.text((hx, fy), ts_str, font=f_meta, fill=(142, 164, 224, 255))

    canvas = ImageEnhance.Contrast(canvas).enhance(1.04)
    canvas.save(out_path, "PNG", optimize=True)
    return 0

def render_card(in_path, out_path):
    with open(in_path, "r", encoding="utf-8") as f:
        blob = f.read()
    sep = "\n---PAYLOAD---\n"
    if sep not in blob:
        return 1
    spec_text, payload_text = blob.split(sep, 1)
    cfg = parse_card_spec(spec_text)
    sfos = cfg.get("game_id", "sfos") == "sfos"
    payload = json.loads(payload_text)
    embeds = payload.get("embeds") or []
    if not embeds:
        return 1
    emb = embeds[0]
    if cfg.get("game_id") in ("reobf1", "reobf2") and isinstance(payload.get("outbreak_card"), dict):
        return render_outbreak_card(cfg, payload, emb, out_path)

    color_int = int(emb.get("color", 3066993))
    if sfos:
        legacy_map = {
            3066993:  (120, 177, 89),   # #78b159 Green (Open)
            3447003:  (85, 172, 238),   # #55acee Blue (Full)
            15105570: (253, 203, 88),   # #fdcb58 Yellow (Playing)
            15844367: (253, 203, 88),   # #fdcb58 Yellow (Playing)
            9807270:  (221, 46, 68),    # #dd2e44 Red (Ended)
            15158332: (221, 46, 68),    # #dd2e44 Red (Ended)
        }
        accent_rgb = legacy_map.get(color_int, ((color_int >> 16) & 0xFF, (color_int >> 8) & 0xFF, color_int & 0xFF))
    else:
        accent_rgb = ((color_int >> 16) & 0xFF, (color_int >> 8) & 0xFF, color_int & 0xFF)
    title_str = emb.get("title", "")
    if sfos and title_str.startswith("\U0001f7e0 "):
        title_str = "\U0001f7e1 " + title_str[2:]
    desc_str = emb.get("description", "")
    if sfos and desc_str and "**" not in desc_str and ":" in desc_str:
        lbl, rest_d = desc_str.split(":", 1)
        desc_str = f"**{lbl}:**{rest_d}"
    raw_fields = emb.get("fields") or []
    fields = assign_field_ids(raw_fields, cfg)

    reg = cover_region(emb)

    tmode = cfg.get("thumbnail_mode", "right_bottom")
    if tmode in ("split_logo", "bottom_right"):
        tmode = "right_bottom"
    cov_w = max(48, min(300, int(cfg.get("cover_w", 136))))
    cov_h = max(48, min(420, int(cfg.get("cover_h", 192))))
    log_w = max(48, min(260, int(cfg.get("logo_w", 104))))
    log_h = max(24, min(180, int(cfg.get("logo_h", 50))))
    free_map = parse_free_map(cfg.get("free_layout", ""))
    if sfos:
        free_map.pop("art_logo", None)

    # Discord scales a 660px attachment down in chat. Size the type for that display width.
    title_h, label_h, line_h, footer_h = (28, 23, 24, 20) if sfos else (20, 16, 18, 16)
    f_title = load_font(bold=True, size_px=(20 if sfos else 15) * SCALE)
    f_fname = load_font(bold=True, size_px=(17 if sfos else 12) * SCALE)
    f_fval = load_font(bold=False, size_px=(17 if sfos else 13) * SCALE)
    f_fval_b = load_font(bold=True, size_px=(17 if sfos else 13) * SCALE)
    f_foot = load_font(bold=False, size_px=(14 if sfos else 11) * SCALE)
    f_foot_b = load_font(bold=True, size_px=(14 if sfos else 11) * SCALE)

    dummy = Image.new("RGBA", (10, 10))
    ddraw = ImageDraw.Draw(dummy)

    def measure(text, width, title=False):
        regular, bold, height = (f_title, f_title, title_h) if title else (f_fval, f_fval_b, line_h)
        return draw_rich_text(dummy, ddraw, 0, 0, width * SCALE, text, regular, bold,
                              None, height * SCALE, cfg, dry_run=True) // SCALE

    pad_l = 18  # 4px border + 14px padding
    pad_r = 16
    pad_t = 12
    pad_b = 12
    full_w = CARD_W - pad_l - pad_r
    has_right_logo = not sfos and cfg.get("show_top_logo", True) and tmode in ("right_bottom", "right_both", "logo_top_cover_bottom", "logo_only")
    has_right_cov = tmode in ("right_bottom", "right_both", "right")
    right_col_w = max(cov_w if has_right_cov else 0, log_w if has_right_logo else 0)
    main_w = full_w - (right_col_w + 16 if right_col_w > 0 else 0)
    title_max_w = full_w - ((right_col_w + 14) if (has_right_logo or (not sfos and tmode == "right")) else 0)

    # First pass: compute layout positions in 1x (660px) coordinates
    draw_ops = []  # (kind, item_id, x, y, w, h, data)
    cur_y = pad_t
    fields_y = pad_t

    order = [s.strip() for s in (cfg.get("section_order") or "title,subtitle,fields").split(",") if s.strip()]
    for sec in order:
        if sec == "title" and title_str:
            th = measure(title_str, title_max_w, title=True)
            if "sec_title" not in free_map:
                draw_ops.append(("title", "sec_title", pad_l, cur_y, title_max_w, th, title_str))
                cur_y += th + 6
        elif sec == "subtitle" and desc_str:
            dh = measure(desc_str, main_w)
            if "sec_subtitle" not in free_map:
                draw_ops.append(("subtitle", "sec_subtitle", pad_l, cur_y, main_w, dh, desc_str))
                cur_y += dh + 8
        elif sec == "fields":
            fields_y = cur_y
            inline_fields = []
            for bf in fields:
                fid_key = "fld_" + bf["id"]
                if fid_key in free_map:
                    continue
                inline_fields.append(bf)

            # Lay out inline_fields in 3-column grid and full-width fields (Players/Cell) in main_w to the left of Right Column
            col_gap = 12
            col_w = (main_w - col_gap * 2) // 3
            col_idx = 0
            row_h = 0
            for bf in inline_fields:
                if not bf["inline"]:
                    if col_idx > 0:
                        cur_y += row_h + 8
                        col_idx = 0
                        row_h = 0
                    fw = main_w
                    fh = label_h + measure(bf["value"], fw)
                    draw_ops.append(("field", "fld_" + bf["id"], pad_l, cur_y, fw, fh, bf))
                    cur_y += fh + 6
                else:
                    fx = pad_l + col_idx * (col_w + col_gap)
                    fh = label_h + measure(bf["value"], col_w)
                    draw_ops.append(("field", "fld_" + bf["id"], fx, cur_y, col_w, fh, bf))
                    if fh > row_h:
                        row_h = fh
                    col_idx += 1
                    if col_idx == 3:
                        cur_y += row_h + 8
                        col_idx = 0
                        row_h = 0
            if col_idx > 0:
                cur_y += row_h + 8

    left_bottom_y = cur_y
    right_bottom_y = pad_t
    right_col_x = CARD_W - pad_r - right_col_w
    right_y = fields_y + f_fname.getbbox("Status")[1] // SCALE if sfos else pad_t
    if has_right_logo and "art_logo" not in free_map:
        lx = right_col_x + max(0, (right_col_w - log_w) // 2)
        draw_ops.append(("logo", "art_logo", lx, right_y, log_w, log_h, None))
        right_y += log_h + 8
        right_bottom_y = right_y
    if has_right_cov and "art_cover" not in free_map:
        cov_x = right_col_x + max(0, (right_col_w - cov_w) // 2)
        draw_ops.append(("cover", "art_cover", cov_x, right_y, cov_w, cov_h, None))
        right_bottom_y = right_y + cov_h
        cur_y = max(cur_y, right_bottom_y + 4)
    elif tmode in ("logo_top_cover_bottom", "bottom") and "art_cover" not in free_map:
        draw_ops.append(("cover", "art_cover", pad_l, cur_y + 4, cov_w, cov_h, None))
        cur_y += cov_h + 10
        left_bottom_y = cur_y

    # Add all free-placed items from free_map
    by_id_field = {"fld_" + bf["id"]: bf for bf in fields}
    for fid, pos in free_map.items():
        fx, fy = pos["x"], pos["y"]
        fw = pos.get("w") or 0
        if fid == "sec_title" and title_str:
            w = fw if fw > 40 else main_w
            th = measure(title_str, w, title=True)
            draw_ops.append(("title", fid, fx, fy, w, th, title_str))
        elif fid == "sec_subtitle" and desc_str:
            w = fw if fw > 40 else main_w
            dh = measure(desc_str, w)
            draw_ops.append(("subtitle", fid, fx, fy, w, dh, desc_str))
        elif fid == "art_logo":
            if cfg.get("show_top_logo", True):
                draw_ops.append(("logo", fid, fx, fy, log_w, log_h, None))
        elif fid == "art_cover":
            draw_ops.append(("cover", fid, fx, fy, cov_w, cov_h, None))
        elif fid in by_id_field:
            bf = by_id_field[fid]
            w = fw if fw > 30 else (140 if bf["inline"] else 280)
            fh = label_h + measure(bf["value"], w)
            draw_ops.append(("field", fid, fx, fy, w, fh, bf))

    max_bottom = cur_y
    for _, _, _, oy, _, oh, _ in draw_ops:
        if oy + oh + 6 > max_bottom:
            max_bottom = oy + oh + 6

    dns_line = ""
    for ef in raw_fields:
        if ef.get("name") == "\u200b" and "DNS:" in ef.get("value", ""):
            dns_line = ef.get("value", "").replace("*", "").replace("`", "").strip()
    foot_text = ((emb.get("footer") or {}).get("text") or "").strip()
    if not dns_line and foot_text.startswith("DNS:"):
        dns_line = foot_text
        foot_text = ""
    if sfos:
        dns_line = ""
    ts_raw = (emb.get("timestamp") or "").strip()
    has_ts = bool(ts_raw)
    ts_display = ""
    if has_ts:
        try:
            dt = datetime.datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                dt = dt.astimezone(datetime.timezone.utc)
            hour12 = dt.hour % 12 or 12
            ampm = "AM" if dt.hour < 12 else "PM"
            date = f"{dt:%a, %b} {dt.day}, {dt.year}" if sfos else "Today"
            ts_display = f"{date} at {hour12}:{dt.minute:02d} {ampm} UTC"
        except ValueError:
            ts_display = "Timestamp unavailable"
    foot_h = (20 if dns_line else 0) + (footer_h if (has_ts or foot_text) else 0)
    if foot_h > 0:
        if has_right_cov and not free_map and right_bottom_y >= left_bottom_y + foot_h + 4:
            foot_y = right_bottom_y - foot_h
            max_bottom = max(max_bottom, right_bottom_y + 2)
        else:
            foot_y = left_bottom_y + 4 if not free_map else max_bottom + 2
            max_bottom = max(max_bottom, foot_y + foot_h + 2)
    else:
        foot_y = max_bottom

    card_h = max(140, max_bottom + pad_b)

    # Create 2x Retina canvas
    W, H = CARD_W * SCALE, card_h * SCALE
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)

    background = "#000000" if sfos else "#2b2d31"
    heading_color = "#fbfbfb" if sfos else "#f2f3f5"
    body_color = "#efeff1" if sfos else "#dbdee1"
    footer_color = body_color if sfos else "#949ba4"
    draw.rounded_rectangle((0, 0, W - 1, H - 1), radius=6 * SCALE, fill=background)
    accent_bar = Image.new("RGBA", (4 * SCALE, H), accent_rgb + (255,))
    bar_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(bar_mask).rounded_rectangle((0, 0, W - 1, H - 1), radius=6 * SCALE, fill=255)
    canvas.paste(accent_bar, (0, 0), bar_mask.crop((0, 0, 4 * SCALE, H)))

    # Execute draw_ops
    for kind, item_id, x, y, w, h, data in draw_ops:
        sx, sy, sw, sh = x * SCALE, y * SCALE, w * SCALE, h * SCALE
        if kind == "title":
            draw_rich_text(canvas, draw, sx, sy, sw, data, f_title, f_title, heading_color, title_h * SCALE, cfg)
        elif kind == "subtitle":
            draw_rich_text(canvas, draw, sx, sy, sw, data, f_fval, f_fval_b, body_color, line_h * SCALE, cfg)
        elif kind == "field":
            draw.text((sx, sy), data["name"], font=f_fname, fill=heading_color)
            draw_rich_text(canvas, draw, sx, sy + label_h * SCALE, sw, data["value"], f_fval, f_fval_b, body_color, line_h * SCALE, cfg)
        elif kind == "logo":
            draw.rounded_rectangle((sx, sy, sx + sw - 1, sy + sh - 1), radius=4 * SCALE, fill=(17, 18, 20, 255))
            logo_im = load_logo_image(cfg)
            if logo_im is not None:
                pad = 3 * SCALE
                avail_w = max(8, sw - pad * 2)
                avail_h = max(8, sh - pad * 2)
                scale_f = min(avail_w / logo_im.width, avail_h / logo_im.height)
                nw = max(1, int(round(logo_im.width * scale_f)))
                nh = max(1, int(round(logo_im.height * scale_f)))
                resized = logo_im.resize((nw, nh), Image.LANCZOS)
                lx = sx + (sw - nw) // 2
                ly = sy + (sh - nh) // 2
                canvas.paste(resized, (lx, ly), resized)
        elif kind == "cover":
            cov_im = load_cover_image(cfg, reg)
            if cov_im is not None:
                resized = cov_im.resize((sw, sh), Image.LANCZOS)
                rounded = round_corners(resized, 6 * SCALE)
                canvas.paste(rounded, (sx, sy), rounded)

    cur_fy = foot_y
    if dns_line:
        if ":" in dns_line:
            lbl_part, ip_part = dns_line.split(":", 1)
            lbl_str = lbl_part.strip() + ": "
            ip_str = ip_part.strip()
        else:
            lbl_str = "DNS: "
            ip_str = dns_line
        sx = pad_l * SCALE
        sy = cur_fy * SCALE
        draw.text((sx, sy + 1 * SCALE), lbl_str, font=f_fname, fill=(242, 243, 245, 255))
        lb_box = draw.textbbox((0, 0), lbl_str, font=f_fname)
        lx_off = sx + (lb_box[2] - lb_box[0])
        ip_box = draw.textbbox((0, 0), ip_str, font=f_fname)
        ip_w = ip_box[2] - ip_box[0]
        pill_x1 = lx_off
        pill_y1 = sy - 1 * SCALE
        pill_x2 = lx_off + ip_w + 12 * SCALE
        pill_y2 = sy + 16 * SCALE
        draw.rounded_rectangle((pill_x1, pill_y1, pill_x2, pill_y2), radius=4 * SCALE, fill=(30, 31, 34, 255), outline=(63, 65, 71, 255), width=1)
        draw.text((lx_off + 6 * SCALE, sy + 1 * SCALE), ip_str, font=f_fname, fill=(242, 243, 245, 255))
        cur_fy += 20
    if has_ts or foot_text:
        ft_label = foot_text if foot_text else ts_display
        if sfos and has_ts and not foot_text:
            started_lbl = "Started: "
            draw.text((pad_l * SCALE, cur_fy * SCALE), started_lbl, font=f_foot_b, fill=footer_color)
            sb_box = draw.textbbox((0, 0), started_lbl, font=f_foot_b)
            draw.text((pad_l * SCALE + (sb_box[2] - sb_box[0]), cur_fy * SCALE), ft_label, font=f_foot, fill=footer_color)
        else:
            draw.text((pad_l * SCALE, cur_fy * SCALE), ft_label, font=f_foot, fill=footer_color)

    # Preserve the sampled SFOS text colors, including along glyph edges.
    if not sfos:
        canvas = ImageEnhance.Contrast(canvas).enhance(1.08)
        canvas = canvas.filter(ImageFilter.UnsharpMask(radius=0.7, percent=110, threshold=2))
    canvas.save(out_path, "PNG", optimize=True)
    return 0

def render_cover_canvas(in_path, out_path):
    with open(in_path, "r", encoding="utf-8") as f:
        blob = f.read()
    sep = "\n---PAYLOAD---\n"
    if sep not in blob:
        return 1
    spec_text, payload_text = blob.split(sep, 1)
    cfg = parse_card_spec(spec_text)
    payload = json.loads(payload_text)
    embeds = payload.get("embeds") or []
    reg = cover_region(embeds[0] if embeds else {})
    cov_im = load_cover_image(cfg, reg)
    if cov_im is None:
        return 1
    cov_w = max(48, min(320, int(cfg.get("cover_w", 136))))
    cov_h = max(48, min(420, int(cfg.get("cover_h", 192))))
    free_map = parse_free_map(cfg.get("free_layout", ""))
    # Discord displays embed.image up to 400px wide; use 400px base width (scaled 2x = 800px) so cov_w maps 1:1!
    BASE_W = 400
    S = 2
    W = BASE_W * S
    H = cov_h * S
    sw = min(W, cov_w * S)
    sh = cov_h * S
    resized = cov_im.resize((sw, sh), Image.LANCZOS)
    rounded = round_corners(resized, 6 * S)
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    if "art_cover" in free_map:
        # Map 520px preview X to 400px embed image width
        fx = int(round((free_map["art_cover"]["x"] / float(CARD_W)) * BASE_W)) * S
        fx = max(0, min(W - sw, fx))
    else:
        fx = W - sw
    canvas.paste(rounded, (fx, 0), rounded)
    canvas.save(out_path, "PNG", optimize=True)
    return 0

if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "--cover-canvas":
        try:
            sys.exit(render_cover_canvas(sys.argv[2], sys.argv[3]))
        except Exception as e:
            sys.stderr.write(f"render_cover_canvas error: {e}\n")
            sys.exit(1)
    if len(sys.argv) < 3:
        sys.exit(1)
    try:
        sys.exit(render_card(sys.argv[1], sys.argv[2]))
    except Exception as e:
        sys.stderr.write(f"render_discord_card error: {e}\n")
        sys.exit(1)
