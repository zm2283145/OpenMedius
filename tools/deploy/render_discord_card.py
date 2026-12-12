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
    ("runtime", "Session Time"),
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
    "\U0001f7e2": ("1f7e2", (46, 204, 113)),   # 🟢
    "\U0001f7e1": ("1f7e1", (241, 196, 15)),   # 🟡
    "\U0001f534": ("1f534", (231, 76, 60)),    # 🔴
    "\U0001f465": ("1f465", (88, 101, 242)),   # 👥
    "\U0001f6ab": ("1f6ab", (231, 76, 60)),    # 🚫
    "\U0001f3ae": ("1f3ae", (155, 89, 182)),   # 🎮
    "\U0001f3c1": ("1f3c1", (236, 240, 241)),  # 🏁
}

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

def load_cover_image(cfg, reg):
    uri = cfg.get(f"image_{reg}", "")
    im = decode_data_uri(uri)
    if im is not None:
        return im
    local_cov = os.path.join(CACHE_DIR, f"sfos_cover_{reg}.png")
    if os.path.isfile(local_cov):
        try:
            return Image.open(local_cov).convert("RGBA")
        except Exception:
            pass
    # Also check right_<reg>.png and crop the right-aligned cover (x = 345..600)
    local_right = os.path.join(CACHE_DIR, f"sfos_right_{reg}.png")
    if os.path.isfile(local_right):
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
        r"(<:plat_img:[a-zA-Z0-9_-]+>|<a?:[a-zA-Z0-9_]+:\d{15,22}>|[\U0001f7e2\U0001f7e1\U0001f534\U0001f465\U0001f6ab\U0001f3ae\U0001f3c1]|\*\*[^*]+\*\*)"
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

def draw_rich_text(canvas, draw, x, y, max_w, text, font_reg, font_bold, color, line_h, cfg, dry_run=False):
    cur_y = y
    for raw_line in (text or "").split("\n"):
        tokens = tokenize_line(raw_line, cfg)
        cx = x
        ico_sz = int(round(line_h * 0.82))
        prev_was_icon = False
        for kind, val in tokens:
            if kind in ("twemoji", "discord_emoji", "plat_img"):
                if cx + ico_sz > x + max_w and cx > x:
                    cx = x
                    cur_y += line_h
                if not dry_run:
                    ico = None
                    if kind == "twemoji":
                        ico = get_twemoji_icon(val, ico_sz)
                    elif kind == "discord_emoji":
                        ico = fetch_cached_image(f"https://cdn.discordapp.com/emojis/{val}.png", f"emoji_{val}.png")
                        if ico is not None:
                            ico = ico.resize((ico_sz, ico_sz), Image.LANCZOS)
                    elif kind == "plat_img":
                        ico = decode_data_uri(cfg.get("plat_imgs", {}).get(val, ""))
                        if ico is not None:
                            ico = ico.resize((ico_sz, ico_sz), Image.LANCZOS)
                    if ico is not None:
                        iy = cur_y + max(0, (line_h - ico_sz) // 2)
                        canvas.paste(ico, (int(cx), int(iy)), ico)
                cx += ico_sz + int(4 * SCALE)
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
        out.append({
            "id": matched_id,
            "name": ename,
            "value": ef.get("value", ""),
            "inline": bool(ef.get("inline", True)),
        })
    return out

def render_card(in_path, out_path):
    with open(in_path, "r", encoding="utf-8") as f:
        blob = f.read()
    sep = "\n---PAYLOAD---\n"
    if sep not in blob:
        return 1
    spec_text, payload_text = blob.split(sep, 1)
    cfg = parse_card_spec(spec_text)
    payload = json.loads(payload_text)
    embeds = payload.get("embeds") or []
    if not embeds:
        return 1
    emb = embeds[0]

    color_int = int(emb.get("color", 3066993))
    accent_rgb = ((color_int >> 16) & 0xFF, (color_int >> 8) & 0xFF, color_int & 0xFF)
    title_str = emb.get("title", "")
    desc_str = emb.get("description", "")
    raw_fields = emb.get("fields") or []
    fields = assign_field_ids(raw_fields, cfg)

    reg = "us"
    if "(PAL)" in title_str:
        reg = "pal"
    elif "(NTSC-J)" in title_str or "Omega Virus" in title_str:
        reg = "jp"

    tmode = cfg.get("thumbnail_mode", "right_bottom")
    if tmode in ("split_logo", "bottom_right"):
        tmode = "right_bottom"
    cov_w = max(48, min(300, int(cfg.get("cover_w", 136))))
    cov_h = max(48, min(420, int(cfg.get("cover_h", 192))))
    log_w = max(48, min(260, int(cfg.get("logo_w", 104))))
    log_h = max(24, min(180, int(cfg.get("logo_h", 50))))
    free_map = parse_free_map(cfg.get("free_layout", ""))

    f_title = load_font(bold=True, size_px=15 * SCALE)
    f_desc = load_font(bold=False, size_px=13 * SCALE)
    f_fname = load_font(bold=True, size_px=12 * SCALE)
    f_fval = load_font(bold=False, size_px=13 * SCALE)
    f_fval_b = load_font(bold=True, size_px=13 * SCALE)
    f_foot = load_font(bold=False, size_px=11 * SCALE)

    dummy = Image.new("RGBA", (10, 10))
    ddraw = ImageDraw.Draw(dummy)

    pad_l = 18  # 4px border + 14px padding
    pad_r = 16
    pad_t = 12
    pad_b = 12
    full_w = CARD_W - pad_l - pad_r
    has_right_logo = bool(cfg.get("show_top_logo", True)) and (tmode in ("right_bottom", "right_both", "logo_top_cover_bottom", "logo_only"))
    has_right_cov = tmode in ("right_bottom", "right_both", "right")
    right_col_w = max(cov_w if has_right_cov else 0, log_w if has_right_logo else 0)
    main_w = full_w - (right_col_w + 16 if right_col_w > 0 else 0)
    title_max_w = full_w - ((right_col_w + 14) if (has_right_logo or tmode == "right") else 0)

    # First pass: compute layout positions in 1x (660px) coordinates
    draw_ops = []  # (kind, item_id, x, y, w, h, data)
    cur_y = pad_t

    order = [s.strip() for s in (cfg.get("section_order") or "title,subtitle,fields").split(",") if s.strip()]
    for sec in order:
        if sec == "title" and title_str:
            th = draw_rich_text(dummy, ddraw, 0, 0, title_max_w * SCALE, title_str, f_title, f_title, (242, 243, 245), 20 * SCALE, cfg, dry_run=True) // SCALE
            if "sec_title" not in free_map:
                draw_ops.append(("title", "sec_title", pad_l, cur_y, title_max_w, th, title_str))
                cur_y += th + 6
        elif sec == "subtitle" and desc_str:
            dh = draw_rich_text(dummy, ddraw, 0, 0, main_w * SCALE, desc_str, f_desc, f_fval_b, (219, 222, 225), 18 * SCALE, cfg, dry_run=True) // SCALE
            if "sec_subtitle" not in free_map:
                draw_ops.append(("subtitle", "sec_subtitle", pad_l, cur_y, main_w, dh, desc_str))
                cur_y += dh + 8
        elif sec == "fields":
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
                    fh = 16 + (draw_rich_text(dummy, ddraw, 0, 0, fw * SCALE, bf["value"], f_fval, f_fval_b, (219, 222, 225), 18 * SCALE, cfg, dry_run=True) // SCALE)
                    draw_ops.append(("field", "fld_" + bf["id"], pad_l, cur_y, fw, fh, bf))
                    cur_y += fh + 6
                else:
                    fx = pad_l + col_idx * (col_w + col_gap)
                    fh = 16 + (draw_rich_text(dummy, ddraw, 0, 0, col_w * SCALE, bf["value"], f_fval, f_fval_b, (219, 222, 225), 18 * SCALE, cfg, dry_run=True) // SCALE)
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
    # Right column: Game Logo centered over the right column at top-right beside Title, and Cover Art directly below Logo
    right_col_x = CARD_W - pad_r - right_col_w
    right_y = pad_t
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
            th = draw_rich_text(dummy, ddraw, 0, 0, w * SCALE, title_str, f_title, f_title, (242, 243, 245), 20 * SCALE, cfg, dry_run=True) // SCALE
            draw_ops.append(("title", fid, fx, fy, w, th, title_str))
        elif fid == "sec_subtitle" and desc_str:
            w = fw if fw > 40 else main_w
            dh = draw_rich_text(dummy, ddraw, 0, 0, w * SCALE, desc_str, f_desc, f_fval_b, (219, 222, 225), 18 * SCALE, cfg, dry_run=True) // SCALE
            draw_ops.append(("subtitle", fid, fx, fy, w, dh, desc_str))
        elif fid == "art_logo":
            if cfg.get("show_top_logo", True):
                draw_ops.append(("logo", fid, fx, fy, log_w, log_h, None))
        elif fid == "art_cover":
            draw_ops.append(("cover", fid, fx, fy, cov_w, cov_h, None))
        elif fid in by_id_field:
            bf = by_id_field[fid]
            w = fw if fw > 30 else (140 if bf["inline"] else 280)
            fh = 16 + (draw_rich_text(dummy, ddraw, 0, 0, w * SCALE, bf["value"], f_fval, f_fval_b, (219, 222, 225), 18 * SCALE, cfg, dry_run=True) // SCALE)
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
    ts_raw = (emb.get("timestamp") or "").strip()
    has_ts = bool(ts_raw)
    ts_display = ""
    if has_ts:
        try:
            dt = datetime.datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            hour12 = dt.hour % 12 or 12
            ampm = "AM" if dt.hour < 12 else "PM"
            ts_display = f"Today at {hour12}:{dt.minute:02d} {ampm} UTC"
        except Exception:
            ts_display = "Today"
    foot_h = (20 if dns_line else 0) + (16 if (has_ts or foot_text) else 0)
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

    # Card background (#2b2d31) with rounded corners and 4px left accent bar
    draw.rounded_rectangle((0, 0, W - 1, H - 1), radius=6 * SCALE, fill=(43, 45, 49, 255))
    accent_bar = Image.new("RGBA", (4 * SCALE, H), accent_rgb + (255,))
    bar_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(bar_mask).rounded_rectangle((0, 0, W - 1, H - 1), radius=6 * SCALE, fill=255)
    canvas.paste(accent_bar, (0, 0), bar_mask.crop((0, 0, 4 * SCALE, H)))

    # Execute draw_ops
    for kind, item_id, x, y, w, h, data in draw_ops:
        sx, sy, sw, sh = x * SCALE, y * SCALE, w * SCALE, h * SCALE
        if kind == "title":
            draw_rich_text(canvas, draw, sx, sy, sw, data, f_title, f_title, (242, 243, 245, 255), 20 * SCALE, cfg)
        elif kind == "subtitle":
            draw_rich_text(canvas, draw, sx, sy, sw, data, f_desc, f_fval_b, (219, 222, 225, 255), 18 * SCALE, cfg)
        elif kind == "field":
            draw.text((sx, sy), data["name"], font=f_fname, fill=(242, 243, 245, 255))
            draw_rich_text(canvas, draw, sx, sy + 16 * SCALE, sw, data["value"], f_fval, f_fval_b, (219, 222, 225, 255), 18 * SCALE, cfg)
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
        draw.text((pad_l * SCALE, cur_fy * SCALE), ft_label, font=f_foot, fill=(148, 155, 164, 255))

    # Boost contrast & crispness so rendered card text matches live Discord text vibrancy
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
    title_str = embeds[0].get("title", "") if embeds else ""
    reg = "us"
    if "(PAL)" in title_str:
        reg = "pal"
    elif "(NTSC-J)" in title_str or "Omega Virus" in title_str:
        reg = "jp"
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
    cov_im = ImageEnhance.Contrast(cov_im).enhance(1.06)
    resized = cov_im.resize((sw, sh), Image.LANCZOS).filter(ImageFilter.UnsharpMask(radius=0.6, percent=105, threshold=2))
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
