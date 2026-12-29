"""Сервер приложения «Хранилище нот». Запуск: python OP.py."""
import argparse
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
import wave
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated
from xml.etree import ElementTree as ET

import numpy as np
import pypdfium2 as pdfium
from fastapi import Depends, FastAPI, Header, HTTPException, Path as APIPath, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from PIL import Image, ImageDraw
from pydantic import BaseModel, Field, field_validator
from starlette.concurrency import run_in_threadpool

from request_signing import WINDOW_SECONDS, sign_request

MAX_UPLOAD_BYTES = 8 * 1024 * 1024
MAX_PIXELS = 8_000_000
MAX_PAGES = 5
MAX_NOTES = 240
MEDIA_TYPES = {"image/png": "PNG", "image/jpeg": "JPEG", "application/pdf": "PDF"}
PDF_LOCK = threading.Lock()
SCORE_COLUMNS = "id, owner, title, instrument, author, description, status"
ScoreId = Annotated[int, APIPath(ge=1, le=2**63 - 1)]


class LimitedBodyRoute(APIRoute):
    def get_route_handler(self):
        handle = super().get_route_handler()

        async def limited(request: Request):
            limit = MAX_UPLOAD_BYTES if self.path == "/scores/upload" else 65536
            received = 0

            async def receive():
                nonlocal received
                message = await request.receive()
                received += len(message.get("body", b""))
                if received > limit:
                    raise HTTPException(413, "Превышен допустимый размер запроса")
                return message

            return await handle(Request(request.scope, receive))

        return limited


app = FastAPI(title="Хранилище нот", redirect_slashes=False)
app.router.route_class = LimitedBodyRoute


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, exception: RequestValidationError):
    details = [
        {field: error[field] for field in ("loc", "msg", "type")}
        for error in exception.errors()
    ]
    return JSONResponse({"detail": details}, status_code=422)


@dataclass
class Session:
    username: str
    api_key: str
    used_nonces: dict[str, int] = field(default_factory=dict)


sessions: dict[str, Session] = {}
user_keys: dict[str, str] = {}


class ScoreCreate(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    instrument: str = Field(default="", max_length=100)
    author: str = Field(default="", max_length=100)
    description: str = Field(default="", max_length=1000)

    @field_validator("title")
    @classmethod
    def nonblank_title(cls, title):
        if not title.strip():
            raise ValueError("Введите название")
        return title.strip()


class ScoreUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=160)
    instrument: str | None = Field(default=None, max_length=100)
    author: str | None = Field(default=None, max_length=100)
    description: str | None = Field(default=None, max_length=1000)

    @field_validator("title")
    @classmethod
    def valid_title(cls, title):
        if not title or not title.strip():
            raise ValueError("Введите название")
        return title.strip()


class AuthRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(BaseModel):
    old_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


@contextmanager
def database():
    path = Path(os.environ.get("NOTES_DB") or Path(__file__).with_name("data") / "notes.sqlite3")
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY, password_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner TEXT NOT NULL REFERENCES users(username),
                title TEXT NOT NULL, instrument TEXT, author TEXT, description TEXT,
                status TEXT NOT NULL, media_type TEXT, original BLOB, notes TEXT
            );
            CREATE INDEX IF NOT EXISTS scores_owner ON scores(owner, id);
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner TEXT NOT NULL REFERENCES users(username),
                score_id INTEGER, action TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS history_owner ON history(owner, id);
        """)
        with db:
            yield db


def log_event(db, username, action, score_id=None):
    created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute(
        "INSERT INTO history(owner, score_id, action, created_at) VALUES (?, ?, ?, ?)",
        (username, score_id, action, created_at),
    )


def hash_password(password, salt=None):
    salt = secrets.token_bytes(16) if salt is None else salt
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return f"{salt.hex()}:{digest.hex()}"


def matches_password(password, stored):
    salt = bytes.fromhex(stored.split(":", 1)[0])
    return hmac.compare_digest(stored, hash_password(password, salt))


def revoke_session(username):
    sessions.pop(user_keys.pop(username, None), None)


def issue_session(username, response):
    revoke_session(username)
    key_id = secrets.token_hex(16)
    api_key = secrets.token_hex(32)
    user_keys[username] = key_id
    sessions[key_id] = Session(username, api_key)
    response.headers["Cache-Control"] = "no-store"
    return {"key_id": key_id, "api_key": api_key}


async def get_current_user(
    request: Request,
    token: str = Header(default=""),
    x_key_id: str = Header(default=""),
    x_timestamp: str = Header(default=""),
    x_nonce: str = Header(default=""),
):
    unauthorized = HTTPException(401, "Подпись запроса или сеанс недействительны")
    if (
        not re.fullmatch(r"[0-9a-f]{32}", token)
        or not re.fullmatch(r"[0-9a-f]{32}", x_nonce)
        or not re.fullmatch(r"[0-9]{1,12}", x_timestamp)
    ):
        raise unauthorized
    body = await request.body()
    now = int(time.time())
    timestamp = int(x_timestamp)
    session = sessions.get(x_key_id)
    if session is None or abs(now - timestamp) > WINDOW_SECONDS:
        raise unauthorized
    raw_path = request.scope.get("raw_path", request.scope["path"].encode("utf-8"))
    expected = sign_request(
        session.api_key, x_key_id, request.method, raw_path, request.scope["query_string"],
        body, request.headers.get("content-type", ""), x_timestamp, x_nonce,
    )
    if not hmac.compare_digest(token, expected):
        raise unauthorized
    session.used_nonces = {
        nonce: expiry for nonce, expiry in session.used_nonces.items() if expiry >= now
    }
    if x_nonce in session.used_nonces:
        raise unauthorized
    session.used_nonces[x_nonce] = timestamp + WINDOW_SECONDS
    return session.username


@app.post("/register", status_code=201)
async def register(data: AuthRequest, response: Response):
    password_hash = await run_in_threadpool(hash_password, data.password)
    with database() as db:
        result = db.execute(
            "INSERT OR IGNORE INTO users VALUES (?, ?)", (data.username, password_hash)
        )
        if result.rowcount != 1:
            raise HTTPException(400, "Пользователь уже существует")
    return issue_session(data.username, response)


@app.post("/login")
async def login(data: AuthRequest, response: Response):
    with database() as db:
        user = db.execute(
            "SELECT password_hash FROM users WHERE username = ?", (data.username,)
        ).fetchone()
    if user is None or not await run_in_threadpool(matches_password, data.password, user[0]):
        raise HTTPException(401, "Неверный логин или пароль")
    with database() as db:
        current = db.execute(
            "SELECT password_hash FROM users WHERE username = ?", (data.username,)
        ).fetchone()
        if current[0] != user[0]:
            raise HTTPException(401, "Неверный логин или пароль")
    return issue_session(data.username, response)


@app.patch("/password")
async def change_password(
    data: PasswordChange, response: Response, username: str = Depends(get_current_user)
):
    with database() as db:
        previous = db.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()[0]
    if not await run_in_threadpool(matches_password, data.old_password, previous):
        raise HTTPException(401, "Неверный прежний пароль")
    updated = await run_in_threadpool(hash_password, data.new_password)
    with database() as db:
        result = db.execute(
            "UPDATE users SET password_hash = ? WHERE username = ? AND password_hash = ?",
            (updated, username, previous),
        )
        if result.rowcount != 1:
            raise HTTPException(409, "Пароль уже изменён")
        log_event(db, username, "Смена пароля")
    return issue_session(username, response)


@app.post("/logout")
async def logout(username: str = Depends(get_current_user)):
    revoke_session(username)
    return {"detail": "Сеанс завершён"}


def owned_score(db, score_id, username, columns=SCORE_COLUMNS):
    row = db.execute(
        f"SELECT {columns} FROM scores WHERE id = ? AND owner = ?", (score_id, username)
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Карточка не найдена")
    return row


def insert_score(db, metadata, username, media_type=None, original=None, notes=None):
    status = "metadata" if original is None else ("ready" if notes else "unrecognized")
    result = db.execute(
        """INSERT INTO scores(owner, title, instrument, author, description, status,
                              media_type, original, notes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (username, metadata.title, metadata.instrument, metadata.author, metadata.description,
         status, media_type, original, json.dumps(notes) if notes else None),
    )
    log_event(db, username, "Загрузка" if original is not None else "Создание карточки", result.lastrowid)
    return dict(owned_score(db, result.lastrowid, username))


@app.post("/scores", status_code=201)
async def create_score(data: ScoreCreate, username: str = Depends(get_current_user)):
    with database() as db:
        return insert_score(db, data, username)


@app.get("/scores")
async def list_scores(
    instrument: str | None = None, username: str = Depends(get_current_user)
):
    with database() as db:
        result = [
            dict(row) for row in db.execute(
                f"SELECT {SCORE_COLUMNS} FROM scores WHERE owner = ? ORDER BY id", (username,)
            )
        ]
        log_event(db, username, "Просмотр каталога")
    if instrument:
        result = [row for row in result if (row["instrument"] or "").casefold() == instrument.casefold()]
    return result


@app.post("/scores/upload", status_code=201)
async def upload_score(
    request: Request,
    title: str = Query(min_length=1, max_length=160),
    instrument: str = Query(default="", max_length=100),
    author: str = Query(default="", max_length=100),
    description: str = Query(default="", max_length=1000),
    username: str = Depends(get_current_user),
):
    if not title.strip():
        raise HTTPException(422, "Введите название")
    data = ScoreCreate(title=title, instrument=instrument, author=author, description=description)
    media_type = request.headers.get("content-type", "")
    kind = MEDIA_TYPES.get(media_type)
    if kind is None:
        raise HTTPException(415, "Допустимы PDF, PNG и JPEG")
    original = await request.body()
    try:
        notes = await run_in_threadpool(recognize, original, kind)
    except DocumentLimit:
        raise HTTPException(413, "Слишком много страниц или пикселей") from None
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError, pdfium.PdfiumError):
        raise HTTPException(415, "Файл повреждён или не соответствует заявленному формату") from None
    with database() as db:
        return insert_score(db, data, username, media_type, original, notes)


@app.get("/scores/{score_id}")
async def get_score(score_id: ScoreId, username: str = Depends(get_current_user)):
    with database() as db:
        score = dict(owned_score(db, score_id, username))
        log_event(db, username, "Просмотр карточки", score_id)
        return score


@app.patch("/scores/{score_id}")
async def update_score(score_id: ScoreId, data: ScoreUpdate, username: str = Depends(get_current_user)):
    changes = data.model_dump(exclude_unset=True)
    with database() as db:
        if changes:
            assignments = ", ".join(f"{name} = ?" for name in changes)
            db.execute(
                f"UPDATE scores SET {assignments} WHERE id = ? AND owner = ?",
                (*changes.values(), score_id, username),
            )
        score = dict(owned_score(db, score_id, username))
        if changes:
            log_event(db, username, "Редактирование", score_id)
        return score


@app.delete("/scores/{score_id}")
async def delete_score(score_id: ScoreId, username: str = Depends(get_current_user)):
    with database() as db:
        result = db.execute("DELETE FROM scores WHERE id = ? AND owner = ?", (score_id, username))
        if result.rowcount != 1:
            raise HTTPException(404, "Карточка не найдена")
        log_event(db, username, "Удаление", score_id)
    return {"detail": "Карточка удалена"}


@app.get("/history")
async def read_history(username: str = Depends(get_current_user)):
    with database() as db:
        return [
            dict(row) for row in db.execute(
                "SELECT id, score_id, action, created_at FROM history WHERE owner = ? ORDER BY id DESC",
                (username,),
            )
        ]


@app.delete("/history")
async def clear_history(username: str = Depends(get_current_user)):
    with database() as db:
        count = db.execute("DELETE FROM history WHERE owner = ?", (username,)).rowcount
    return {"deleted": count}


@app.get("/scores/{score_id}/{resource}")
async def score_resource(score_id: ScoreId, resource: str, username: str = Depends(get_current_user)):
    actions = {
        "notes": "Просмотр нот", "musicxml": "Экспорт MusicXML",
        "preview": "Получение изображения", "wav": "Получение WAV",
    }
    if resource != "original" and resource not in actions:
        raise HTTPException(404, "Ресурс не найден")
    with database() as db:
        if resource == "original":
            row = owned_score(db, score_id, username, "original, media_type")
            if row["original"] is None:
                raise HTTPException(404, "У карточки нет исходного файла")
            log_event(db, username, "Скачивание оригинала", score_id)
            return Response(row["original"], media_type=row["media_type"])
        row = owned_score(db, score_id, username, "title, notes")
    if not row["notes"]:
        raise HTTPException(409, "Распознанная партитура недоступна")
    notes = json.loads(row["notes"])
    if resource == "notes":
        result = notes
    elif resource == "musicxml":
        result = Response(make_musicxml(row["title"], notes), media_type="application/vnd.recordare.musicxml+xml")
    elif resource == "preview":
        result = Response(make_preview(notes), media_type="image/png")
    else:
        result = Response(await run_in_threadpool(make_wave, notes), media_type="audio/wav")
    with database() as db:
        log_event(db, username, actions[resource], score_id)
    return result


class DocumentLimit(ValueError):
    pass


def read_pages(data, kind):
    if kind != "PDF":
        with Image.open(io.BytesIO(data), formats=[kind]) as image:
            if image.width * image.height > MAX_PIXELS:
                raise DocumentLimit
            if getattr(image, "n_frames", 1) != 1:
                raise ValueError("Многостраничное изображение")
            # Белый фон нужен для PNG с альфа-каналом.
            rgba = image.convert("RGBA")
            background = Image.new("RGBA", rgba.size, "white")
            background.alpha_composite(rgba)
            return [background.convert("L")]
    if not data.startswith(b"%PDF-"):
        raise ValueError("Неверный заголовок PDF")
    pages = []
    with PDF_LOCK, closing(pdfium.PdfDocument(data)) as document:
        if not 1 <= len(document) <= MAX_PAGES:
            raise DocumentLimit
        for index in range(len(document)):
            with closing(document[index]) as page:
                width, height = page.get_size()
                if not (width > 0 and height > 0 and math.isfinite(width * height)):
                    raise ValueError("Неверный размер страницы")
                scale = min(3, math.sqrt((MAX_PIXELS - 10000) / (width * height)), 4096 / max(width, height))
                with closing(page.render(scale=scale)) as bitmap:
                    pages.append(bitmap.to_pil().convert("L"))
    return pages


def consecutive_groups(positions):
    return [group for group in np.split(positions, np.flatnonzero(np.diff(positions) > 1) + 1) if group.size]


def staff_systems(ink):
    # Нотный стан образуют пять длинных горизонтальных линий с равным шагом.
    rows = consecutive_groups(np.flatnonzero(ink.sum(axis=1) >= ink.shape[1] * 0.40))
    systems = []
    index = 0
    while index + 4 < len(rows):
        group = rows[index:index + 5]
        centers = [float(line.mean()) for line in group]
        gaps = np.diff(centers)
        spacing = float(np.median(gaps))
        if spacing >= 6 and np.all(abs(gaps - spacing) <= spacing * 0.18):
            systems.append((group, centers, spacing))
            index += 5
        else:
            index += 1
    return systems


def components(bitmap):
    height, width = bitmap.shape
    for y, x in zip(*np.nonzero(bitmap)):
        if not bitmap[y, x]:
            continue
        bitmap[y, x] = False
        pixels = [(int(y), int(x))]
        for cy, cx in pixels:
            for dy, dx in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                ny, nx = cy + dy, cx + dx
                if 0 <= ny < height and 0 <= nx < width and bitmap[ny, nx]:
                    bitmap[ny, nx] = False
                    pixels.append((ny, nx))
        yield np.asarray(pixels)


def find_heads(ink, rows, centers, spacing):
    top = max(0, int(centers[0] - 3 * spacing))
    bottom = min(ink.shape[0], int(centers[-1] + 3 * spacing) + 1)
    staff = ink[top:bottom]
    clean = staff.copy()
    for line in rows:
        first, last = int(line[0] - top), int(line[-1] - top)
        clean[first:last + 1] = staff[max(0, first - 1)] & staff[min(len(staff) - 1, last + 1)]
    # Вертикальный штиль узок, головка сохраняет широкий ряд пикселей.
    for row in clean:
        for run in consecutive_groups(np.flatnonzero(row)):
            if len(run) < max(2, spacing * 0.35):
                row[run] = False
    heads = []
    for pixels in components(clean):
        ys, xs = pixels.T
        height, width = np.ptp(ys) + 1, np.ptp(xs) + 1
        if not (0.40 * spacing <= height <= 1.30 * spacing and
                0.65 * spacing <= width <= 1.95 * spacing and
                len(pixels) >= 0.30 * height * width):
            continue
        y = float(np.mean(ys)) + top
        position = (centers[-1] - y) / (spacing / 2)
        step = round(position)
        if abs(position - step) > 0.33 or not -4 <= step <= 12:
            continue
        # Для четверти требуется прилегающий вертикальный штиль.
        reach = round(2.2 * spacing)
        up = staff[max(0, int(ys.min()) - reach):int(ys.min()), int(xs.max() - width / 3):int(xs.max()) + 2]
        down = staff[int(ys.max()) + 1:int(ys.max()) + 1 + reach, max(0, int(xs.min()) - 1):int(xs.min() + width / 3) + 1]
        if max(up.sum(axis=0).max(initial=0), down.sum(axis=0).max(initial=0)) < 1.45 * spacing:
            continue
        heads.append((float(np.mean(xs)), step))
    return sorted(heads)


def recognize(data, kind):
    notes = []
    for page in read_pages(data, kind):
        ink = np.asarray(page) < 128
        systems = staff_systems(ink)
        if not systems:
            return []
        for rows, centers, spacing in systems:
            heads = find_heads(ink, rows, centers, spacing)
            # Ноты в одном вертикальном столбце указывают на аккорд.
            if not heads or any(b[0] - a[0] < spacing * 0.65 for a, b in zip(heads, heads[1:])):
                return []
            for _, step in heads:
                octave, pitch = divmod(step + 2, 7)
                notes.append({"midi": 60 + octave * 12 + (0, 2, 4, 5, 7, 9, 11)[pitch], "beats": 1})
                if len(notes) > MAX_NOTES:
                    raise DocumentLimit
    return notes


def add_xml(parent, tag, text=None, **attrs):
    item = ET.SubElement(parent, tag, attrs)
    if text is not None:
        item.text = str(text)
    return item


def make_musicxml(title, notes):
    root = ET.Element("score-partwise", version="4.0")
    add_xml(add_xml(root, "work"), "work-title", title)
    part_list = add_xml(root, "part-list")
    add_xml(add_xml(part_list, "score-part", id="P1"), "part-name", "Melody")
    part = add_xml(root, "part", id="P1")
    for offset in range(0, len(notes), 4):
        measure = add_xml(part, "measure", number=str(offset // 4 + 1))
        if offset == 0:
            attrs = add_xml(measure, "attributes")
            add_xml(attrs, "divisions", 1)
            meter = add_xml(attrs, "time")
            add_xml(meter, "beats", 4)
            add_xml(meter, "beat-type", 4)
            clef = add_xml(attrs, "clef")
            add_xml(clef, "sign", "G")
            add_xml(clef, "line", 2)
        for note in notes[offset:offset + 4]:
            item = add_xml(measure, "note")
            pitch = add_xml(item, "pitch")
            octave, semitone = divmod(note["midi"], 12)
            add_xml(pitch, "step", "C D EF G A B"[semitone])
            add_xml(pitch, "octave", octave - 1)
            add_xml(item, "duration", note["beats"])
            add_xml(item, "type", "quarter")
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def make_wave(notes):
    sample_rate = 22050
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as audio:
        audio.setparams((1, 2, sample_rate, 0, "NONE", "not compressed"))
        for note in notes:
            length = int(sample_rate * note["beats"] / 2)
            frequency = 440 * 2 ** ((note["midi"] - 69) / 12)
            indexes = np.arange(length)
            envelope = np.minimum(1.0, np.minimum(indexes, length - 1 - indexes) / 220)
            signal = 12000 * envelope * np.sin(2 * np.pi * frequency * indexes / sample_rate)
            audio.writeframesraw(signal.astype("<i2").tobytes())
    return buffer.getvalue()


def make_preview(notes):
    width = 820
    per_row = 12
    height = 138
    systems = math.ceil(len(notes) / per_row)
    image = Image.new("RGB", (width, height * systems), "white")
    draw = ImageDraw.Draw(image)
    for start in range(0, len(notes), per_row):
        baseline = 90 + height * (start // per_row)
        for step in range(0, 9, 2):
            draw.line((38, baseline - step * 6, width - 25, baseline - step * 6), fill="black")
        draw.text((10, baseline - 31), "G", fill="black")
        for column, note in enumerate(notes[start:start + per_row]):
            octave, semitone = divmod(note["midi"] - 60, 12)
            step = 7 * octave + (0, 2, 4, 5, 7, 9, 11).index(semitone) - 2
            x = 75 + 61 * column
            y = baseline - 6 * step
            for ledger in range(-2, step - 1, -2) if step < 0 else range(10, step + 1, 2):
                draw.line((x - 11, baseline - 6 * ledger, x + 11, baseline - 6 * ledger), fill="black")
            draw.ellipse((x - 7, y - 4, x + 7, y + 4), fill="black")
            direction = -1 if step <= 4 else 1
            stem_x = x - direction * 6
            draw.line((stem_x, y, stem_x, y + direction * 31), fill="black", width=2)
    result = io.BytesIO()
    image.save(result, format="PNG")
    return result.getvalue()


if __name__ == "__main__":
    import uvicorn

    parser = argparse.ArgumentParser(description="Сервер хранилища нот")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    uvicorn.run(app, host="127.0.0.1", port=args.port)
