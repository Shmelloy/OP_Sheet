import io
import os
import tempfile
import time
import unittest
import wave
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

from PIL import Image, ImageDraw

from fastapi.testclient import TestClient

import OP
from request_signing import WINDOW_SECONDS, sign_request, signed_headers


class SheetMusicTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {"NOTES_DB": str(Path(folder) / "notes.db")}))
        OP.sessions.clear()
        OP.user_keys.clear()
        self.client = self.enterContext(TestClient(OP.app))
        self.alice = {"username": "alice", "password": "Nota-2026"}
        self.bob = {"username": "bob", "password": "Score-2026"}

    def register(self, account=None):
        reply = self.client.post("/register", json=account or self.alice)
        self.assertEqual(reply.status_code, 201, reply.text)
        return reply.json()

    def build_signed(self, key, method="GET", path="/scores", **kwargs):
        request = self.client.build_request(method, path, **kwargs)
        raw_path, _, query = request.url.raw_path.partition(b"?")
        request.headers.update(
            signed_headers(
                **key,
                method=method,
                raw_path=raw_path,
                query=query,
                body=request.content,
                content_type=request.headers.get("content-type", ""),
            )
        )
        return request

    def send_signed(self, key, method="GET", path="/scores", **kwargs):
        return self.client.send(self.build_signed(key, method, path, **kwargs))

    def create_score(self, key, instrument="Фортепиано"):
        reply = self.send_signed(
            key, "POST", json={"title": "Вальс", "instrument": instrument, "author": "Шопен"}
        )
        self.assertEqual(reply.status_code, 201, reply.text)
        return reply.json()

    def test_a01_register(self):
        key = self.register()
        self.assertRegex(key["api_key"], r"^[0-9a-f]{64}$")
        self.assertRegex(key["key_id"], r"^[0-9a-f]{32}$")
        with OP.database() as db:
            stored = db.execute("SELECT password_hash FROM users WHERE username = 'alice'").fetchone()[0]
        self.assertRegex(stored, r"^[0-9a-f]{32}:[0-9a-f]{64}$")
        self.assertEqual(self.send_signed(key).json(), [])

    def test_a02_duplicate_registration(self):
        key = self.register()
        self.assertEqual(self.client.post("/register", json=self.alice).status_code, 400)
        self.assertEqual(self.send_signed(key).status_code, 200)

    def test_a03_login_rotates_key(self):
        old_key = self.register()
        reply = self.client.post("/login", json=self.alice)
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(reply.headers["cache-control"], "no-store")
        new_key = reply.json()
        self.assertNotEqual(old_key["api_key"], new_key["api_key"])
        self.assertEqual(self.send_signed(old_key).status_code, 401)
        self.assertEqual(self.send_signed(new_key).status_code, 200)

    def test_a04_bad_credentials(self):
        key = self.register()
        for account in (self.alice | {"password": "wrong"}, self.bob):
            with self.subTest(account=account):
                self.assertEqual(self.client.post("/login", json=account).status_code, 401)
        self.assertEqual(self.send_signed(key).status_code, 200)

    def test_a05_change_password_rotates_key(self):
        key = self.register()
        data = {"old_password": self.alice["password"], "new_password": "Nota-2027"}
        reply = self.send_signed(key, "PATCH", "/password", json=data)
        self.assertEqual(reply.status_code, 200)
        self.assertEqual(self.send_signed(key).status_code, 401)
        self.assertEqual(self.send_signed(reply.json()).status_code, 200)
        self.assertEqual(self.client.post("/login", json=self.alice).status_code, 401)
        account = self.alice | {"password": data["new_password"]}
        self.assertEqual(self.client.post("/login", json=account).status_code, 200)

    def test_a06_wrong_old_password(self):
        key = self.register()
        data = {"old_password": "wrong", "new_password": "Nota-2027"}
        self.assertEqual(self.send_signed(key, "PATCH", "/password", json=data).status_code, 401)
        self.assertEqual(self.send_signed(key).status_code, 200)
        self.assertEqual(self.client.post("/login", json=self.alice).status_code, 200)

    def test_a07_logout(self):
        key = self.register()
        self.assertEqual(self.send_signed(key, "POST", "/logout").status_code, 200)
        self.assertEqual(self.send_signed(key).status_code, 401)

    def test_s01_fresh_signatures_and_replay(self):
        key = self.register()
        first = self.build_signed(key)
        second = self.build_signed(key)
        self.assertNotEqual(first.headers["Token"], second.headers["Token"])
        self.assertEqual(self.client.send(first).status_code, 200)
        self.assertEqual(self.client.send(first).status_code, 401)
        self.assertEqual(self.client.send(second).status_code, 200)

    def test_s02_missing_headers(self):
        key = self.register()
        for header in ("Token", "X-Key-Id", "X-Timestamp", "X-Nonce"):
            with self.subTest(header=header):
                request = self.build_signed(key)
                del request.headers[header]
                self.assertEqual(self.client.send(request).status_code, 401)

    def test_s03_unknown_key_wrong_secret_and_bad_headers(self):
        key = self.register()
        for changed in (key | {"key_id": "0" * 32}, key | {"api_key": "0" * 64}):
            self.assertEqual(self.send_signed(changed).status_code, 401)
        for header, value in (("Token", "invalid"), ("X-Nonce", "-"), ("X-Timestamp", "abc")):
            with self.subTest(header=header):
                request = self.build_signed(key)
                request.headers[header] = value
                self.assertEqual(self.client.send(request).status_code, 401)

    def test_s04_expired_or_future_signature(self):
        key = self.register()
        for offset in (-WINDOW_SECONDS - 10, WINDOW_SECONDS + 10):
            with self.subTest(offset=offset):
                request = self.build_signed(key)
                timestamp = str(int(time.time()) + offset)
                request.headers["X-Timestamp"] = timestamp
                request.headers["Token"] = sign_request(
                    **key, method="GET", raw_path=b"/scores", query=b"", body=b"",
                    content_type="", timestamp=timestamp, nonce=request.headers["X-Nonce"],
                )
                self.assertEqual(self.client.send(request).status_code, 401)

    def test_s05_changed_body(self):
        key = self.register()
        original = self.build_signed(key, "POST", json={"title": "A"})
        changed = self.client.build_request("POST", "/scores", json={"title": "B"})
        changed.headers.update(original.headers)
        self.assertEqual(self.client.send(changed).status_code, 401)
        self.assertEqual(self.send_signed(key).json(), [])
        self.assertEqual(self.client.send(original).status_code, 201)

    def test_s06_changed_method_path_query_and_content_type(self):
        key = self.register()
        for method, path, wrong_method, wrong_path in (
            ("GET", "/scores", "POST", "/scores"),
            ("GET", "/scores/1", "GET", "/scores/2"),
            ("GET", "/scores?instrument=piano", "GET", "/scores?instrument=guitar"),
        ):
            with self.subTest(path=path, altered=wrong_path, method=wrong_method):
                original = self.build_signed(key, method, path)
                changed = self.client.build_request(wrong_method, wrong_path, headers=original.headers)
                self.assertEqual(self.client.send(changed).status_code, 401)
        request = self.build_signed(key, "POST", json={"title": "A"})
        request.headers["Content-Type"] = "text/plain"
        self.assertEqual(self.client.send(request).status_code, 401)

    def test_n01_create_and_read_score(self):
        key = self.register()
        score = self.create_score(key)
        self.assertEqual(score["owner"], "alice")
        self.assertEqual(score["title"], "Вальс")
        self.assertEqual(self.send_signed(key, path=f"/scores/{score['id']}").json(), score)

    def test_n02_filter_by_instrument(self):
        key = self.register()
        piano = self.create_score(key)
        self.create_score(key, "Гитара")
        self.assertEqual(self.send_signed(key, params={"instrument": "фортепиано"}).json(), [piano])
        self.assertEqual(self.send_signed(key, params={"instrument": "Скрипка"}).json(), [])

    def test_n03_update_score(self):
        key = self.register()
        score = self.create_score(key)
        path = f"/scores/{score['id']}"
        patch = self.send_signed(key, "PATCH", path, json={"title": "Новый вальс"})
        self.assertEqual(patch.status_code, 200)
        self.assertEqual(patch.json(), score | {"title": "Новый вальс"})
        self.assertEqual(self.send_signed(key, path=path).json(), patch.json())

    def test_n04_delete_score(self):
        key = self.register()
        score = self.create_score(key)
        path = f"/scores/{score['id']}"
        self.assertEqual(self.send_signed(key, "DELETE", path).status_code, 200)
        self.assertEqual(self.send_signed(key, path=path).status_code, 404)
        self.assertEqual(self.send_signed(key).json(), [])

    def test_n05_other_users_scores_are_private(self):
        alice_key = self.register()
        bob_key = self.register(self.bob)
        score = self.create_score(alice_key)
        bob_score = self.create_score(bob_key)
        path = f"/scores/{score['id']}"
        self.assertEqual(self.send_signed(bob_key).json(), [bob_score])
        self.assertEqual(self.send_signed(bob_key, path=path).status_code, 404)
        self.assertEqual(self.send_signed(bob_key, "PATCH", path, json={"title": "B"}).status_code, 404)
        self.assertEqual(self.send_signed(bob_key, "DELETE", path).status_code, 404)
        self.assertEqual(self.send_signed(alice_key, path=path).json(), score)

    def test_n06_invalid_score_data(self):
        key = self.register()
        reply = self.send_signed(key, "POST", json={"instrument": "Гитара"})
        self.assertEqual(reply.status_code, 422)
        self.assertEqual(self.send_signed(key).json(), [])

    def test_n07_cleared_instrument_is_excluded_by_filter(self):
        key = self.register()
        score = self.create_score(key)
        path = f"/scores/{score['id']}"
        reply = self.send_signed(key, "PATCH", path, json={"instrument": None})
        self.assertEqual(reply.status_code, 200)
        self.assertIsNone(reply.json()["instrument"])
        self.assertEqual(self.send_signed(key, params={"instrument": "Фортепиано"}).json(), [])

    def test_n08_out_of_range_score_id_returns_validation_error(self):
        key = self.register()
        score = self.create_score(key)
        invalid_id = 10**20
        for method, resource, options in (
            ("GET", "", {}),
            ("GET", "/original", {}),
            ("PATCH", "", {"json": {"title": "Новое название"}}),
            ("DELETE", "", {}),
        ):
            with self.subTest(method=method, resource=resource):
                reply = self.send_signed(key, method, f"/scores/{invalid_id}{resource}", **options)
                self.assertEqual(reply.status_code, 422)
        self.assertEqual(self.send_signed(key, path=f"/scores/{score['id']}").json(), score)

    def test_a08_invalid_password_is_not_reflected_in_response(self):
        invalid = "Demo-Invalid-Value-" * 20
        for path in ("/register", "/login"):
            with self.subTest(path=path):
                reply = self.client.post(path, json=self.alice | {"password": invalid})
                self.assertEqual(reply.status_code, 422)
                self.assertNotIn(invalid, reply.text)
        key = self.register()
        reply = self.send_signed(
            key, "PATCH", "/password",
            json={"old_password": self.alice["password"], "new_password": invalid},
        )
        self.assertEqual(reply.status_code, 422)
        self.assertNotIn(invalid, reply.text)

    @staticmethod
    def score_file(kind="PNG", has_notes=True):
        image = Image.new("RGB", (540, 200), "white")
        draw = ImageDraw.Draw(image)
        if has_notes:
            for y in range(60, 141, 20):
                draw.line((30, y, 510, y), fill="black", width=2)
            for x, y in ((150, 160), (230, 150), (310, 140), (390, 130)):
                if y == 160:
                    draw.line((x - 15, y, x + 15, y), fill="black", width=2)
                draw.ellipse((x - 11, y - 7, x + 11, y + 7), fill="black")
                draw.line((x + 10, y, x + 10, y - 55), fill="black", width=2)
        output = io.BytesIO()
        image.save(output, format=kind)
        return output.getvalue()

    def upload(self, key, kind="PNG", content=None, **params):
        mime = {"PNG": "image/png", "JPEG": "image/jpeg", "PDF": "application/pdf"}
        return self.send_signed(
            key, "POST", "/scores/upload",
            params={"title": "Упражнение", **params},
            headers={"Content-Type": mime[kind]},
            content=self.score_file(kind) if content is None else content,
        )

    def test_f01_recognizes_png_jpeg_and_pdf(self):
        key = self.register()
        for kind in ("PNG", "JPEG", "PDF"):
            with self.subTest(kind=kind):
                reply = self.upload(key, kind)
                self.assertEqual(reply.status_code, 201, reply.text)
                score = reply.json()
                self.assertEqual(score["status"], "ready")
                path = f"/scores/{score['id']}/notes"
                self.assertEqual(
                    [(note["midi"], note["beats"]) for note in self.send_signed(key, path=path).json()],
                    [(60, 1), (62, 1), (64, 1), (65, 1)],
                )

    def test_f02_invalid_files_are_not_saved(self):
        key = self.register()
        for data in (b"", b"plain text", self.score_file("JPEG")):
            with self.subTest(length=len(data)):
                self.assertEqual(self.upload(key, content=data).status_code, 415)
        self.assertEqual(self.send_signed(key).json(), [])

    def test_f03_upload_size_limit(self):
        key = self.register()
        sample = self.score_file()
        limit = 16384
        with patch.object(OP, "MAX_UPLOAD_BYTES", limit, create=True):
            for size, status in ((limit - 1, 201), (limit, 201), (limit + 1, 413)):
                with self.subTest(size=size):
                    data = sample + bytes(size - len(sample))
                    self.assertEqual(self.upload(key, content=data).status_code, status)
        self.assertEqual(len(self.send_signed(key).json()), 2)

    def test_f05_readable_file_without_notes_keeps_original(self):
        key = self.register()
        original = self.score_file(has_notes=False)
        reply = self.upload(key, content=original)
        self.assertEqual(reply.status_code, 201)
        score = reply.json()
        self.assertEqual(score["status"], "unrecognized")
        path = f"/scores/{score['id']}"
        self.assertEqual(self.send_signed(key, path=path + "/notes").status_code, 409)
        self.assertEqual(self.send_signed(key, path=path + "/original").content, original)

    def test_f06_musicxml_and_wave(self):
        key = self.register()
        upload = self.upload(key)
        self.assertEqual(upload.status_code, 201, upload.text)
        path = f"/scores/{upload.json()['id']}"
        xml = self.send_signed(key, path=path + "/musicxml")
        self.assertEqual(xml.status_code, 200)
        root = ElementTree.fromstring(xml.content)
        self.assertEqual([node.text for node in root.findall(".//step")], ["C", "D", "E", "F"])
        self.assertEqual([node.text for node in root.findall(".//duration")], ["1"] * 4)
        preview = self.send_signed(key, path=path + "/preview")
        self.assertEqual(preview.status_code, 200)
        with Image.open(io.BytesIO(preview.content)) as image:
            self.assertEqual(image.format, "PNG")
            self.assertLess(image.convert("L").getextrema()[0], 100)
        audio = self.send_signed(key, path=path + "/wav")
        self.assertEqual(audio.status_code, 200)
        with wave.open(io.BytesIO(audio.content)) as stream:
            self.assertEqual(stream.getnframes(), 2 * stream.getframerate())
            self.assertTrue(any(stream.readframes(400)))

    def test_f08_history_and_file_isolation(self):
        alice = self.register()
        bob = self.register(self.bob)
        upload = self.upload(alice)
        self.assertEqual(upload.status_code, 201, upload.text)
        score = upload.json()
        for resource in ("original", "notes", "musicxml", "wav"):
            reply = self.send_signed(bob, path=f"/scores/{score['id']}/{resource}")
            self.assertEqual(reply.status_code, 404)
        bob_score = self.create_score(bob)
        alice_history = self.send_signed(alice, path="/history").json()
        self.assertEqual(alice_history[0]["score_id"], score["id"])
        self.assertEqual(self.send_signed(alice, "DELETE", "/history").status_code, 200)
        self.assertEqual(self.send_signed(alice, path="/history").json(), [])
        self.assertEqual(self.send_signed(bob, path="/history").json()[0]["score_id"], bob_score["id"])
        self.assertEqual(self.send_signed(alice, path=f"/scores/{score['id']}/original").status_code, 200)
        self.assertEqual(self.send_signed(alice, path="/history").json()[0]["action"], "Скачивание оригинала")

    def test_f11_signature_changes_for_another_upload(self):
        key = self.register()
        original = self.score_file()
        headers = {"Content-Type": "image/png"}
        request = self.build_signed(key, method="POST", path="/scores/upload", params={"title": "A"},
                                    headers=headers, content=original)
        edited = self.client.build_request("POST", "/scores/upload", params={"title": "B"},
                                           headers=request.headers, content=original)
        self.assertEqual(self.client.send(edited).status_code, 401)
        self.assertEqual(self.client.send(request).status_code, 201)
        self.assertEqual(self.client.send(request).status_code, 401)

    def test_f09_records_survive_new_process_sessions(self):
        key = self.register()
        original = self.score_file()
        upload = self.upload(key, content=original)
        self.assertEqual(upload.status_code, 201, upload.text)
        path = f"/scores/{upload.json()['id']}"
        OP.sessions.clear()
        self.assertEqual(self.send_signed(key).status_code, 401)
        key = self.client.post("/login", json=self.alice).json()
        self.assertEqual(self.send_signed(key, path=path + "/original").content, original)
        self.assertEqual(len(self.send_signed(key, path=path + "/notes").json()), 4)
        self.assertTrue(self.send_signed(key, path="/history").json())

    def test_f10_console_login_menu_logout(self):
        from client import NotesClient, run_menu

        choices = iter(("1", "alice", "2", "", "5", "0"))
        output = []
        client = NotesClient(self.client)
        run_menu(client, read=lambda _: next(choices), secret=lambda _: "Nota-2026", write=output.append)
        self.assertIn("Каталог пуст.", output)
        self.assertEqual(output.count("1. Регистрация"), 2)
        self.assertIsNone(client.key)

    def test_f12_console_commands_use_separate_plain_lines(self):
        from client import NotesClient, run_menu

        self.create_score(self.register())
        choices = iter(("2", "alice", "3", "1", "0", "0"))
        output = []
        run_menu(NotesClient(self.client), read=lambda _: next(choices),
                 secret=lambda _: self.alice["password"], write=output.append)
        for line in (
            "1. Загрузить PDF или скан",
            "2. Каталог",
            "3. Открыть карточку",
            "4. История",
            "5. Выйти из учётной записи",
            "6. Сменить пароль",
            "1. Редактировать",
            "3. Партитура",
            "5. Скачать",
        ):
            self.assertIn(line, output)
        self.assertTrue(all(not any(c in line for c in ("\u2014", "\x1b")) for line in output))


if __name__ == "__main__":
    unittest.main()
