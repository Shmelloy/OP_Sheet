"""Консольный клиент «Хранилища нот». Запуск: python client.py."""
import argparse
import getpass
import os
import sys
import tempfile
from pathlib import Path

import httpx

from request_signing import signed_headers

FORMATS = {".pdf": "application/pdf", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}
EXTENSIONS = {"application/pdf": ".pdf", "image/png": ".png", "image/jpeg": ".jpg"}
STATUS = {"metadata": "без файла", "ready": "распознано", "unrecognized": "не распознано"}
FIELDS = {"title": "Название", "instrument": "Инструмент", "author": "Автор", "description": "Описание"}
MAX_UPLOAD_BYTES = 8 * 1024 * 1024


class NotesClient:
    def __init__(self, http):
        self.http = http
        self.key = None

    def request(self, method, path, *, public=False, **options):
        request = self.http.build_request(method, path, **options)
        if not public:
            if self.key is None:
                raise ValueError("Войдите в учётную запись.")
            raw_path, _, query = request.url.raw_path.partition(b"?")
            request.headers.update(signed_headers(
                **self.key, method=method, raw_path=raw_path, query=query,
                body=request.content, content_type=request.headers.get("content-type", ""),
            ))
        response = self.http.send(request)
        if not public and response.status_code == 401 and path != "/password":
            self.key = None
        response.raise_for_status()
        return response

    def authenticate(self, operation, username, password):
        self.key = self.request(
            "POST", "/" + operation, public=True, json={"username": username, "password": password}
        ).json()

    def change_password(self, old_password, new_password):
        self.key = self.request(
            "PATCH", "/password", json={"old_password": old_password, "new_password": new_password}
        ).json()

    def logout(self):
        try:
            self.request("POST", "/logout")
        finally:
            self.key = None

    def upload(self, file, metadata):
        media_type = FORMATS.get(file.suffix.lower())
        if media_type is None:
            raise ValueError("Выберите PDF, PNG или JPEG.")
        with file.open("rb") as stream:
            contents = stream.read(MAX_UPLOAD_BYTES + 1)
        if len(contents) > MAX_UPLOAD_BYTES:
            raise ValueError("Размер файла превышает 8 МиБ.")
        return self.request(
            "POST", "/scores/upload", params=metadata,
            content=contents, headers={"Content-Type": media_type},
        ).json()


def request_error(error):
    try:
        detail = error.response.json()["detail"]
    except (ValueError, KeyError, TypeError):
        detail = None
    if isinstance(detail, str):
        return detail
    if error.response.status_code == 422:
        return "Проверьте обязательные поля, допустимую длину текста и номер карточки."
    return f"Сервер вернул код {error.response.status_code}."


def print_card(card, write):
    write(f"Карточка {card['id']} ({STATUS[card['status']]})")
    for field, label in FIELDS.items():
        write(f"{label} – {card[field] or '–'}")


def read_card_id(read):
    number = read("Номер карточки: ").strip()
    if not number.isdecimal() or len(number) > 18 or int(number) < 1:
        raise ValueError("Введите положительный номер карточки.")
    return int(number)


def inspect_card(client, read, write):
    card_id = read_card_id(read)
    path = f"/scores/{card_id}"
    card = client.request("GET", path).json()
    print_card(card, write)
    write("1. Редактировать")
    write("2. Удалить")
    write("3. Партитура")
    write("4. Прослушать")
    write("5. Скачать")
    write("0. Назад")
    choice = read("Действие: ").strip()
    if choice == "1":
        write("Введите новые значения. Пустая строка сохраняет поле, знак - очищает необязательное поле.")
        changes = {}
        for field, label in FIELDS.items():
            value = read(label + ": ").strip()
            if value:
                changes[field] = "" if value == "-" and field != "title" else value
        if changes:
            print_card(client.request("PATCH", path, json=changes).json(), write)
    elif choice == "2":
        if read("Удалить карточку и файл? [д/н]: ").strip().casefold() == "д":
            client.request("DELETE", path)
            write("Карточка удалена.")
    elif choice == "3":
        names = {0: "до", 2: "ре", 4: "ми", 5: "фа", 7: "соль", 9: "ля", 11: "си"}
        notes = client.request("GET", path + "/notes").json()
        write(" ".join(f"{names[n['midi'] % 12]}{n['midi'] // 12 - 1}" for n in notes))
        if read("Открыть изображение партитуры? [д/н]: ").strip().casefold() == "д":
            image = client.request("GET", path + "/preview").content
            if os.name != "nt":
                raise ValueError("Открытие изображения доступно в Windows. PNG можно скачать через меню.")
            with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as stream:
                stream.write(image)
            os.startfile(stream.name)
    elif choice == "4":
        if os.name != "nt":
            raise ValueError("Встроенное воспроизведение доступно в Windows. WAV можно скачать через меню.")
        import winsound

        try:
            audio = client.request("GET", path + "/wav").content
            winsound.PlaySound(audio, winsound.SND_MEMORY)
        except RuntimeError:
            write("Устройство вывода звука недоступно. WAV можно скачать через меню.")
    elif choice == "5":
        formats = {"1": ("original", ""), "2": ("musicxml", ".musicxml"),
                   "3": ("wav", ".wav"), "4": ("preview", ".png")}
        write("1. Оригинал")
        write("2. MusicXML")
        write("3. WAV")
        write("4. PNG")
        option = read("Формат: ").strip()
        if option not in formats:
            raise ValueError("Выберите номер формата.")
        resource, extension = formats[option]
        result = client.request("GET", path + "/" + resource)
        if not extension:
            extension = EXTENSIONS[result.headers["content-type"]]
        target = read(f"Путь сохранения [{card_id}{extension}]: ").strip().strip('"')
        target = Path(target or f"{card_id}{extension}").expanduser()
        with target.open("xb") as stream:
            stream.write(result.content)
        write(f"Сохранено в {target}")
    elif choice not in ("", "0"):
        write("Выберите действие из меню.")


def run_menu(client, read=input, secret=getpass.getpass, write=print):
    while True:
        try:
            if client.key is None:
                write("1. Регистрация")
                write("2. Вход")
            else:
                write("1. Загрузить PDF или скан")
                write("2. Каталог")
                write("3. Открыть карточку")
                write("4. История")
                write("5. Выйти из учётной записи")
                write("6. Сменить пароль")
                write("7. Создать карточку без файла")
            write("0. Закрыть программу")
            choice = read("Выбор: ").strip()
            if choice == "0":
                if client.key:
                    client.logout()
                return
            if client.key is None:
                operation = {"1": "register", "2": "login"}.get(choice)
                if operation is None:
                    write("Выберите действие из меню.")
                    continue
                username = read("Логин: ").strip()
                client.authenticate(operation, username, secret("Пароль: "))
                write("Вход выполнен.")
            elif choice in ("1", "7"):
                file = Path(read("Путь к файлу: ").strip().strip('"')).expanduser() if choice == "1" else None
                metadata = {field: read(label + ": ").strip() for field, label in FIELDS.items()}
                card = client.upload(file, metadata) if file is not None else client.request(
                    "POST", "/scores", json=metadata
                ).json()
                print_card(card, write)
                if card["status"] == "unrecognized":
                    write("Исходный файл сохранён. Партитуру распознать не удалось.")
            elif choice == "2":
                instrument = read("Инструмент (Enter – все): ").strip()
                cards = client.request("GET", "/scores", params={"instrument": instrument}).json()
                if not cards:
                    write("Каталог пуст.")
                for card in cards:
                    print_card(card, write)
            elif choice == "3":
                inspect_card(client, read, write)
            elif choice == "4":
                events = client.request("GET", "/history").json()
                if not events:
                    write("История пуста.")
                for event in events:
                    write(f"{event['created_at']}   {event['action']}   {event['score_id'] or '–'}")
                if events and read("Очистить историю? [д/н]: ").strip().casefold() == "д":
                    client.request("DELETE", "/history")
                    write("История очищена.")
            elif choice == "5":
                client.logout()
                write("Сеанс завершён.")
            elif choice == "6":
                old_password = secret("Прежний пароль: ")
                new_password = secret("Новый пароль: ")
                if new_password != secret("Повторите новый пароль: "):
                    raise ValueError("Пароли не совпадают.")
                client.change_password(old_password, new_password)
                write("Пароль изменён.")
            else:
                write("Выберите действие из меню.")
        except (EOFError, KeyboardInterrupt):
            if client.key:
                try:
                    client.logout()
                except httpx.HTTPError:
                    pass
            return
        except httpx.HTTPStatusError as error:
            write(request_error(error))
        except httpx.RequestError:
            write("Сервер недоступен. Проверьте адрес и запуск сервера.")
        except FileExistsError:
            write("Файл уже существует. Укажите другой путь.")
        except OSError:
            write("Не удалось открыть или сохранить файл. Проверьте путь и права доступа.")
        except ValueError as error:
            write(str(error))


def main():
    parser = argparse.ArgumentParser(description="Консольный клиент хранилища нот")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    if sys.platform == "win32":
        sys.stdout.reconfigure(errors="replace")
    with httpx.Client(base_url=args.url, timeout=40, trust_env=False) as http:
        run_menu(NotesClient(http))


if __name__ == "__main__":
    main()
