#!/opt/wazuh-max-bot/venv/bin/python3
#/var/ossec/integrations/custom-max
import sys
import json
import os
import time
import fcntl
import urllib3
import requests
import geoip2.database
from staticmap import StaticMap, CircleMarker

urllib3.disable_warnings()

# === НАСТРОЙКИ ===
MAX_TOKEN = "ВАШТОКЕН"
CHAT_ID = id_чата
BASE_URL = "https://platform-api2.max.ru"
GEOIP_DB = "/var/ossec/etc/GeoLite2-City.mmdb"
SSL_VERIFY = False

# Анти-флуд: не слать повторно с одного IP чаще раза в 10 минут
CACHE_FILE = "/tmp/wazuh_max_cache.json"
LOCK_FILE = "/tmp/wazuh_max.lock"
COOLDOWN_SECONDS = 600

# Игнорировать локальные/свои IP (добавьте IP вашего Zabbix/офиса при необходимости)
IGNORE_IPS = {"127.0.0.1", "::1"}


def is_rate_limited(ip, description):
    """Потокобезопасный анти-флуд с блокировкой файла."""
    key = f"{ip}_{description}"
    now = time.time()

    with open(LOCK_FILE, "w") as lock_f:
        fcntl.flock(lock_f, fcntl.LOCK_EX)
        try:
            cache = {}
            if os.path.exists(CACHE_FILE):
                try:
                    with open(CACHE_FILE, "r", encoding="utf-8") as f:
                        cache = json.load(f)
                except Exception:
                    cache = {}

            # Удаляем старые записи
            cache = {k: v for k, v in cache.items() if (now - v) < COOLDOWN_SECONDS}

            if key in cache:
                return True

            cache[key] = now
            with open(CACHE_FILE, "w", encoding="utf-8") as f:
                json.dump(cache, f)
            return False
        finally:
            fcntl.flock(lock_f, fcntl.LOCK_UN)


def get_geo_and_map(ip):
    try:
        r = requests.get("https://" + f"ipwho.is/{ip}?lang=ru", timeout=5)
        geo = r.json()
        if not geo.get("success"):
            return "Локальный IP или нет данных", None

        country = geo.get("country", "Неизвестно")
        city = geo.get("city", "")
        lat = geo.get("latitude")
        lon = geo.get("longitude")

        if lat is None or lon is None:
            return f"{country} {city}".strip(), None

        tile_url = "https://" + "a.tile.openstreetmap.org" + "/{z}/{x}/{y}.png"
        m = StaticMap(
            600,
            350,
            url_template=tile_url,
            headers={"User-Agent": "Wazuh-SOC-Bot/1.0"}
        )
        m.add_marker(CircleMarker((lon, lat), "#ff0000", 12))
        image = m.render(zoom=6)

        map_path = f"/tmp/wazuh_map_{ip}_{int(time.time())}.png"
        image.save(map_path)
        return f"{country}, {city}".strip(", "), map_path
    except Exception as e:
        return f"Ошибка геоданных ({e})", None


def upload_image(image_path):
    headers = {"Authorization": MAX_TOKEN}
    resp = requests.post(
        f"{BASE_URL}/uploads?type=image",
        headers=headers,
        timeout=10,
        verify=SSL_VERIFY,
    )
    resp.raise_for_status()
    upload_url = resp.json().get("url")

    with open(image_path, "rb") as f:
        upload_resp = requests.post(
            upload_url,
            files={"data": ("map.png", f, "image/png")},
            timeout=15,
            verify=SSL_VERIFY,
        )
        upload_resp.raise_for_status()

    data = upload_resp.json()
    photos = data.get("photos", {})
    for photo_data in photos.values():
        return photo_data.get("token")
    return data.get("token")


def send_to_max(text, image_path=None):
    headers = {
        "Authorization": MAX_TOKEN,
        "Content-Type": "application/json",
    }
    payload = {
        "text": text,
        "format": "markdown"
    }

    if image_path and os.path.exists(image_path):
        try:
            token = upload_image(image_path)
            if token:
                payload["attachments"] = [
                    {"type": "image", "payload": {"token": token}}
                ]
        except Exception as e:
            payload["text"] += f"\n_(Карта не загружена: {e})_"
        finally:
            if os.path.exists(image_path):
                os.remove(image_path)

    resp = requests.post(
        f"{BASE_URL}/messages?chat_id={CHAT_ID}",
        headers=headers,
        json=payload,
        timeout=10,
        verify=SSL_VERIFY,
    )
    resp.raise_for_status()


def main():
    if len(sys.argv) < 2:
        sys.exit(1)

    with open(sys.argv[1], "r", encoding="utf-8") as f:
        alert = json.load(f)

    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    data = alert.get("data", {})

    src_ip = data.get("srcip") or alert.get("srcip")
    site_log = os.path.basename(alert.get("location", ""))
    # Отсекаем системные события без внешнего IP и свои белые IP
    if not src_ip or src_ip in IGNORE_IPS:
        sys.exit(0)

    description = rule.get("description", "Без описания")

    if is_rate_limited(src_ip, description):
        sys.exit(0)

    level = rule.get("level", 0)
    rule_id = str(rule.get("id", "N/A"))
    agent_name = agent.get("name", "Unknown")
    url_path = data.get("url")

    geo_info, map_file = get_geo_and_map(src_ip)

    lines = [
        f"🚨 **Инцидент в DMZ (Уровень: {level})**",
        f"🖥 **Хост:** `{agent_name}`",
        f"📋 **Событие:** {description}",
    ]
    if site_log:
        lines.append(f"🏷 **Домен:** `{site_log}`")
    if url_path:
        lines.append(f"🎯 **URL:** `{url_path}`")
    lines.append(f"🌐 **Источник:** `{src_ip}`")
    lines.append(f"📍 **Геолокация:** {geo_info}")

    send_to_max("\n".join(lines), map_file)


if __name__ == "__main__":
    main()
