"""Bot de alertas de vulnerabilidades para o Telegram.

Fontes:
  1. CISA KEV: falhas com exploração confirmada, de qualquer fabricante.
  2. NVD: falhas críticas (CVSS 3.x a partir de 9.0) de Windows, Linux, Apple e Android.

Usa só a biblioteca padrão do Python. Variáveis de ambiente:
  TELEGRAM_TOKEN    token dado pelo @BotFather (obrigatório)
  TELEGRAM_CHAT_ID  número do seu chat (sem ele, o bot responde ao /start com o número)
  NVD_API_KEY       opcional
"""
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE_FILE = Path(os.environ.get("STATE_FILE", "estado.json"))
KEV_URLS = [
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIRST_RUN_DAYS = 2     # na estreia, envia as exploradas dos últimos 2 dias
MAX_NVD_AGE_DAYS = 30  # ignora CVEs antigas que só foram reeditadas
MAX_PER_RUN = 25       # o restante sai na próxima execução

PLATFORMS = [
    ("🍎 Apple", r"\b(apple|ios|ipados|macos|iphone|ipad|watchos|tvos|visionos)\b"),
    ("🤖 Android", r"\bandroid\b"),
    ("🪟 Windows", r"\b(windows|microsoft)\b"),
    ("🐧 Linux", r"\b(linux|ubuntu|debian|red hat|fedora|suse)\b"),
]


def platform(text):
    # "Cisco IOS" é sistema de roteador, não de iPhone.
    text = re.sub(r"cisco ios( xe| xr)?|\bios x[er]\b", "cisco", text, flags=re.I)
    for name, pattern in PLATFORMS:
        if re.search(pattern, text, re.I):
            return name
    return None


def get_json(url, headers=None, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "bot-vulnerabilidades/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def telegram(token, method, **params):
    data = urllib.parse.urlencode(params).encode()
    for _ in range(4):
        try:
            with urllib.request.urlopen(f"https://api.telegram.org/bot{token}/{method}", data, timeout=60) as r:
                return json.load(r)["result"]
        except urllib.error.HTTPError as e:
            body = json.loads(e.read() or b"{}")
            if e.code != 429:
                raise RuntimeError(f"Telegram recusou {method}: {body.get('description', e.code)}") from None
            time.sleep(body.get("parameters", {}).get("retry_after", 5) + 1)
    raise RuntimeError("Telegram pediu para esperar várias vezes seguidas")


def reply_chat_ids(token, wait=180):
    name = telegram(token, "getMe")["username"]
    print(f"TELEGRAM_CHAT_ID não configurado. Este token é do bot https://t.me/{name}", flush=True)
    chats, offset, end = set(), 0, time.time() + wait
    while not chats and time.time() < end:
        updates = telegram(token, "getUpdates", offset=offset, timeout=30)
        chats = {u["message"]["chat"]["id"] for u in updates if "message" in u}
        if updates:
            offset = updates[-1]["update_id"] + 1
    for chat in chats:
        telegram(token, "sendMessage", chat_id=chat,
                 text=f"Seu TELEGRAM_CHAT_ID é {chat}. Salve esse número nos segredos do GitHub.")
    print(f"Respondi a {len(chats)} conversa(s).")
    if not chats:
        sys.exit(f"Ninguém mandou /start para https://t.me/{name}. Mande e execute de novo.")


def fetch_kev():
    error = None
    for url in KEV_URLS:
        try:
            return get_json(url)["vulnerabilities"]
        except Exception as e:
            error = e
    raise error


def fetch_nvd(start, end):
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    key = os.environ.get("NVD_API_KEY")
    items, index = [], 0
    while True:
        query = urllib.parse.urlencode({
            "lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt),
            "cvssV3Severity": "CRITICAL", "startIndex": index})
        page = get_json(f"{NVD_URL}?{query}", {"apiKey": key} if key else None)
        items += [v["cve"] for v in page["vulnerabilities"]]
        index += page["resultsPerPage"]
        if not page["resultsPerPage"] or index >= page["totalResults"]:
            return items
        time.sleep(6)


def cut(text, size=500):
    return text if len(text) <= size else text[:size].rsplit(" ", 1)[0] + "…"


def br_date(iso):
    return datetime.fromisoformat(iso[:10]).strftime("%d/%m/%Y")


def kev_message(v):
    e = html.escape
    where = platform(f"{v['vendorProject']} {v['product']}") or "🌐 Outros"
    lines = [f"🚨 <b>EXPLORADA EM ATAQUES</b> | {where}",
             f"<b>{e(v['vendorProject'])} {e(v['product'])}</b>",
             f"{v['cveID']}, incluída em {br_date(v['dateAdded'])}", "",
             e(cut(v["shortDescription"]))]
    if v.get("knownRansomwareCampaignUse") == "Known":
        lines += ["", "⚠️ Usada em ataques de ransomware"]
    return "\n".join(lines + ["", f"https://nvd.nist.gov/vuln/detail/{v['cveID']}"])


def nvd_text(cve):
    return next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")


def nvd_message(cve):
    metrics = cve.get("metrics", {})
    scores = [m["cvssData"]["baseScore"] for k in ("cvssMetricV31", "cvssMetricV30") for m in metrics.get(k, [])]
    return "\n".join([f"🔴 <b>CRÍTICA</b> | {platform(nvd_text(cve))}",
                      f"<b>{cve['id']}</b>, nota {max(scores, default='?')} de 10", "",
                      html.escape(cut(nvd_text(cve))), "",
                      f"https://nvd.nist.gov/vuln/detail/{cve['id']}"])


def main():
    token = os.environ.get("TELEGRAM_TOKEN", "").strip()
    chat = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if not token:
        sys.exit("Falta configurar o segredo TELEGRAM_TOKEN.")
    if not chat:
        return reply_chat_ids(token)

    now = datetime.now(timezone.utc)
    first = not STATE_FILE.exists()
    state = {"vistas": [], "nvd_desde": None} if first else json.loads(STATE_FILE.read_text())
    seen = set(state["vistas"])
    queue, failures = [], []

    try:
        limit = (now - timedelta(days=FIRST_RUN_DAYS)).date().isoformat()
        for v in sorted(fetch_kev(), key=lambda v: v["dateAdded"]):
            key = "kev:" + v["cveID"]
            if key in seen:
                continue
            if first and v["dateAdded"] < limit:
                seen.add(key)
            else:
                queue.append((key, kev_message(v)))
    except Exception as e:
        failures.append(f"CISA: {e}")
        if first:  # sem a lista inicial, a próxima execução despejaria o catálogo todo
            sys.exit(f"Não consegui iniciar. {failures[0]}")

    nvd_ok = False
    try:
        since = datetime.fromisoformat(state["nvd_desde"]) if state["nvd_desde"] else now - timedelta(days=1)
        since = max(since, now - timedelta(days=100))  # a NVD aceita no máximo 120 dias
        exploited = seen | {k for k, _ in queue}
        oldest = (now - timedelta(days=MAX_NVD_AGE_DAYS)).date().isoformat()
        for cve in fetch_nvd(since, now):
            key = "nvd:" + cve["id"]
            if (key in seen or "kev:" + cve["id"] in exploited or cve["published"][:10] < oldest
                    or cve.get("vulnStatus") == "Rejected" or not platform(nvd_text(cve))):
                continue
            queue.append((key, nvd_message(cve)))
        nvd_ok = True
    except Exception as e:
        failures.append(f"NVD: {e}")

    sent = 0
    try:
        for key, text in queue[:MAX_PER_RUN]:
            telegram(token, "sendMessage", chat_id=chat, text=text, parse_mode="HTML",
                     disable_web_page_preview="true")
            seen.add(key)
            sent += 1
            time.sleep(1.1)
    finally:
        # Só avança a data da NVD se tudo saiu; assim nada se perde.
        if nvd_ok and sent == len(queue):
            state["nvd_desde"] = now.isoformat()
        elif not state["nvd_desde"]:
            state["nvd_desde"] = (now - timedelta(days=1)).isoformat()
        state["vistas"] = sorted(seen)
        STATE_FILE.write_text(json.dumps(state, indent=0))

    print(f"{sent} alerta(s) enviado(s), {len(queue) - sent} na fila.")
    for f in failures:
        print("Aviso, fonte indisponível:", f)
    if len(failures) == 2:
        sys.exit(1)


if __name__ == "__main__":
    main()
