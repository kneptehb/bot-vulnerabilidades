"""Bot de alertas de vulnerabilidades para o Telegram.

Fontes:
  1. CISA KEV: falhas com exploração confirmada, de qualquer fabricante.
  2. NVD: falhas críticas (CVSS 3.x a partir de 9.0) de Windows, Linux, Apple e Android.

Usa só a biblioteca padrão do Python. Variáveis de ambiente:
  TELEGRAM_TOKEN    token dado pelo @BotFather (obrigatório)
  TELEGRAM_CHAT_ID  número do seu chat (sem ele, o bot responde ao /start com o número).
                    Aceita vários, separados por vírgula: o primeiro é o dono, os outros são canais.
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


def is_owner(token, chat, owner):
    try:
        return telegram(token, "getChatMember", chat_id=chat, user_id=owner)["status"] == "creator"
    except Exception:
        return False


def announce_new_channels(token, chats, state):
    """Avisa só o dono quando o bot entra em um canal ou grupo; nada é liberado sozinho.

    /usar ativa o canal, se o dono do bot for o criador dele; /sair faz o bot sair.
    """
    updates = telegram(token, "getUpdates")
    found, leave, use = {}, {}, {}
    for u in updates:
        post = u.get("channel_post")  # em canal, só administradores publicam
        msg = u.get("message")
        if not post and msg and msg["chat"]["type"] != "private" and str(msg.get("from", {}).get("id")) == chats[0]:
            post = msg if re.match(r"/(usar|sair)\b", msg.get("text", "")) else None
        if post:
            i, title = str(post["chat"]["id"]), post["chat"].get("title", "")
            if re.match(r"/sair\b", post.get("text", "")):
                leave[i] = title
                found.pop(i, None)
                use.pop(i, None)
            else:
                found[i] = title
                leave.pop(i, None)
                if re.match(r"/usar\b", post.get("text", "")):
                    use[i] = title
        change = u.get("my_chat_member")
        if change and change["chat"]["type"] != "private":
            if change["new_chat_member"]["status"] in ("administrator", "member"):
                found[str(change["chat"]["id"])] = change["chat"].get("title", "")
            else:
                found.pop(str(change["chat"]["id"]), None)
    for i, title in use.items():
        if i not in chats and is_owner(token, i, chats[0]):
            telegram(token, "sendMessage", chat_id=i,
                     text="✅ Canal ativado! Os alertas de vulnerabilidades vão chegar aqui.")
            telegram(token, "sendMessage", chat_id=chats[0], text=f"✅ Ativei os alertas em: {title}")
            state["canais"].append(i)
            chats.append(i)
            print("Canal ativado.")
    new = {i: title for i, title in found.items() if i not in chats}
    for i, title in new.items():
        telegram(token, "sendMessage", chat_id=chats[0],
                 text=f"Encontrei: {title}\n\nPara receber alertas lá, publique /usar no canal. "
                      f"Só funciona se você for o criador dele. Se não reconhece esse nome, ignore.")
    for i, title in leave.items():
        telegram(token, "leaveChat", chat_id=i)
        state["canais"] = [c for c in state["canais"] if c != i]
        if i in chats[1:]:
            chats.remove(i)
        telegram(token, "sendMessage", chat_id=chats[0], text=f"Saí de: {title}")
    if updates:  # confirma a leitura para não avisar de novo
        telegram(token, "getUpdates", offset=updates[-1]["update_id"] + 1)
    print(f"{len(new)} canal(is) novo(s) encontrado(s), saí de {len(leave)}.")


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


# Passos para resolver. A primeira regra que combinar com "fabricante produto" vence.
STEPS = [
    (r"^apple\b", [
        "iPhone ou iPad: Ajustes › Geral › Atualização de Software.",
        "Mac: Ajustes do Sistema › Geral › Atualização de Software.",
        "Instale a versão mais recente e reinicie o aparelho."]),
    (r"^android\b|^google pixel|^samsung mobile|^qualcomm|^arm\b", [
        "Se for celular ou tablet Android: Configurações › Sistema › Atualização do sistema (o nome varia por marca).",
        "Instale a atualização de segurança mais recente e reinicie.",
        "Não apareceu atualização? O fabricante ainda pode liberar; confira de novo nos próximos dias."]),
    (r"chromi|^google chrome|microsoft edge", [
        "Chrome: menu ⋮ › Ajuda › Sobre o Google Chrome. Ele se atualiza sozinho; depois toque em Reiniciar.",
        "Edge, Brave e Opera usam a mesma base: atualize também.",
        "No celular, atualize o navegador pela loja de aplicativos."]),
    (r"^mozilla\b", [
        "Menu ☰ › Ajuda › Sobre o Firefox (ou Thunderbird).",
        "Espere baixar a atualização e reinicie o programa."]),
    (r"^microsoft (internet explorer|silverlight)", [
        "O produto foi aposentado pela Microsoft: pare de usar e remova, se possível.",
        "Mantenha o Windows Update em dia."]),
    (r"^microsoft (exchange|sharepoint|sql server|open management|active directory|azure|configuration manager)", [
        "É produto de servidor: avise quem cuida da TI.",
        "Faça backup e instale a correção indicada no link da Microsoft.",
        "Siga também os passos extras do link, se houver, e verifique sinais de invasão."]),
    (r"^microsoft (office|word|excel|outlook|powerpoint|access)", [
        "Abra o Word ou o Excel › Arquivo › Conta › Opções de Atualização › Atualizar Agora.",
        "Rode também o Windows Update.",
        "Até atualizar, não abra documentos de origem desconhecida."]),
    (r"^microsoft (windows|win32k)", [
        "Iniciar › Configurações › Windows Update › Verificar se há atualizações.",
        "Instale tudo e reinicie o computador.",
        "Em servidores, faça backup e teste antes."]),
    (r"^linux\b", [
        "Ubuntu ou Debian: <code>sudo apt update &amp;&amp; sudo apt full-upgrade</code>",
        "Fedora ou Red Hat: <code>sudo dnf upgrade --refresh</code>",
        "Reinicie para carregar o kernel novo.",
        "Confirme no site da sua distribuição se a correção já saiu."]),
    (r"^wordpress\b", [
        "Faça backup do site.",
        "No painel: Painel › Atualizações, e atualize WordPress, plugins e temas.",
        "Se o plugin afetado não tiver correção, desative-o."]),
]
GENERIC_STEPS = [
    "Veja se você ou sua empresa usa esse produto. Se não usa, pode ignorar.",
    "Confira no link oficial quais versões são afetadas e qual corrige.",
    "Faça backup e instale a versão corrigida.",
    "Sem correção disponível? Tire da internet ou pare de usar até ela sair."]
# Quem registrou a CVE na NVD, quando é o próprio fabricante.
CNA = {"product-security@apple.com": "Apple", "security@android.com": "Android",
       "chrome-cve-admin@google.com": "Google Chrome",
       "416baaa9-dc9f-4396-8d5f-8c081fb06d67": "Linux Kernel"}


def solution(product, links, deadline=None, special=None):
    steps = next((st for pattern, st in STEPS if re.search(pattern, product, re.I)), GENERIC_STEPS)
    lines = ["", "🛠 <b>COMO RESOLVER</b>"] + [f"{i}. {t}" for i, t in enumerate(steps, 1)]
    if special:
        lines += ["", f"❗ A CISA publicou orientação específica: {html.escape(special)}"]
    if links:
        lines += ["", "📎 <b>Correção e detalhes oficiais</b>"] + [html.escape(u) for u in links[:2]]
    if deadline:
        lines += ["", f"⏰ Prazo dado ao governo dos EUA: {br_date(deadline)}"]
    return lines


def urls(text):
    return [u.rstrip(".,)") for u in re.findall(r"https?://[^\s;]+", text)]


def kev_message(v):
    e = html.escape
    where = platform(f"{v['vendorProject']} {v['product']}") or "🌐 Outros"
    vendor, product = v["vendorProject"], v["product"]
    name = product if product.startswith(vendor) else f"{vendor} {product}"
    lines = [f"🚨 <b>EXPLORADA EM ATAQUES</b> | {where}",
             f"<b>{e(name)}</b>",
             f"{v['cveID']}, incluída em {br_date(v['dateAdded'])}", "",
             e(cut(v["shortDescription"]))]
    if v.get("knownRansomwareCampaignUse") == "Known":
        lines += ["", "⚠️ Usada em ataques de ransomware"]
    found = urls(v.get("notes", ""))
    links = [u for u in found if "nvd.nist.gov" not in u and "cisa.gov" not in u]
    # O texto padrão da CISA começa com "Apply"; o resto são casos especiais.
    action = v.get("requiredAction", "")
    special = None
    if not action.startswith("Apply"):
        special = next((u for u in urls(action) + found if "cisa.gov" in u and "bod-" not in u), None)
    lines += solution(f"{v['vendorProject']} {v['product']}", links, v.get("dueDate"), special)
    return "\n".join(lines + ["", f"🔎 https://nvd.nist.gov/vuln/detail/{v['cveID']}"])


def nvd_text(cve):
    return next((d["value"] for d in cve["descriptions"] if d["lang"] == "en"), "")


def nvd_product(cve):
    source, text = cve.get("sourceIdentifier", ""), nvd_text(cve)
    if source == "secure@microsoft.com":
        m = re.search(r"windows|win32k|office|word|excel|outlook|powerpoint|exchange|sharepoint|sql server|azure"
                      r"|active directory|edge", text, re.I)
        return f"Microsoft {m[0]}" if m else "Microsoft"
    return CNA.get(source, "")  # programa de terceiros: passos gerais


def nvd_links(cve):
    refs = cve.get("references", [])
    good = [r["url"] for tag in ("Vendor Advisory", "Patch") for r in refs if tag in r.get("tags", [])]
    return list(dict.fromkeys(good or [r["url"] for r in refs]))


def nvd_message(cve):
    metrics = cve.get("metrics", {})
    scores = [m["cvssData"]["baseScore"] for k in ("cvssMetricV31", "cvssMetricV30") for m in metrics.get(k, [])]
    return "\n".join([f"🔴 <b>CRÍTICA</b> | {platform(nvd_text(cve))}",
                      f"<b>{cve['id']}</b>, nota {max(scores, default='?')} de 10", "",
                      html.escape(cut(nvd_text(cve))),
                      *solution(nvd_product(cve), nvd_links(cve)), "",
                      f"🔎 https://nvd.nist.gov/vuln/detail/{cve['id']}"])


def main():
    token = os.environ.get("TELEGRAM_TOKEN", "").strip()
    chats = [c.strip() for c in os.environ.get("TELEGRAM_CHAT_ID", "").split(",") if c.strip()]
    if not token:
        sys.exit("Falta configurar o segredo TELEGRAM_TOKEN.")
    if not chats:
        return reply_chat_ids(token)

    now = datetime.now(timezone.utc)
    first = not STATE_FILE.exists()
    state = {"vistas": [], "nvd_desde": None} if first else json.loads(STATE_FILE.read_text())
    state.setdefault("canais", [])
    chats += [c for c in state["canais"] if c not in chats]
    try:
        announce_new_channels(token, chats, state)
    except Exception as e:
        print("Aviso, não consegui procurar canais novos:", e)
    seen = set(state["vistas"])
    queue, failures = [], []

    try:
        limit = (now - timedelta(days=FIRST_RUN_DAYS)).date().isoformat()
        catalog = sorted(fetch_kev(), key=lambda v: v["dateAdded"])
        again = int(os.environ.get("REENVIAR") or 0)
        resend = {v["cveID"] for v in catalog[-again:]} if again > 0 else set()
        for v in catalog:
            key = "kev:" + v["cveID"]
            if key in seen and v["cveID"] not in resend:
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

    sent, broken = 0, {}
    try:
        for key, text in queue[:MAX_PER_RUN]:
            for i, chat in enumerate(chats):
                if chat in broken:
                    continue
                try:
                    telegram(token, "sendMessage", chat_id=chat, text=text, parse_mode="HTML",
                             disable_web_page_preview="true")
                except Exception as e:
                    if i == 0:
                        raise
                    broken[chat] = str(e)  # um canal com problema não impede os outros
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
    if broken:
        telegram(token, "sendMessage", chat_id=chats[0],
                 text="⚠️ Não consegui enviar para:\n" + "\n".join(f"{c}: {e}" for c, e in broken.items()))
        print(f"{len(broken)} destino(s) com falha.")
    if len(failures) == 2 or broken:
        sys.exit(1)


if __name__ == "__main__":
    main()
