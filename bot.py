"""Bot de alertas de vulnerabilidades para o Telegram.

Fontes:
  1. CISA KEV: falhas com exploração confirmada, de qualquer fabricante.
  2. NVD: todas as falhas críticas (nota 9 ou mais), de qualquer produto, e, para os
     produtos em WATCHED e HIGH_TOO, também as altas (nota 7 ou mais).
  3. Avisos de atualização dos fabricantes: Apple, Android, Ubuntu e Debian. Eles saem
     antes de a NVD dar nota às falhas.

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
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

STATE_FILE = Path(os.environ.get("STATE_FILE", "estado.json"))
KEV_URLS = [
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
]
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
FIRST_RUN_DAYS = 2     # na estreia, envia as exploradas dos últimos 2 dias
MAX_NVD_AGE_DAYS = 90  # ignora CVEs antigas que só foram reeditadas
MAX_PER_RUN = 40       # o restante sai na próxima execução

# Produtos acompanhados de perto: falhas altas e críticas.
WATCHED = [
    ("🔥 Firewall e VPN", r"\b(sonicwall|sonicos|fortinet|forti(?!f|tude|es\b)\w+|palo alto networks|pan-os|globalprotect"
                        r"|check point|sophos (firewall|xg|utm)|watchguard|fireware|pfsense|opnsense|netscaler|citrix gateway"
                        r"|ivanti (connect|policy)|big-ip|barracuda|stormshield|zyxel|mikrotik|routeros|juniper|junos"
                        r"|cisco (asa|firepower|secure firewall|adaptive|ios|ftd|fmc)|openvpn|wireguard)\b"),
    ("💾 Backup", r"\b(veeam|acronis|commvault|veritas|netbackup|backup exec|arcserve|rubrik|cohesity|nakivo|bacula|bareos"
                 r"|unitrends|networker|avamar|data domain|spectrum protect|zerto|altaro|synology|qnap|truenas|duplicati|urbackup)\b"),
    ("📊 Zabbix", r"\bzabbix\b"),
    ("📊 Datadog", r"\bdatadog\b"),
    ("🦅 CrowdStrike", r"\bcrowdstrike\b|\bfalcon sensor\b"),
    ("🛡 Kaspersky", r"\bkaspersky\b"),
    ("🖨 Zebra", r"\bzebra (technologies|printers?|scanners?|designer|browser print|setup|z[tdqe]\d)|\bzebradesigner"),
    ("🌐 Microsoft IIS", r"\bIIS\b|\binternet information serv"),
]
# Categorias das demais (só críticas; sem categoria, vai como "Outros"). Vale o que aparecer primeiro no texto.
PLATFORMS = [
    ("🍎 Apple", r"\b(apple|ios|ipados|macos|iphone|ipad|watchos|tvos|visionos)\b"),
    ("🤖 Android", r"\b(android|samsung mobile|qualcomm)\b"),
    ("🪟 Microsoft", r"\b(windows|microsoft|exchange server|sharepoint|active directory)\b"),
    ("🐧 Linux", r"\b(linux|ubuntu|debian|red hat|fedora|suse|openssh|openssl|systemd|glibc)\b"),
    ("🧭 Navegadores", r"\b(google chrome|chromium|firefox|thunderbird|microsoft edge)\b"),
    ("🛡 Segurança", r"\b(sentinelone|sophos|trend micro|eset|bitdefender|mcafee|trellix|symantec|avast|malwarebytes"
                    r"|tenable|nessus|qualys|rapid7|wazuh|splunk|okta|cyberark|beyondtrust|keycloak|bitwarden|1password|lastpass)\b"),
    ("🔌 Redes e VPN", r"\b(cisco|fortinet|forti\w+|palo alto networks|pan-os|check point|sonicwall|juniper|junos"
                      r"|mikrotik|routeros|ubiquiti|unifi|citrix|netscaler|ivanti|f5|big-ip|aruba|zyxel|tp-link|d-link"
                      r"|netgear|asus|huawei|zte|intelbras|pfsense|opnsense|openvpn|wireguard)\b"),
    ("☁️ Servidores e nuvem", r"\b(vmware|vcenter|esxi|proxmox|hyper-v|docker|kubernetes|openshift|rancher|nginx|apache|tomcat"
                             r"|oracle|weblogic|sap|postgresql|mysql|mariadb|mongodb|redis|elasticsearch|kibana|grafana"
                             r"|prometheus|jenkins|gitlab|github|bitbucket|jira|confluence|ansible|terraform|hashicorp"
                             r"|solarwinds|manageengine|nagios|prtg|n-able|connectwise"
                             r"|teamviewer|anydesk|screenconnect|cpanel|plesk|webmin|amazon|aws|azure|google cloud|cloudflare"
                             r"|servicenow|salesforce|dell|hpe|lenovo|ibm|totvs)\b"),
    ("🧩 Sites e programação", r"\b(wordpress|woocommerce|elementor|drupal|joomla|magento|adobe|php|laravel|node\.js|next\.js"
                              r"|react|spring|django|java)\b"),
    ("💬 Apps e escritório", r"\b(whatsapp|telegram|signal messenger|zoom|slack|discord|libreoffice|7-zip|winrar|zimbra|roundcube|mitel)\b"),
]

# Sistemas em que as falhas altas também contam, além das críticas.
HIGH_TOO = {"🍎 Apple", "🤖 Android", "🪟 Microsoft", "🐧 Linux", "🧭 Navegadores"}


def watched(text):
    return next((name for name, pattern in WATCHED if re.search(pattern, text, re.I)), None)


def platform(text):
    # "Cisco IOS" é sistema de roteador, não de iPhone.
    original = text
    text = re.sub(r"cisco ios( xe| xr)?|\bios x[er]\b", "cisco", text, flags=re.I)
    found = [(m.start(), i, name) for i, (name, pattern) in enumerate(PLATFORMS)
             if (m := re.search(pattern, text, re.I))]
    return watched(original) or (min(found)[2] if found else None)


def get_json(url, headers=None, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "bot-vulnerabilidades/1.0", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def get_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 bot-vulnerabilidades"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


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
            error = "pediu para esperar várias vezes seguidas"
            time.sleep(body.get("parameters", {}).get("retry_after", 5) + 1)
        except OSError as e:  # tropeço de rede
            error = f"não respondeu ({type(e).__name__})"
            time.sleep(5)
    raise RuntimeError(f"Telegram {error}")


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
    """Busca altas e críticas nas notas CVSS 3 e 4 (uma consulta para cada)."""
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    key = os.environ.get("NVD_API_KEY")
    items = {}
    for version in ("V3", "V4"):
        for severity in ("CRITICAL", "HIGH"):
            index = 0
            while True:
                query = urllib.parse.urlencode({
                    "lastModStartDate": start.strftime(fmt), "lastModEndDate": end.strftime(fmt),
                    f"cvss{version}Severity": severity, "startIndex": index})
                page = get_json(f"{NVD_URL}?{query}", {"apiKey": key} if key else None)
                items.update((v["cve"]["id"], v["cve"]) for v in page["vulnerabilities"])
                index += page["resultsPerPage"]
                time.sleep(6)  # limite de consultas da NVD
                if not page["resultsPerPage"] or index >= page["totalResults"]:
                    break
    return list(items.values())


def nvd_score(cve):
    metrics = cve.get("metrics", {})
    return max((m["cvssData"]["baseScore"] for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")
                for m in metrics.get(k, [])), default=0)


def cut(text, size=500):
    return text if len(text) <= size else text[:size].rsplit(" ", 1)[0] + "…"


def br_date(iso):
    return datetime.fromisoformat(iso[:10]).strftime("%d/%m/%Y")


# Passos para resolver. A primeira regra que combinar com "fabricante produto" vence.
STEPS = [
    (r"^firewall|^sonicwall|^fortinet|^palo alto|^check point|^sophos|^watchguard|^citrix (netscaler|gateway|adc)|^zyxel"
     r"|^ivanti (connect|policy)|^f5|^juniper|^mikrotik|^cisco (asa|adaptive|firepower|secure firewall|ios)", [
        "Salve uma cópia da configuração do equipamento.",
        "Compare a versão do firmware com a corrigida, no link oficial, e atualize (há uma queda rápida da rede).",
        "Tire da internet o painel de administração; libere só para IPs de confiança.",
        "Ligue a verificação em duas etapas na VPN e no acesso de administrador.",
        "Se a falha já é explorada: procure contas e regras estranhas, encerre as sessões e troque as senhas."]),
    (r"^backup|^(veeam|acronis|commvault|veritas|arcserve|rubrik|cohesity|nakivo|synology|qnap)\b", [
        "Confira a versão instalada e compare com a corrigida, no link oficial.",
        "Guarde uma cópia da configuração e uma cópia dos backups fora da rede.",
        "Instale a versão corrigida e teste um backup e uma restauração.",
        "Não deixe o console de backup aberto para a internet."]),
    (r"^zabbix", [
        "Faça backup do banco de dados do Zabbix.",
        "Atualize servidor, interface web, proxies e agentes para a versão corrigida da sua linha.",
        "Não deixe a interface web aberta para a internet."]),
    (r"^datadog", [
        "Veja a versão instalada: <code>datadog-agent version</code>",
        "Atualize o Datadog Agent do mesmo jeito que ele foi instalado (pacote, instalador ou contêiner).",
        "Reinicie o agente e confira no painel se ele voltou a reportar."]),
    (r"^crowdstrike", [
        "No console do Falcon, confira a versão do sensor em cada máquina.",
        "Ajuste a política de atualização do sensor para a versão corrigida.",
        "Teste em poucas máquinas antes de liberar para todas."]),
    (r"^kaspersky", [
        "Em casa: abra o Kaspersky, rode a atualização e reinicie o computador.",
        "Na empresa: distribua a versão corrigida pelo Kaspersky Security Center."]),
    (r"^zebra", [
        "Veja o modelo e a versão do firmware ou do programa.",
        "Baixe a atualização só no site oficial da Zebra.",
        "Mantenha impressoras e coletores fora da internet, em rede separada."]),
    (r"^microsoft (iis|internet information)", [
        "É servidor web: avise quem cuida da TI e faça backup.",
        "Rode o Windows Update no servidor e reinicie.",
        "Se o servidor não hospeda sites, remova a função IIS."]),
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


def steps_for(product):
    return next((st for pattern, st in STEPS if re.search(pattern, product, re.I)), GENERIC_STEPS)


def solution(product, links, deadline=None, special=None):
    steps = steps_for(product)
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
        m = re.search(r"sharepoint|exchange|sql server", text, re.I) or re.search(r"windows|win32k|office|word|excel|outlook|powerpoint|exchange|sharepoint|sql server|azure"
                      r"|active directory|edge", text, re.I)
        return f"Microsoft {m[0]}" if m else "Microsoft"
    # tira o emoji do nome: "📊 Zabbix" vira "Zabbix"
    name = (watched(text) or "").partition(" ")[2]
    return name or CNA.get(source, "")  # programa de terceiros: passos gerais


def nvd_links(cve):
    refs = cve.get("references", [])
    good = [r["url"] for tag in ("Vendor Advisory", "Patch") for r in refs if tag in r.get("tags", [])]
    return list(dict.fromkeys(good or [r["url"] for r in refs]))


def nvd_message(cve):
    score = nvd_score(cve)
    level = "🔴 <b>CRÍTICA</b>" if score >= 9 else "🟠 <b>ALTA</b>"
    return "\n".join([f"{level} | {platform(nvd_text(cve)) or '🌐 Outros'}",
                      f"<b>{cve['id']}</b>, nota {score} de 10", "",
                      html.escape(cut(nvd_text(cve))),
                      *solution(nvd_product(cve), nvd_links(cve)), "",
                      f"🔎 https://nvd.nist.gov/vuln/detail/{cve['id']}"])


def chunks(items, size=18):
    return [items[i:i + size] for i in range(0, len(items), size)]


def nvd_queue(cves):
    """Críticas e produtos acompanhados saem um a um; as demais altas, em resumo por sistema."""
    single, groups = [], {}
    for cve in cves:
        text = nvd_text(cve)
        if nvd_score(cve) >= 9 or watched(text):
            single.append((["nvd:" + cve["id"]], nvd_message(cve)))
        else:
            product = nvd_product(cve)
            groups.setdefault((platform(text), str(steps_for(product))), []).append((cve, product))
    for (name, _), group in groups.items():
        if len(group) == 1:
            single.append((["nvd:" + group[0][0]["id"]], nvd_message(group[0][0])))
            continue
        for part in chunks(sorted(group, key=lambda g: -nvd_score(g[0]))):
            lines = [f"🟠 <b>ALTAS</b> | {name}", f"<b>{len(part)} falhas novas</b>", ""]
            for cve, _ in part:
                text = re.sub(r"^In the Linux kernel, the following vulnerability has been resolved:\s*", "", nvd_text(cve))
                lines.append(f"• <b>{cve['id']}</b> ({nvd_score(cve)}) {html.escape(cut(' '.join(text.split()), 95))}")
            lines += solution(part[0][1], []) + ["", "🔎 Busque o número em https://nvd.nist.gov/vuln/search"]
            single.append((["nvd:" + c["id"] for c, _ in part], "\n".join(lines)))
    return single


def fetch_apple(since):
    days = {}
    for row in get_text("https://support.apple.com/en-us/100100").split("<tr")[1:]:
        link = re.search(r'<a href="(https://support\.apple\.com/[^"]*?/\d+)"[^>]*>(.*?)</a>', row, re.S)
        date = re.search(r">\s*(\d{1,2})\s(\w{3})\w*\s(\d{4})\s*<", row.replace("&nbsp;", " "))
        if link and date:
            day = datetime.strptime(" ".join(date.groups()), "%d %b %Y").date().isoformat()
            name = html.unescape(re.sub("<[^>]+>", "", link[2])).replace("\xa0", " ").strip()
            days.setdefault(day, []).append((link[1], name))
    if not days:
        raise ValueError("a página mudou de formato")
    return {day: items for day, items in days.items() if day >= since}


def apple_queue(since, seen):
    out = []
    for day, items in sorted(fetch_apple(since).items()):
        for part in chunks([i for i in items if "of:" + i[0] not in seen]):
            lines = ["🆕 <b>ATUALIZAÇÃO DE SEGURANÇA</b> | 🍎 Apple", f"<b>Lançada em {br_date(day)}</b>", ""]
            lines += [f'• <a href="{url}">{html.escape(name)}</a>' for url, name in part]
            out.append((["of:" + url for url, _ in part], "\n".join(lines + solution("Apple", []))))
    return out


def android_queue(now, seen):
    month = now.strftime("%Y-%m")
    if "of:android:" + month in seen:
        return []
    url = f"https://source.android.com/docs/security/bulletin/{now.year}/{month}-01"
    try:
        page = get_text(url)
    except urllib.error.HTTPError as e:
        if e.code == 404:  # o boletim do mês ainda não saiu
            return []
        raise
    english = "January February March April May June July August September October November December".split()[now.month - 1]
    title = re.search(r"<title>(.*?)</title>", page, re.S)
    if not title or f"{english} {now.year}" not in title[1]:
        return []
    total = len(set(re.findall(r"CVE-\d{4}-\d{4,}", page)))
    level = max(re.findall(rf"{month}-(?:01|05)", page), default=month)
    text = [f"🆕 <b>ATUALIZAÇÃO DE SEGURANÇA</b> | 🤖 Android", f"<b>Boletim de {now:%m/%Y}: {total} falhas listadas</b>", "",
            f"Seu aparelho está em dia se o nível de patch de segurança for {br_date(level) if len(level) > 7 else level} ou mais novo.",
            *solution("Android", [url])]
    return [(["of:android:" + month], "\n".join(text))]


def linux_queue(source, since, seen):
    url, tag = {"Ubuntu": ("https://ubuntu.com/security/notices/rss.xml", "USN"),
                "Debian": ("https://www.debian.org/security/dsa", "DSA")}[source]
    found = []
    for node in ET.fromstring(get_text(url)).iter():
        if node.tag.split("}")[-1] != "item":
            continue
        f = {c.tag.split("}")[-1]: (c.text or "").strip() for c in node}
        date = f.get("date", "")[:10] or parsedate_to_datetime(f["pubDate"]).date().isoformat()
        name = re.search(rf"{tag}-[\d-]+", f["title"])
        if date >= since and name and f"of:{name[0]}" not in seen:
            found.append((name[0], f["title"], f["link"]))
    out = []
    for part in chunks(found):
        lines = [f"🆕 <b>ATUALIZAÇÃO DE SEGURANÇA</b> | 🐧 {source}", f"<b>{len(part)} pacote(s) com correção</b>", ""]
        lines += [f'• <a href="{html.escape(link)}">{html.escape(cut(title, 110))}</a>' for _, title, link in part]
        out.append((["of:" + i for i, _, _ in part], "\n".join(lines + solution("Linux", []))))
    return out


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
    simulate = os.environ.get("SIMULAR") == "true"
    try:
        if not simulate:  # senão leria e descartaria os comandos
            announce_new_channels(token, chats, state)
    except Exception as e:
        print("Aviso, não consegui procurar canais novos:", e)
    seen = set(state["vistas"])
    queue, failures = [], []

    try:
        limit = (now - timedelta(days=FIRST_RUN_DAYS)).date().isoformat()
        catalog = sorted(fetch_kev(), key=lambda v: v["dateAdded"])
        again, days = (int(os.environ.get(k) or 0) for k in ("REENVIAR", "REENVIAR_DIAS"))
        resend = {v["cveID"] for v in catalog[-again:]} if again > 0 else set()
        if days > 0:
            start = (now - timedelta(days=days)).date().isoformat()
            resend |= {v["cveID"] for v in catalog if v["dateAdded"] >= start}
        seen -= {"kev:" + i for i in resend}  # o que passar do limite sai na próxima rodada
        for v in catalog:
            key = "kev:" + v["cveID"]
            if key in seen:
                continue
            if first and v["dateAdded"] < limit:
                seen.add(key)
            else:
                queue.append(([key], kev_message(v)))
    except Exception as e:
        failures.append(f"CISA: {e}")
        if first:  # sem a lista inicial, a próxima execução despejaria o catálogo todo
            sys.exit(f"Não consegui iniciar. {failures[0]}")

    nvd_ok = False
    try:
        since = datetime.fromisoformat(state["nvd_desde"]) if state["nvd_desde"] else now - timedelta(days=1)
        if days > 0:  # também relê a NVD do período
            since = min(since, now - timedelta(days=days))
            state["nvd_desde"] = since.isoformat()
        since = max(since, now - timedelta(days=100))  # a NVD aceita no máximo 120 dias
        exploited = seen | {k for keys, _ in queue for k in keys}
        oldest = (now - timedelta(days=MAX_NVD_AGE_DAYS)).date().isoformat()
        fresh = []
        for cve in fetch_nvd(since, now):
            key = "nvd:" + cve["id"]
            text = nvd_text(cve)
            if (key in seen or "kev:" + cve["id"] in exploited or cve["published"][:10] < oldest
                    or cve.get("vulnStatus") == "Rejected" or not (nvd_score(cve) >= 9 or watched(text) or platform(text) in HIGH_TOO)):
                continue
            fresh.append(cve)
        queue += nvd_queue(fresh)
        nvd_ok = True
    except Exception as e:
        failures.append(f"NVD: {e}")

    def ago(days):
        return (now - timedelta(days=days)).date().isoformat()

    official = []
    for name, search in (("Apple", lambda: apple_queue(ago(10), seen)), ("Android", lambda: android_queue(now, seen)),
                         ("Ubuntu", lambda: linux_queue("Ubuntu", ago(3), seen)),
                         ("Debian", lambda: linux_queue("Debian", ago(3), seen))):
        try:
            official += search()
        except Exception as e:
            failures.append(f"{name}: {e}")
    queue = official + queue

    if simulate:
        for keys, text in queue:
            print("SIMULAÇÃO", len(keys), re.sub("<[^>]+>", "", text).replace("\n", " / ")[:700], len(text))
        return print(f"Simulação: {len(queue)} alerta(s), nada enviado. Avisos: {failures}")
    # Uma falha isolada é normal; avisa o dono quando a fonte falha 3 vezes seguidas.
    counts = state.get("falhas", {})
    state["falhas"] = {f.split(":")[0]: counts.get(f.split(":")[0], 0) + 1 for f in failures}
    down = [k for k, n in state["falhas"].items() if n == 3]
    if down:
        telegram(token, "sendMessage", chat_id=chats[0],
                 text=f"⚠️ A fonte {' e '.join(down)} falhou 3 vezes seguidas. Sigo tentando; "
                      "quando voltar, envio o que ficou para trás.")
    sent, broken = 0, {}
    pending = {c: q for c, q in state.get("pendentes", {}).items() if c in chats and q}
    already_late = set(pending)

    def send(chat, text, quiet):
        return telegram(token, "sendMessage", chat_id=chat, text=text, parse_mode="HTML",
                        disable_web_page_preview="true", disable_notification="true" if quiet else "false")

    try:
        for chat in list(pending):  # primeiro, o que ficou devendo a cada canal
            for n in range(min(len(pending[chat]), MAX_PER_RUN)):
                try:
                    send(chat, pending[chat][0], n > 0)
                except Exception as e:
                    broken[chat] = str(e)
                    break
                pending[chat].pop(0)
                time.sleep(3.1)
        for keys, text in queue[:MAX_PER_RUN]:
            for i, chat in enumerate(chats):
                if chat in broken or pending.get(chat):
                    pending.setdefault(chat, []).append(text)
                    continue
                try:
                    message = send(chat, text, sent > 0)
                    if i and not sent:
                        print("Número da 1ª mensagem no canal:", (message or {}).get("message_id"))
                except Exception as e:
                    if i == 0:
                        raise
                    broken[chat] = str(e)  # guarda e tenta na próxima rodada
                    pending.setdefault(chat, []).append(text)
            seen.update(keys)
            sent += 1
            time.sleep(3.1)  # o Telegram limita as mensagens por minuto em cada canal
    finally:
        # Só avança a data da NVD se tudo saiu; assim nada se perde.
        if nvd_ok and sent == len(queue):
            state["nvd_desde"] = now.isoformat()
        elif not state["nvd_desde"]:
            state["nvd_desde"] = (now - timedelta(days=1)).isoformat()
        state["vistas"] = sorted(seen)
        state["pendentes"] = {c: q[-300:] for c, q in pending.items() if q}
        STATE_FILE.write_text(json.dumps(state, indent=0))

    print(f"{sent} alerta(s) enviado(s), {len(queue) - sent} na fila.")
    for f in failures:
        print("Aviso, fonte indisponível:", f)
    for chat, q in state["pendentes"].items():
        print(f"{len(q)} mensagem(ns) aguardando um canal.")
    for error in broken.values():
        print("Motivo da falha no canal:", error)
    new = {c: e for c, e in broken.items() if c not in already_late}  # avisa uma vez só
    if new:
        telegram(token, "sendMessage", chat_id=chats[0],
                 text="⚠️ Não consegui enviar para um canal. Guardei os alertas e tento de novo na próxima rodada.\n"
                      + "\n".join(f"{c}: {e}" for c, e in new.items()))
    if new or {"CISA", "NVD"} <= {f.split(":")[0] for f in failures}:
        sys.exit(1)


if __name__ == "__main__":
    main()
