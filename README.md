<p align="center">
  <img src="docs/capa.png" alt="Bot de Vulnerabilidades: alertas de segurança do mundo todo, no Telegram. Criado por @kneptehb" width="100%">
</p>

<p align="center">
  <a href="https://github.com/kneptehb/bot-vulnerabilidades/actions/workflows/alertas.yml"><img src="https://github.com/kneptehb/bot-vulnerabilidades/actions/workflows/alertas.yml/badge.svg" alt="Situação da última execução"></a>
  <img src="https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white" alt="Python 3">
  <img src="https://img.shields.io/badge/depend%C3%AAncias-nenhuma-2ea44f" alt="Nenhuma dependência">
  <img src="https://img.shields.io/badge/alertas-Telegram-26A5E4?logo=telegram&logoColor=white" alt="Alertas no Telegram">
</p>

Monitora fontes oficiais de segurança e avisa no Telegram quando surge uma falha importante, com **o que aconteceu, como resolver e o link oficial da correção**.

## Exemplo de alerta

> 🚨 **EXPLORADA EM ATAQUES** | 🍎 Apple<br>
> **Apple iOS and iPadOS**<br>
> CVE-2026-145459
>
> 🛠 **COMO RESOLVER**
> 1. iPhone ou iPad: Ajustes › Geral › Atualização de Software.
> 2. Mac: Ajustes do Sistema › Geral › Atualização de Software.
> 3. Instale a versão mais recente e reinicie o aparelho.
>
> 📎 Correção e detalhes oficiais<br>
> 🔎 Registro da falha na NVD

## O que é monitorado

| Nível | Quando avisa | Produtos |
|---|---|---|
| 🚨 **Explorada** | Já usada em ataques reais | Qualquer produto do catálogo da CISA |
| 🔴 **Crítica** | Nota 9,0 ou mais | Qualquer produto |
| 🟠 **Alta** | Nota de 7,0 a 8,9 | Os grupos abaixo |
| 🆕 **Atualização** | O fabricante publica a correção | Apple, Android, Ubuntu e Debian |

**Grupos com falhas altas incluídas**

- **Sistemas:** Windows, Linux, iPhone, iPad, Mac e Android
- **Navegadores:** Chrome, Edge e Firefox
- **Firewall e VPN:** SonicWall, Fortinet, Palo Alto, Check Point, Sophos, Cisco, pfSense, MikroTik e outros
- **Backup:** Veeam, Acronis, Commvault, Veritas, Synology, QNAP e outros
- **Monitoramento e proteção:** Zabbix, Datadog, CrowdStrike e Kaspersky
- **Infraestrutura:** Microsoft IIS e Zebra

## Fontes

| Fonte | Conteúdo |
|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Falhas com exploração confirmada |
| [NVD](https://nvd.nist.gov) | Base de falhas com nota de gravidade (CVSS) |
| [Apple](https://support.apple.com/en-us/100100) | Atualizações de segurança |
| [Android](https://source.android.com/docs/security/bulletin) | Boletim mensal |
| [Ubuntu](https://ubuntu.com/security/notices) e [Debian](https://www.debian.org/security/) | Correções de pacotes |

## Como funciona

```mermaid
flowchart LR
    T[cron-job.org<br>a cada 30 min] --> B[GitHub Actions]
    A[Fontes oficiais] --> B
    B --> C{É nova e<br>importante?}
    C -- Sim --> D[Telegram<br>privado e canal]
    C -- Não --> E[Ignora]
    D --> F[estado.json<br>evita repetição]
```

- O [cron-job.org](https://cron-job.org) inicia a busca a cada 30 minutos, pela API do GitHub.
- Cada alerta é enviado uma única vez.
- Falhas altas do mesmo sistema chegam juntas, em um resumo.
- Se um canal estiver fora do ar, os alertas ficam guardados para a rodada seguinte.
- Se uma fonte falhar 3 vezes seguidas, o dono do bot é avisado.

## Configuração

1. Crie um bot no [@BotFather](https://t.me/BotFather) e envie `/start` para ele.
2. Em **Settings › Secrets and variables › Actions**, crie os segredos:

   | Segredo | Obrigatório | Valor |
   |---|---|---|
   | `TELEGRAM_TOKEN` | Sim | Token fornecido pelo BotFather |
   | `TELEGRAM_CHAT_ID` | Sim | Número do seu chat; sem ele, o bot responde ao `/start` com o número |
   | `NVD_API_KEY` | Não | Chave da NVD, para consultas mais rápidas |

3. Em **Actions › Alertas de vulnerabilidades**, clique em **Run workflow**.
4. Para rodar sozinho, crie no cron-job.org uma tarefa a cada 30 minutos: `POST` para `/repos/kneptehb/bot-vulnerabilidades/actions/workflows/alertas.yml/dispatches`, em `api.github.com`, com o corpo `{"ref":"main"}` e uma chave do GitHub limitada a este repositório, com a permissão **Actions: Read and write**.

> [!WARNING]
> Nunca grave o token no código. Se ele vazar, gere outro com `/revoke` no BotFather e atualize o segredo.

## Uso

**Comandos no canal**, lidos na rodada seguinte:

| Comando | Efeito |
|---|---|
| `/usar` | Ativa os alertas no canal. O bot precisa ser administrador, e o canal, criado pelo dono do bot |
| `/sair` | Remove o bot do canal |

**Opções do Run workflow:**

| Opção | Efeito |
|---|---|
| `reenviar` | Reenvia as últimas N falhas exploradas |
| `reenviar_dias` | Reenvia as falhas exploradas dos últimos N dias e busca de novo as da NVD |
| `simular` | Lista os alertas no registro, sem enviar |

## Arquivos

| Arquivo | Função |
|---|---|
| `bot.py` | Busca, filtra, monta e envia os alertas |
| `.github/workflows/alertas.yml` | Executa o bot no GitHub Actions |
| `estado.json` | Memória do que já foi enviado; não edite nem apague |

## Limitações

- Falhas médias e baixas não são enviadas.
- Uma falha ainda sem nota na NVD só gera alerta se já for explorada ou constar de um aviso dos fabricantes acima.
- As descrições das falhas chegam em inglês, como na fonte.
- Os passos de solução são orientações gerais. Vale sempre o que diz o link oficial.

## Autor

Criado por [@kneptehb](https://github.com/kneptehb).
