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
4. Para rodar sozinho a cada 30 minutos, siga [Agendamento com o cron-job.org](#agendamento-com-o-cron-joborg).

> [!WARNING]
> Nunca grave o token no código. Se ele vazar, gere outro com `/revoke` no BotFather e atualize o segredo.

## Agendamento com o cron-job.org

O agendamento do próprio GitHub (`schedule`) pode atrasar ou não disparar. Por isso, quem inicia o bot é o [cron-job.org](https://cron-job.org), que é gratuito.

**1. Crie uma chave no GitHub**, em [Fine-grained tokens](https://github.com/settings/personal-access-tokens/new):

- **Repository access:** Only select repositories, somente o repositório do bot
- **Permissions:** Actions, em *Read and write*, e nada mais
- **Expiration:** anote a data, porque o bot para quando a chave vence

**2. Crie a tarefa no cron-job.org**, trocando `SEU_USUARIO`, `SEU_REPOSITORIO` e `SUA_CHAVE`:

| Campo | Valor |
|---|---|
| URL | `https://api.github.com/repos/SEU_USUARIO/SEU_REPOSITORIO/actions/workflows/alertas.yml/dispatches` |
| Schedule | A cada 30 minutos |
| Request method | `POST` |
| Header `Authorization` | `Bearer SUA_CHAVE` |
| Header `Accept` | `application/vnd.github+json` |
| Request body | `{"ref":"main"}` |

**3. Clique em Test run e depois salve.** O teste não salva a tarefa.

| Resposta | Significado |
|---|---|
| `200` ou `204` | Funcionou; a execução aparece em **Actions** |
| `401` | Chave errada ou vencida, ou falta `Bearer` e um espaço antes dela |
| `403` | A chave não tem a permissão **Actions: Read and write** |
| `404` | URL errada ou repositório não incluído na chave |

> [!WARNING]
> A chave funciona como uma senha. Cole só no cron-job.org, nunca no código nem em prints.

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
