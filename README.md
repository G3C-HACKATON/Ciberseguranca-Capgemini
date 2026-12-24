# Agente Autônomo de Segurança Cibernética

> **Estado atual:** em reforma. O agente detecta ataques reais, a IA decide a resposta e o bloqueio acontece no firewall do Linux. Falta atualizar este README por completo.

## Arquitetura

O sistema foi implementado usando arquitetura modular orientada a objetos, dividido nos seguintes componentes:

- **Config**: Gerencia todas as configurações e chaves de API
- **SecurityLogger**: Sistema de logs com rotação de arquivos
- **ThreatIntelligence**: Análise de ameaças usando LLM e múltiplas fontes (VirusTotal, AbuseIPDB)
- **NetworkMonitor**: Monitoramento contínuo de rede em thread separada
- **SecurityAgent**: Agente de segurança com processamento paralelo e tomada de decisão autônoma
- **NotificationSystem**: Sistema de notificações para alertas
- **SecurityUI**: Interface do usuário construída com Streamlit, com atualização automática

## Requisitos

Python 3.11 ou mais novo. As bibliotecas estão em `requirements.txt`.

## Instalação

```bash
pip install -r requirements.txt
```

## Configuração

Para utilizar todas as funcionalidades:

1. Copie `.env.example` para `.env` e preencha suas chaves de API (o `.env` não vai para o Git)
2. Não execute como administrador: não é necessário

O `MODO` no `.env` define o que é real:

| `MODO` | Ataques | Bloqueio |
|---|---|---|
| `demo` (padrão) | encenados | simulado |
| `observar` (só Linux) | reais | simulado: mostra o que faria |
| `proteger` (só Linux) | reais | real, no firewall da máquina |

Nos modos reais, o agente acompanha as tentativas de login no SSH e abre uma **porta-isca**: um serviço falso, na porta 2222, que ninguém legítimo tem motivo para procurar. Para ler o log do sistema, o usuário precisa estar no grupo `systemd-journal` (ou `wheel`/`adm`). Para a porta-isca receber visitas de fora, libere-a no firewall da máquina:

```bash
sudo firewall-cmd --permanent --add-port=2222/tcp && sudo firewall-cmd --reload   # Fedora
sudo ufw allow 2222/tcp                                                            # Ubuntu
```

## Uso

```bash
python run_agent.py --painel
```

O agente funciona sozinho: o painel serve só para acompanhar, e fechá-lo não interrompe a defesa. Para rodar os dois separados, use `python run_agent.py` em um terminal e `streamlit run main.py` em outro.

## Proteção real

No modo `proteger`, o agente bloqueia IPs no `nftables` do Linux. Ele usa uma tabela própria, sem alterar as regras do `firewalld` ou do `ufw`, e todo bloqueio expira sozinho. Roda como usuário comum, só com a permissão de rede, e se recusa a rodar como root.

**Antes de ligar:** se você acessa esta máquina de fora da rede local, coloque seu IP em `IPS_PROTEGIDOS`. Vale a pena passar alguns dias em `observar` primeiro.

### Experimentar sem instalar

```bash
sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --inh-caps=+net_admin --ambient-caps=+net_admin --reset-env \
    env MODO=proteger venv/bin/python run_agent.py
```

O painel abre em outro terminal, sem `sudo`: `MODO=proteger venv/bin/streamlit run main.py`.

### Deixar sempre ligado

Defina `MODO=proteger` no `.env` e instale como serviço do sistema:

```bash
sudo mkdir -p /opt/agente-seguranca
sudo cp -r *.py requirements.txt .streamlit /opt/agente-seguranca/
sudo python3 -m venv /opt/agente-seguranca/venv
sudo /opt/agente-seguranca/venv/bin/pip install -r requirements.txt
sudo install -m 640 -g "$(id -gn)" .env /opt/agente-seguranca/.env
printf '\nPASTA_DADOS=/var/lib/agente-seguranca\n' | sudo tee -a /opt/agente-seguranca/.env
sudo cp deploy/agente-seguranca@.service /etc/systemd/system/
sudo systemctl enable --now "agente-seguranca@$USER"
```

A partir daí, o painel é `cd /opt/agente-seguranca && venv/bin/streamlit run main.py`.

### Desfazer

| Para | Faça |
|---|---|
| Soltar um IP | no painel, em "Intervenção manual" |
| Soltar todos | `sudo venv/bin/python run_agent.py --limpar-firewall`, na pasta do agente |
| Desligar o serviço | `sudo systemctl disable --now "agente-seguranca@$USER"` |

Parar o agente não solta os IPs já bloqueados: eles saem no fim do prazo ou com o comando de soltar todos.

## Estrutura do Projeto

```
.
├── main.py                  # Arquivo principal
├── config.py                # Configurações e variáveis de ambiente 
├── logger.py                # Sistema de logs
├── threat_intelligence.py   # Análise de inteligência de ameaças com LLM
├── network_monitor.py       # Monitoramento contínuo de rede
├── security_agent.py        # Agente de segurança autônomo
├── notification.py          # Sistema de notificações
├── front.py                 # Interface Streamlit
├── requirements.txt         # Dependências do projeto
└── logs/                    # Diretório de logs (criado automaticamente)
```

