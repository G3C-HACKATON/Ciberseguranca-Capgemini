# Agente Autônomo de Segurança Cibernética

Um agente que defende um computador Linux sozinho. Ele percebe tentativas de invasão, uma IA decide o que fazer com cada IP suspeito, e a decisão é executada na hora. As pessoas só acompanham pelo painel: **nenhuma ação espera por aprovação**.

- 🤖 **Autônomo**: roda em processo próprio e continua trabalhando com o painel fechado
- 🧠 **Decidido por IA**: um modelo da OpenAI escolhe a ação e a duração, e explica o motivo. Se ele falhar, regras fixas assumem
- 🔒 **Bloqueio real**: usa o `nftables`, o firewall do Linux, e todo bloqueio expira sozinho
- 🍯 **Porta-isca**: um serviço falso que denuncia quem procura brechas
- 📊 **Painel ao vivo**: mostra cada decisão, quem decidiu e por quê, com alertas também no Telegram e no Discord

O projeto nasceu em um hackathon e abre em **modo demonstração**: os ataques são encenados, e o firewall da máquina não é alterado.

## Começar pela demonstração

Requer Python 3.11 ou mais novo. No Ubuntu e no Debian, instale antes o pacote `python3-venv`. No Windows, que só tem a demonstração, troque `python3` por `python` e ative o ambiente com `venv\Scripts\activate`.

```bash
git clone https://github.com/G3C-HACKATON/Ciberseguranca-Capgemini.git
cd Ciberseguranca-Capgemini
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python run_agent.py --painel
```

O painel abre em `http://localhost:8501`, e Ctrl+C encerra tudo. Para rodar os dois separados, use `python run_agent.py` em um terminal e `streamlit run main.py` em outro.

Para ver a IA decidindo, crie um `.env` a partir do `.env.example` e preencha `OPENAI_API_KEY`. Sem a chave, decidem as regras de reserva, e o painel avisa.

## Como funciona

```
sensores → fatos → IA decide → travas → ação → painel e alertas
                   (ou regras de reserva)
```

1. **Sensores.** O agente lê no log do SSH as tentativas de login e mantém a porta-isca, na 2222, que ninguém legítimo tem motivo para procurar.
2. **Fatos.** O que cada IP fez nos últimos 10 minutos vira números: quantas falhas, em que ritmo, contra quantos usuários, com que reputação.
3. **Decisão.** A IA recebe os números e escolhe: **registrar** o que parece inofensivo, **observar** o que é suspeito ou **bloquear** o que é claramente um ataque. Se a situação do IP piora, ela decide de novo.
4. **Travas.** Limites fixos valem para qualquer decisão, venha da IA ou das regras.

O `MODO`, no `.env`, define o que é real:

| `MODO` | Ataques | Bloqueio |
|---|---|---|
| `demo` (padrão) | encenados | simulado |
| `observar` (só Linux) | reais | simulado: mostra o que faria |
| `proteger` (só Linux) | reais | real, no firewall da máquina |

A demonstração encena só a entrada. As linhas de log falsas passam pela mesma leitura, decisão e resposta dos modos reais.

### Travas

- O IP a bloquear vem do sensor, e não da IA. Ela não tem como atingir outro endereço.
- Nunca são bloqueados: a própria máquina, o roteador, o DNS, os `IPS_PROTEGIDOS` e, por padrão, o resto da rede local.
- Um bloqueio dura no máximo 1 hora com evidência fraca, 24 horas com média e 7 dias com forte.
- Evidência forte não pode ser ignorada: no mínimo, o IP fica em observação e um alerta é emitido.

### Regras de reserva

Assumem quando a IA está sem chave, falha, demora mais de 10 segundos ou atinge o limite de consultas, e também quando muitos IPs atacam ao mesmo tempo. Cada IP soma pontos pelo que fez em 10 minutos:

| Evidência | Pontos |
|---|---|
| 3, 5 ou 10 falhas de login | 15, 40 ou 70 |
| 1 ou 3 contatos com a porta-isca | 40 ou 70 |
| 3 usuários inexistentes tentados | +20 |
| Já estava em observação por um incidente anterior | +20 |
| Confiança de abuso a partir de 75% no AbuseIPDB | +20 |
| 3 detecções no VirusTotal | +10 |

- **Menos de 40, evidência fraca:** registra.
- **De 40 a 69, média:** observa por 24 horas e alerta.
- **A partir de 70, forte:** bloqueia por 1 hora, ou por 24 horas se for reincidente, e alerta.
- **Login aceito depois de 5 falhas:** observa e alerta, sem bloquear, porque pode ser o dono da conta.

Os valores ficam em `config.py`.

## Configuração

Todas as opções estão explicadas no `.env.example`. As chaves são opcionais, e cada serviço só é usado se a dele estiver preenchida:

| Serviço | Para quê | O que recebe |
|---|---|---|
| OpenAI | decidir | só contagens e categorias. Nunca o IP, nomes de usuário ou texto escrito pelo atacante, que assim não tem como dar ordens à IA |
| VirusTotal e AbuseIPDB | reputação de IPs suspeitos | o IP |
| Telegram e Discord | alertas | o IP, a ação e o motivo |

Na demonstração, a reputação não é consultada, porque os IPs são fictícios, e os alertas só aparecem no painel, a menos que você defina `ALERTAS_NA_DEMO=sim`.

Para conferir as chaves:

```bash
python run_agent.py --testar-chaves
```

O comando usa cada serviço uma vez, de verdade: faz uma consulta à IA e envia uma mensagem de teste aos canais de alerta.

Cada decisão da IA é uma consulta paga, e a demonstração faz centenas por hora enquanto estiver ligada. `IA_MAX_POR_HORA` limita o gasto.

## Proteção real

Nos modos reais, para ler o log do SSH, seu usuário precisa estar no grupo `systemd-journal`, `wheel` ou `adm`. Para a porta-isca receber visitas de fora, libere-a no firewall:

```bash
sudo firewall-cmd --permanent --add-port=2222/tcp && sudo firewall-cmd --reload   # Fedora
sudo ufw allow 2222/tcp                                                            # Ubuntu
```

O modo `proteger` precisa também do programa `nft`, do pacote `nftables`. O agente usa uma tabela própria, sem alterar as regras do `firewalld` ou do `ufw`. Roda como usuário comum, só com a permissão de rede, e se recusa a rodar como root.

**Antes de ligar:** se você acessa esta máquina de fora da rede local, coloque seu IP em `IPS_PROTEGIDOS`. Vale a pena passar alguns dias em `observar` primeiro.

### Experimentar sem instalar

```bash
sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --inh-caps=+net_admin --ambient-caps=+net_admin --reset-env \
    env MODO=proteger venv/bin/python run_agent.py
```

O painel abre em outro terminal, sem `sudo`: `MODO=proteger venv/bin/streamlit run main.py`.

### Deixar sempre ligado

No `.env`, criado a partir do `.env.example`, defina `MODO=proteger`. Depois, instale como serviço do sistema:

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

A partir daí, o painel é `cd /opt/agente-seguranca && venv/bin/streamlit run main.py`. Para atualizar o agente, repita o bloco e rode `sudo systemctl restart "agente-seguranca@$USER"`.

### Acompanhar de outro computador

O painel não tem senha, por isso só aceita conexões da própria máquina. Para vê-lo de longe, abra um túnel e acesse `http://localhost:8501`:

```bash
ssh -L 8501:localhost:8501 usuario@servidor
```

### Desfazer

| Para | Faça |
|---|---|
| Soltar um IP | no painel, em "Intervenção manual" |
| Soltar todos | `sudo venv/bin/python run_agent.py --limpar-firewall`, na pasta do agente |
| Desligar o serviço | `sudo systemctl disable --now "agente-seguranca@$USER"` |
| Remover tudo | solte todos, desligue o serviço e rode os comandos abaixo |

```bash
sudo rm -r /opt/agente-seguranca /var/lib/agente-seguranca
sudo rm /etc/systemd/system/agente-seguranca@.service
```

Parar o agente não solta os IPs já bloqueados: eles saem no fim do prazo ou com o comando de soltar todos.

## Limites

- Vigia só o SSH e a porta-isca. Não substitui antivírus, atualizações nem um sistema completo de detecção de intrusão.
- Varreduras que não completam a conexão não são registradas. Nelas, o endereço de origem pode ser falsificado, e o agente acabaria bloqueando inocentes.
- O bloqueio vale para o IP inteiro. Quem divide o endereço com o atacante, em uma empresa ou VPN, também fica de fora.
- No IPv6, só o endereço exato é bloqueado, e um atacante pode ter muitos.
- A IA pode errar. As travas limitam o estrago, e um bloqueio indevido se desfaz sozinho no fim do prazo.
- O plano gratuito do VirusTotal não permite uso comercial.

## Testes

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Os testes não acessam a internet nem alteram o firewall da máquina. O bloqueio real é testado dentro de uma rede isolada, criada só para isso.

O `pyproject.toml` traz as regras de estilo e de tipos. No VS Code ou no VSCodium, com as extensões Ruff e Pylance ou BasedPyright, não deve aparecer nenhum aviso.

## Estrutura do projeto

```
.
├── run_agent.py             # Inicia o agente
├── security_agent.py        # Recebe os eventos, pede a decisão e a executa
├── network_monitor.py       # Sensores: log do SSH, porta-isca e encenação
├── risk.py                  # Fatos, pontuação, regras de reserva e travas
├── threat_intelligence.py   # IA e reputação de IPs
├── firewall.py              # Bloqueio no nftables, simulação e IPs protegidos
├── notification.py          # Alertas no Telegram e no Discord
├── storage.py               # Banco de dados SQLite
├── main.py, front.py        # Painel
├── config.py                # Opções do .env e valores ajustáveis
├── logger.py, quota.py      # Log em arquivo e limite de uso
├── deploy/                  # Serviço do systemd
├── tests/
├── dados/                   # Criada ao rodar: um banco por modo, com 30 dias de histórico
└── logs/                    # Criada ao rodar: um arquivo por modo
```
