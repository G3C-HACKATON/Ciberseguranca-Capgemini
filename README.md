# Agente Autônomo de Segurança Cibernética

Um agente que defende um servidor Linux sozinho. Ele percebe ataques de negação de serviço (DoS e DDoS), injeção de SQL e tentativas de invasão, uma IA decide o que fazer com cada IP suspeito, e a decisão é executada na hora. As pessoas só acompanham pelo painel: **nenhuma ação espera por aprovação**.

- 🌊 **Contra DDoS**: corta os IPs que esgotam o servidor e derruba as conexões que eles já tinham aberto, para o serviço voltar logo
- 🤖 **Autônomo**: roda em processo próprio e continua trabalhando com o painel fechado
- 🧠 **Decidido por IA**: um modelo da OpenAI escolhe a ação e a duração, e explica o motivo. Se ele falhar, regras fixas assumem
- 🔒 **Bloqueio real**: usa o `nftables`, o firewall do Linux, e todo bloqueio expira sozinho
- 🍯 **Porta-isca**: um serviço falso que denuncia quem procura brechas
- 📊 **Painel ao vivo**: mostra cada decisão, quem decidiu e por quê, com alertas também no Telegram e no Discord

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/painel-escuro.png">
  <img src="docs/painel-claro.png" alt="Painel do agente na demonstração. No alto, o aviso de um SYN flood em andamento e quantos IPs estão bloqueados ou em observação. Abaixo, as últimas decisões, entre elas uma injeção de SQL e um ataque conjunto de 15 IPs, todos bloqueados.">
</picture>

*O painel durante a demonstração. A imagem foi feita sem a chave da IA, por isso quem aparece decidindo são as regras de reserva.*

| Ataque | Como o agente percebe |
|---|---|
| TCP flood | conta as conexões de cada IP e, quando a fila de um serviço enche, acha quem ocupa lugar sem pedir nada |
| Slowloris | acha quem manda o pedido em conta-gotas, para prender o serviço sem nunca terminar |
| HTTP flood | conta as requisições de cada IP no log do site |
| SYN flood | vê transbordar a fila de pedidos de conexão do Linux, que é quem o contém, e avisa |
| UDP flood | vê o volume de datagramas UDP e avisa, sem bloquear, porque a origem pode ser falsa |
| ICMP flood | vê o volume de mensagens ICMP e avisa, sem bloquear, pelo mesmo motivo |
| DDoS | nota que vários IPs fazem isso ao mesmo tempo |
| Injeção de SQL | procura comandos de SQL nos endereços pedidos ao site |
| Força bruta e senha descoberta | acompanha as tentativas de login no log do SSH |
| Varredura | registra quem toca na porta-isca |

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

1. **Sensores.** O agente mede as conexões abertas, lê os logs do site e do SSH e mantém a porta-isca, na 2222, que ninguém legítimo tem motivo para procurar.
2. **Fatos.** O que cada IP fez nos últimos 10 minutos vira números: quantas conexões, requisições e falhas de login, em que ritmo, com quantos outros IPs, com que reputação.
3. **Decisão.** A IA recebe os números e escolhe: **registrar** o que parece inofensivo, **observar** o que é suspeito ou **bloquear** o que é claramente um ataque. Se a situação do IP piora, ela decide de novo. Num ataque de muitos IPs, as regras cortam na hora: esperar a API deixaria o serviço fora do ar. Como um DDoS pode ser só a distração, quem tenta invadir enquanto ele acontece é tratado com mais rigor.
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
- Injeção de SQL sozinha não bloqueia o IP: o pedido já chegou ao site, e o endereço pode ser de muita gente atrás do mesmo NAT.

### Regras de reserva

Assumem quando a IA está sem chave, falha, demora mais de 10 segundos ou atinge o limite de consultas. Cada IP soma pontos pelo que fez em 10 minutos:

| Evidência | Pontos |
|---|---|
| 50 ou 150 conexões abertas ao mesmo tempo | 40 ou 70 |
| 1 ou 10 conexões sem um pedido completo, em um serviço lotado | 40 ou 70 |
| 30 ou 100 requisições por segundo ao site, em média de 10 segundos | 40 ou 70 |
| 10 IPs em um minuto sem completar pedidos ou pedindo demais | +30 |
| 1 ou mais tentativas de injeção de SQL | 40 (observa; não bloqueia o IP só por isso) |
| 3, 5 ou 10 falhas de login | 15, 40 ou 70 |
| 1 ou 3 contatos com a porta-isca | 40 ou 70 |
| 3 usuários inexistentes tentados | +20 |
| Tentar entrar, injetar SQL ou tocar na porta-isca durante um DDoS de outros IPs | +20 |
| Já estava em observação por um incidente anterior | +20 |
| Já foi bloqueado nos últimos 30 dias | +20 |
| Confiança de abuso a partir de 75% no AbuseIPDB | +20 |
| 3 detecções no VirusTotal | +10 |

- **Menos de 40, evidência fraca:** registra.
- **De 40 a 69, média:** observa por 24 horas e alerta.
- **A partir de 70, forte:** bloqueia por 1 hora, ou por 24 horas se for reincidente, e alerta.
- **Login aceito depois de 5 falhas espaçadas:** observa e alerta, sem bloquear, porque pode ser o dono da conta.
- **Login aceito depois de 8 ou mais falhas rápidas:** bloqueia, porque a senha foi descoberta.
- **Força bruta curta com outro sinal** (porta-isca, reputação ruim, reincidência, usuários inexistentes ou DDoS de outros IPs): bloqueia, mesmo abaixo de 70 pontos.
- Dezenas de conexões somadas a erros lentos de senha, ou a um pico de pedidos de uma operadora, não viram bloqueio: isso é muita gente atrás do mesmo IP.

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

### Medir os acertos da IA

```bash
python run_agent.py --avaliar-ia
```

O comando apresenta os mesmos casos à IA e às regras de reserva. Em cada um, a resposta certa é conhecida: há ataques, que devem ser bloqueados, e situações inocentes que se parecem com um, como um escritório inteiro atrás do mesmo IP. No fim, mostra quantos cada uma acertou, onde errou e o motivo que a IA deu. Serve para conferir se a IA decide melhor do que as regras, comparar modelos e ajustar as instruções. São algumas dezenas de consultas pagas. Sem a chave, só as regras são medidas.

## Proteção real

Nos modos reais, para ler o log do SSH, seu usuário precisa estar no grupo `systemd-journal`, `wheel` ou `adm`.

Se a máquina hospeda um site, o agente encontra sozinho o log do nginx ou do Apache. Se o seu fica em outro lugar, informe em `LOG_DO_SITE`. Para dar ao seu usuário a permissão de lê-lo, mesmo depois que o sistema trocar o arquivo por um novo:

```bash
sudo setfacl -R -m "u:$USER:rX,d:u:$USER:rX" /var/log/nginx   # ou /var/log/apache2, ou /var/log/httpd
```

Para a porta-isca receber visitas de fora, libere-a no firewall:

```bash
sudo firewall-cmd --permanent --add-port=2222/tcp && sudo firewall-cmd --reload   # Fedora
sudo ufw allow 2222/tcp                                                            # Ubuntu
```

Os modos reais usam o programa `ss`, do pacote `iproute2` ou `iproute`, e o `proteger` também o `nft`, do pacote `nftables`. Os dois já vêm na maioria dos sistemas. O agente usa uma tabela própria no firewall, sem alterar as regras do `firewalld` ou do `ufw`. Roda como usuário comum, só com a permissão de rede, e se recusa a rodar como root.

**Antes de ligar:**

- Se você acessa esta máquina de fora da rede local, coloque seu IP em `IPS_PROTEGIDOS`.
- Se o site fica atrás de uma CDN ou de um proxy, coloque também os IPs dele. Todos os visitantes chegam por eles: bloquear um tiraria muita gente do ar, e o volume deles não conta como enxurrada.
- Vale a pena passar alguns dias em `observar` primeiro. Operadoras de celular e empresas juntam muita gente atrás do mesmo IP: em um site movimentado, os limites de `config.py` podem precisar subir.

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
| Soltar todos | o mesmo `setpriv` da proteção real, com `run_agent.py --limpar-firewall`. Sem root: o banco não pode mudar de dono |
| Desligar o serviço | `sudo systemctl disable --now "agente-seguranca@$USER"` |
| Remover tudo | solte todos, desligue o serviço e rode os comandos abaixo |

```bash
sudo rm -r /opt/agente-seguranca /var/lib/agente-seguranca
sudo rm /etc/systemd/system/agente-seguranca@.service
```

Parar o agente não solta os IPs já bloqueados: eles saem no fim do prazo ou com o comando de soltar todos.

## Limites

- **Não segura um ataque que enche a conexão com a internet** (DDoS volumétrico). Nenhum programa no próprio servidor segura, porque o tráfego já ocupou o caminho quando chega. Isso se resolve antes, no provedor ou em uma CDN. O agente cuida dos ataques que esgotam o servidor.
- Só pune quem completa a conexão. Antes disso, o endereço de origem pode ser falsificado, e o agente acabaria bloqueando inocentes. Por isso, num SYN flood, feito de pedidos que nunca se completam, ele avisa e não bloqueia: quem mantém o serviço no ar é o próprio Linux, com SYN cookies, ligados por padrão. Se estiverem desligados, o aviso diz como ligá-los. UDP e ICMP floods também só geram aviso, pelo mesmo motivo.
- O Slowloris demora mais para ser percebido: de 10 a 20 segundos no Apache e cerca de um minuto no nginx, que cai para 20 segundos com `client_header_timeout 20s;` na configuração dele.
- Muitos robôs que fazem poucos pedidos cada um, como um visitante comum, se parecem com um pico de visitas e podem passar. Também passa quem pede direito e recebe a resposta aos poucos.
- A injeção de SQL é reconhecida pelo endereço da página. O que vai no corpo de um formulário não aparece no log. O agente observa e avisa, sem bloquear o IP só por isso, e não substitui um site bem programado.
- Atrás de uma CDN ou de um proxy, quem chega ao firewall é ele, e não o visitante. O agente avisa quando poucos IPs concentram as conexões, mas não os protege sozinho: um único atacante também pode concentrar o movimento. Quem precisa barrar é a CDN, e os IPs dela entram em `IPS_PROTEGIDOS`.
- Em um site dentro de contêiner, o agente só enxerga o log, e não as conexões.
- Não substitui antivírus, atualizações nem um sistema completo de detecção de intrusão.
- O bloqueio vale para o IP inteiro. Quem divide o endereço com o atacante, em uma empresa ou VPN, também fica de fora.
- No IPv6, o bloqueio vale para o `/64` de origem, salvo quando esse prefixo inclui a própria máquina.
- A IA pode errar e, no meio de um ataque, um visitante pode ser confundido com um robô, sobretudo se o agente acabou de ser ligado. As travas limitam o estrago, e um bloqueio indevido se desfaz sozinho no fim do prazo.
- O plano gratuito do VirusTotal não permite uso comercial.

## Testes

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Os testes não acessam a internet nem alteram o firewall da máquina. O bloqueio real é testado dentro de uma rede isolada, criada só para isso. Lá, um DDoS de verdade tira um pequeno site do ar, e o agente precisa trazê-lo de volta com o ataque ainda em curso. Já em um pico de visitas, que também lota o site, ele não pode acusar ninguém, nem quem está só lendo a página. E, num SYN flood, precisa avisar sem bloquear.

O `pyproject.toml` traz as regras de estilo e de tipos. No VS Code ou no VSCodium, com as extensões Ruff e Pylance ou BasedPyright, não deve aparecer nenhum aviso.

O GitHub roda tudo isso sozinho a cada pull request, no Linux e no Windows.

## Estrutura do projeto

```
.
├── run_agent.py             # Inicia o agente
├── security_agent.py        # Recebe os eventos, pede a decisão e a executa
├── network_monitor.py       # Sensores: conexões, logs do site e do SSH, porta-isca e encenação
├── traffic.py               # Reconhece enxurradas e injeção de SQL no tráfego
├── risk.py                  # Fatos, pontuação, regras de reserva e travas
├── threat_intelligence.py   # IA e reputação de IPs
├── evaluation.py            # Mede os acertos da IA e das regras em casos de resposta conhecida
├── firewall.py              # Bloqueio no nftables, simulação e IPs protegidos
├── notification.py          # Alertas no Telegram e no Discord
├── storage.py               # Banco de dados SQLite
├── main.py, front.py        # Painel
├── config.py                # Opções do .env e valores ajustáveis
├── logger.py, quota.py      # Log em arquivo e limite de uso
├── deploy/                  # Serviço do systemd
├── docs/                    # Imagens deste README
├── tests/
├── .github/                 # Testes automáticos no GitHub
├── dados/                   # Criada ao rodar: um banco por modo, com 30 dias de histórico
└── logs/                    # Criada ao rodar: um arquivo por modo
```
