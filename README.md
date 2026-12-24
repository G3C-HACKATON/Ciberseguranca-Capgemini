# Agente Autônomo de Segurança Cibernética

> **Estado atual:** em reforma. O agente já roda sozinho e responde aos ataques, mas os ataques ainda são encenados, a IA ainda não está ligada e o firewall da máquina não é alterado.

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

## Uso

```bash
python run_agent.py --painel
```

O agente funciona sozinho: o painel serve só para acompanhar, e fechá-lo não interrompe a defesa. Para rodar os dois separados, use `python run_agent.py` em um terminal e `streamlit run main.py` em outro.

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

