import math
import re
import time
from collections import Counter
from datetime import datetime
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from config import EVIDENCE_WINDOW, Config
from firewall import normalize_ip
from logger import read_recent_logs
from risk import is_distributed
from security_agent import describe_minutes
from storage import Storage
from threat_intelligence import ThreatIntelligence
from traffic import (
    ICMP_REPORT_INTERVAL,
    SYN_REPORT_INTERVAL,
    UDP_REPORT_INTERVAL,
    describe_icmp_flood,
    describe_proxy_front,
    describe_syn_flood,
    describe_udp_flood,
)

HOUR = 60 * 60
AGENT_TIMEOUT = 10

MODES = {
    "demo": (st.info, "**Modo demonstração.** Os ataques são encenados e o firewall desta máquina não é alterado."),
    "observar": (
        st.warning,
        "**Modo observação.** Os sensores são reais, mas nada é bloqueado: o painel mostra o que o agente faria.",
    ),
    "proteger": (st.success, "**Modo proteção.** Os sensores e os bloqueios são reais."),
}
# O \ufe0f pede o emoji colorido: a fonte do Streamlit tem um desenho próprio, minúsculo, para estes dois
ROBOT, LOCK = "🤖\ufe0f", "🔒\ufe0f"
ICONS = {"registrar": "📝", "monitorar": "👁️", "bloquear": "🛡️"}
AUTHORS = {"ia": f"{ROBOT} IA", "regras": "⚙️ Regras", "manual": "👤 Manual"}

# Séries do gráfico: nome, tipos de evento e cor nos temas claro e escuro (distinguíveis por daltônicos)
SERIES = [
    ("Falha de login", ("login_falhou", "conexao_recusada"), "#257de0", "#338ced"),
    ("Contato na porta-isca", ("porta_isca",), "#f47230", "#e76624"),
    ("Login aceito", ("login_aceito",), "#00b894", "#00a888"),
    ("Enxurrada (DoS e DDoS)", ("enxurrada", "syn_flood", "udp_flood", "icmp_flood"), "#f2a600", "#d28e05"),
    ("Injeção de SQL", ("injecao_sql",), "#ee7fac", "#e24d8b"),
]
BUCKET = 2 * 60
SAME_ATTACK_GAP = 60  # um ataque distribuído que para por mais tempo do que isto conta como outro


def plain(text: object) -> str:
    """Neutraliza Markdown para exibir texto que não foi escrito por este código"""
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|<>~$:])", r"\\\1", str(text))


def ago(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 3:
        return "agora"
    if seconds < 60:
        return f"há {seconds} s"
    return f"há {describe_minutes(seconds // 60)}"


def clock(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp).strftime("%d/%m %H:%M:%S")


class SecurityUI:
    """Painel de acompanhamento. Só observa: o agente trabalha igual com ele aberto ou fechado"""

    def __init__(self, config: Config, storage: Storage, threat_intel: ThreatIntelligence) -> None:
        self.config = config
        self.storage = storage
        self.threat_intel = threat_intel
        self.blocked_label = "Seriam bloqueados" if config.mode == "observar" else "Bloqueados"

    def run(self) -> None:
        """Renderiza a página. Só as partes vivas se atualizam, sem recarregar o resto"""
        st.title("🛡️ Agente Autônomo de Segurança")
        show, message = MODES[self.config.mode]
        show(message)
        self._render_live()
        self._render_activity()
        self._render_details()
        with st.sidebar:
            self._render_ip_search()
            self._render_manual_control()

    def _agent_state(self) -> dict[str, Any] | None:
        """Estado publicado pelo agente, ou None se ele não deu sinal de vida recentemente"""
        state = self.storage.get_state("agent")
        return state if state and time.time() - state["time"] < AGENT_TIMEOUT else None

    # Partes vivas

    @st.fragment(run_every=2)
    def _render_live(self) -> None:
        """Situação atual e decisões mais recentes"""
        state = self._agent_state()
        if state:
            decider = f"{AUTHORS['ia']} ({state['ai_model']})"
            if state["ai_problem"]:
                decider = f"⚙️ regras de reserva, pois a IA está indisponível ({state['ai_problem']})"
            sensors = ", ".join(f"{name} ({status})" for name, status in state["sensors"].items())
            st.markdown(
                f"🟢 **Agente ativo** {ago(time.time() - state['started'])} · Quem decide: {plain(decider)} · "
                f"Firewall: {plain(state['firewall'])} · Sensores: {plain(sensors)}"
            )
        else:
            st.error("**Agente parado.** Nada está sendo monitorado. Inicie com `python run_agent.py`.")

        if flood := self.storage.latest_event("syn_flood", time.time() - 1.5 * SYN_REPORT_INTERVAL):
            show = st.warning if flood["details"]["contained"] else st.error
            show(f"🌊 **SYN flood em andamento.** {plain(describe_syn_flood(**flood['details']))}")
        if flood := self.storage.latest_event("udp_flood", time.time() - 1.5 * UDP_REPORT_INTERVAL):
            st.error(f"🌊 **UDP flood em andamento.** {plain(describe_udp_flood(**flood['details']))}")
        if flood := self.storage.latest_event("icmp_flood", time.time() - 1.5 * ICMP_REPORT_INTERVAL):
            st.error(f"🌊 **ICMP flood em andamento.** {plain(describe_icmp_flood(**flood['details']))}")
        if front := self.storage.latest_event("proxy_na_frente", time.time() - 90):
            st.warning(
                f"**Poucos IPs concentram as conexões do site.** {plain(describe_proxy_front(**front['details']))}"
            )

        decisions = self.storage.count_decisions(time.time() - 24 * HOUR)
        total = sum(row["total"] for row in decisions)
        by_ai = sum(row["total"] for row in decisions if row["author"] == "ia")
        columns = st.columns(4)
        columns[0].metric(f"{self.blocked_label} agora", len(self.storage.active_blocks()), border=True)
        columns[1].metric("Em observação", len(self.storage.watchlist()), border=True)
        columns[2].metric("Decisões em 24h", total, border=True)
        columns[3].metric(
            "Decididas pela IA",
            f"{by_ai / total:.0%}" if total else "–",
            border=True,
            help="As demais foram decididas pelas regras de reserva, usadas quando a IA não responde.",
        )

        st.subheader("Decisões do agente")
        incidents = self._latest_incidents(5)
        if not incidents:
            st.caption("Nenhuma decisão ainda. Elas aparecem aqui assim que houver evidência contra um IP.")
        for incident in incidents:
            self._render_incident(incident)

    def _latest_incidents(self, limit: int) -> list[list[dict[str, Any]]]:
        """A última decisão de cada IP. As de um ataque distribuído ficam juntas, para não esconder as outras"""
        incidents: list[list[dict[str, Any]]] = []
        crowd: list[dict[str, Any]] = []
        for decision in self.storage.latest_by_ip(1000):
            distributed = is_distributed(decision["facts"])
            if distributed and crowd and crowd[-1]["time"] - decision["time"] <= SAME_ATTACK_GAP:
                crowd.append(decision)
            elif len(incidents) < limit:
                incidents.append([decision])
                crowd = incidents[-1] if distributed else crowd
        return incidents

    def _render_incident(self, incident: list[dict[str, Any]]) -> None:
        """Um cartão por IP ou ataque distribuído: a decisão atual, o porquê e como ela evoluiu"""
        # Num ataque distribuído, a melhor explicação é a de quem foi julgado, e não a de quem seguiu o julgamento
        decision = next((item for item in incident if item["seconds"] is not None), incident[0])
        name, outcome = decision["ip"], decision["outcome"]
        if len(incident) > 1:
            name = f"Ataque conjunto de {len(incident)} IPs"
            outcomes = Counter(item["outcome"] for item in incident).most_common()
            outcome = " · ".join(f"{text} ({total})" for text, total in outcomes)
            if len(outcomes) == 1:
                outcome = f"cada um {outcomes[0][0]}"
        # Do resultado "bloqueado por 1h" ou "falha ao bloquear: motivo" fica só o começo
        earlier = [
            re.split(" por |[,:]", item["outcome"])[0]
            for item in reversed(self.storage.recent_decisions(5, decision["ip"]))
            if len(incident) == 1 and decision["time"] - EVIDENCE_WINDOW < item["time"] and item["id"] < decision["id"]
        ]
        with st.container(border=True, gap="xsmall"):
            with st.container(horizontal=True, horizontal_alignment="distribute"):
                st.markdown(f"{ICONS[decision['action']]} **{name}** · {plain(outcome)}", width="content")
                st.markdown(AUTHORS[decision["author"]], width="content")
            st.markdown(plain(decision["justification"]))
            notes = [ago(time.time() - incident[0]["time"]), decision["attack_type"]]
            if decision["confidence"] is not None:
                notes.append(f"{decision['confidence']}% de confiança")
            if decision["seconds"] is not None:
                notes.append(f"decidido em {decision['seconds']:.1f} s".replace(".", ","))
            if decision["author"] == "ia":
                notes.append("evidência: " + "; ".join(decision["reasons"]))
            if earlier:
                notes.append("antes: " + " → ".join(dict.fromkeys(earlier)))
            if decision["adjustment"]:
                notes.append(f"{LOCK} trava: {decision['adjustment']}")
            st.caption(plain(" · ".join(notes)))

    @st.fragment(run_every=10)
    def _render_activity(self) -> None:
        """Gráfico de eventos na última hora"""
        st.subheader("Atividade na última hora")
        table = self._activity_table()
        if not table[[name for name, *_ in SERIES]].to_numpy().any():
            st.caption("Nenhum evento na última hora.")
            return
        st.plotly_chart(self._activity_chart(table), width="stretch", key="activity", config={"displayModeBar": False})
        with st.expander("Ver em tabela"):
            busy = table[table.drop(columns="Horário").sum(axis=1) > 0]
            times = pd.DatetimeIndex(busy["Horário"]).strftime("%H:%M")
            st.dataframe(busy.assign(Horário=times), hide_index=True, width="stretch")

    def _activity_table(self) -> pd.DataFrame:
        """Conta os eventos de cada série em intervalos de dois minutos"""
        end = math.floor(time.time() / BUCKET) * BUCKET
        starts = range(end - HOUR + BUCKET, end + BUCKET, BUCKET)
        table = pd.DataFrame({"Horário": [datetime.fromtimestamp(start) for start in starts]})
        events = self.storage.events_since(starts[0])
        for name, kinds, *_ in SERIES:
            counts = dict.fromkeys(starts, 0)
            for event in events:
                start = math.floor(event["time"] / BUCKET) * BUCKET
                if event["kind"] in kinds and start in counts:
                    counts[start] += 1
            table[name] = list(counts.values())
        return table

    @staticmethod
    def _activity_chart(table: pd.DataFrame) -> go.Figure:
        dark = getattr(st.context.theme, "type", None) == "dark"
        figure = go.Figure()
        for name, _, light_color, dark_color in SERIES:
            figure.add_bar(
                name=name,
                x=table["Horário"],
                y=table[name],
                hovertemplate="%{y}",
                marker={
                    "color": dark_color if dark else light_color,
                    # Vão da cor do fundo entre os segmentos empilhados
                    "line": {"width": 1, "color": "#171614" if dark else "#ffffff"},
                },
            )
        figure.update_layout(
            barmode="stack",
            bargap=0.35,
            barcornerradius=4,
            hovermode="x unified",
            height=280,
            margin={"l": 0, "r": 0, "t": 8, "b": 0},
            legend={"orientation": "h", "y": 1.02, "yanchor": "bottom", "x": 0, "traceorder": "normal"},
        )
        figure.update_xaxes(tickformat="%H:%M", hoverformat="%H:%M", showgrid=False)
        figure.update_yaxes(title="Eventos a cada 2 min", rangemode="tozero", tickformat=",d", nticks=5)
        return figure

    @st.fragment(run_every=5)
    def _render_details(self) -> None:
        """Listas completas, para quem quiser se aprofundar"""
        blocked, watched, history, alerts, log = st.tabs(
            [self.blocked_label, "Em observação", "Histórico de decisões", "Alertas", "Log"]
        )
        now = time.time()
        with blocked:
            self._render_table(
                [
                    {
                        "IP": block["ip"],
                        "Desde": clock(block["created"]),
                        "Libera em": describe_minutes(math.ceil((block["expires"] - now) / 60)),
                        "Decidido por": AUTHORS[block["author"]],
                        "Motivo": block["reason"],
                    }
                    for block in self.storage.active_blocks()
                ],
                "Nenhum IP bloqueado agora.",
            )
        with watched:
            self._render_table(
                [
                    {
                        "IP": item["ip"],
                        "Desde": clock(item["since"]),
                        "Termina em": describe_minutes(math.ceil((item["until"] - now) / 60)),
                        "Motivo": item["reason"],
                    }
                    for item in self.storage.watchlist()
                ],
                "Nenhum IP em observação.",
            )
        with history:
            self._render_table(
                [
                    {
                        "Horário": clock(item["time"]),
                        "IP": item["ip"],
                        "Resultado": item["outcome"],
                        "Tipo": item["attack_type"],
                        "Decidido por": AUTHORS[item["author"]],
                        "Justificativa": item["justification"],
                        "Trava": item["adjustment"],
                    }
                    for item in self.storage.recent_decisions(100)
                ],
                "Nenhuma decisão ainda.",
            )
        with alerts:
            self._render_table(
                [
                    {
                        "Horário": clock(item["time"]),
                        "Mensagem": item["message"],
                        "Envio": ", ".join(f"{name}: {result}" for name, result in item["delivery"].items())
                        or "só no painel",
                    }
                    for item in self.storage.recent_alerts(50)
                ],
                "Nenhum alerta ainda.",
            )
        with log:
            st.code("\n".join(read_recent_logs(self.config.log_file)) or "Log vazio.", language=None)

    @staticmethod
    def _render_table(rows: list[dict[str, Any]], empty_message: str) -> None:
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
        else:
            st.caption(empty_message)

    # Barra lateral

    def _render_ip_search(self) -> None:
        st.header("Consultar um IP")
        with st.form("search", border=False):
            text = st.text_input("Endereço IP", placeholder="Ex.: 45.33.32.156")
            if st.form_submit_button("Pesquisar", width="stretch"):
                try:
                    ip = normalize_ip(text)
                    st.session_state.search_result = {
                        "ip": ip,
                        "virustotal": self.threat_intel.check_virustotal(ip),
                        "abuseipdb": self.threat_intel.check_abuseipdb(ip),
                    }
                except ValueError:
                    st.session_state.search_result = None
                    st.error("Digite um endereço IP válido.")
        if result := st.session_state.get("search_result"):
            self._render_search_result(**result)

    def _render_search_result(self, ip: str, virustotal: dict[str, Any], abuseipdb: dict[str, Any]) -> None:
        level = self.threat_intel.analyze_threat_intelligence(virustotal, abuseipdb)
        st.markdown(f"**{ip}** · reputação: **{level.lower()}**")
        st.caption("VirusTotal: " + virustotal.get("error", f"{virustotal.get('malicious')} detecções maliciosas"))
        st.caption(
            "AbuseIPDB: "
            + abuseipdb.get(
                "error",
                f"{abuseipdb.get('abuse_confidence_score')}% de confiança de abuso, "
                f"{abuseipdb.get('total_reports')} relatos",
            )
        )
        known = self.storage.recent_decisions(1, ip)
        st.caption(
            "Neste agente: "
            + (f"{plain(known[0]['outcome'])} em {clock(known[0]['time'])}" if known else "nunca avaliado")
        )

    def _render_manual_control(self) -> None:
        with st.expander("Intervenção manual (opcional)"):
            st.caption("O agente não precisa disto para trabalhar. Use apenas para corrigir uma decisão.")
            text = st.text_input("IP", key="manual_ip")
            offline = self._agent_state() is None
            for action, label in (("bloquear", "Bloquear por 1h"), ("desbloquear", "Desbloquear")):
                st.button(
                    label,
                    width="stretch",
                    disabled=offline,
                    on_click=self._ask_agent,
                    args=(action, text),
                    help="O agente está parado." if offline else None,
                )
            self._render_reply()

    def _ask_agent(self, action: str, text: str) -> None:
        try:
            st.session_state.request = self.storage.add_request(action, normalize_ip(text))
        except ValueError:
            st.session_state.request = None
            st.toast("Digite um endereço IP válido.", icon="⚠️")

    @st.fragment(run_every=1)
    def _render_reply(self) -> None:
        """Mostra a resposta do agente ao último pedido"""
        request = st.session_state.get("request") and self.storage.request(st.session_state.request)
        if not request:
            return
        show = {"pendente": st.info, "feito": st.success, "recusado": st.warning}[request["status"]]
        show(plain(request["reply"] or "Aguardando o agente…"))
