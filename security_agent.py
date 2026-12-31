import queue
import threading
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from typing import Any

from config import EVIDENCE_WINDOW, HIGH_SCORE, RULE_BLOCK_MINUTES, WATCH_MINUTES, Config
from firewall import Firewall, FirewallError, ProtectedIPError, ProtectedIPs, is_local_network, normalize_ip
from logger import SecurityLogger
from network_monitor import Sensor
from notification import NotificationSystem
from risk import (
    ACTIONS,
    Action,
    Assessment,
    Decision,
    apply_guardrails,
    assess,
    collect_facts,
    is_distributed,
    max_block_minutes,
    reveals_ddos,
    rule_decision,
)
from storage import Storage
from threat_intelligence import AIUnavailable, ThreatIntelligence
from traffic import describe_icmp_flood, describe_proxy_front, describe_syn_flood, describe_udp_flood

DAY = 24 * 60 * 60
HISTORY_DAYS = 30
QUEUE_LIMIT = 10_000
WAITING_PER_IP = 50
EVENTS_PER_IP = 500
MAX_WAITING_FOR_AI = 8
AI_CHECK_INTERVAL = 5 * 60


def describe_minutes(minutes: int) -> str:
    """120 → '2h'; 90 → '1h30'; 4320 → '3 dias'"""
    if minutes >= 2 * 24 * 60 and minutes % (24 * 60) == 0:
        return f"{minutes // (24 * 60)} dias"
    hours, rest = divmod(minutes, 60)
    return f"{hours}h{rest:02d}" if hours and rest else f"{hours}h" if hours else f"{rest} min"


class SecurityAgent:
    """Recebe os eventos dos sensores, decide e executa a resposta sem intervenção humana"""

    def __init__(
        self,
        config: Config,
        logger: SecurityLogger,
        storage: Storage,
        firewall: Firewall,
        notifier: NotificationSystem,
        threat_intel: ThreatIntelligence,
        workers: ThreadPoolExecutor | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.logger = logger
        self.storage = storage
        self.firewall = firewall
        self.notifier = notifier
        self.threat_intel = threat_intel
        self.sensors: list[Sensor] = []
        self.protected_ips = ProtectedIPs(config.protected_ips, config.allow_lan_block, demo=config.mode == "demo")

        self._clock = clock
        self._started = clock()
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=QUEUE_LIMIT)
        self._workers = workers or ThreadPoolExecutor(max_workers=4, thread_name_prefix="decisao")
        self._lock = threading.Lock()
        self._waiting: Counter[tuple[str, str]] = Counter()  # (ip, tipo) → eventos na fila
        self._deciding: set[str] = set()
        self._decided: dict[str, tuple[float, int, bool, int]] = {}  # ip → (quando, *_weigh(fatos))
        self._to_retry: dict[str, tuple[float, dict[str, Any]]] = {}  # bloqueio que falhou: ip → (quando, decisão)
        self._distributed_alerts: dict[Action, float] = {}  # ação → quando se avisou de um ataque distribuído
        self._syn_flood = (0.0, True)  # último SYN flood: (quando, se o Linux o continha)
        self._udp_flood = 0.0
        self._icmp_flood = 0.0
        self._proxy_front = 0.0
        self._last_ddos = 0.0
        self._last_heartbeat = self._last_cleanup = self._last_purge = 0.0
        self._last_ai_check = clock()
        self._ai_problem: str | None = None
        self._stopping = False

    # Ciclo de vida

    def submit(self, event: dict[str, Any]) -> None:
        """Recebe um evento de qualquer thread. Numa enxurrada, descarta em vez de travar o sensor"""
        key = event["ip"], event["kind"]
        with self._lock:
            # Quem faz muito barulho não pode ocupar a fila e esconder o ataque de outro
            if self._waiting[key] >= WAITING_PER_IP or self._queue.full():
                return
            self._waiting[key] += 1
            self._queue.put_nowait(event)

    def stop(self) -> None:
        """Pede o encerramento. Não usa locks porque um sinal pode interromper o tratamento do anterior"""
        self._stopping = True

    def run(self) -> None:
        """Funciona sozinho até que peçam para parar"""
        self.logger.log_activity(
            f"Agente iniciado no modo {self.config.mode}, com firewall {self.firewall.name}", "success"
        )
        if self.config.mode != "demo" and not self.config.protected_ips:
            self.logger.log_activity(
                "IPS_PROTEGIDOS está vazio. Se você entra de fora da rede local, ou o site fica atrás de CDN, "
                "coloque esses IPs na lista antes de proteger.",
                "warning",
            )
        self._workers.submit(self.threat_intel.check_ai)
        try:
            while not self._stopping:
                try:
                    self.step(timeout=0.5)
                except Exception as e:  # noqa: BLE001 - um evento problemático não pode parar a defesa
                    self.logger.log_activity(f"Erro no ciclo do agente: {type(e).__name__}: {e}", "error")
                    time.sleep(1)
        finally:
            self._workers.shutdown(wait=True, cancel_futures=True)
            self.storage.set_state("agent", None)
            self.logger.log_activity("Agente encerrado")

    def step(self, timeout: float = 0) -> None:
        """Trata um evento, se houver, e as tarefas periódicas"""
        try:
            event = self._queue.get(timeout=timeout)
        except queue.Empty:
            pass
        else:
            key = event["ip"], event["kind"]
            with self._lock:
                self._waiting[key] -= 1
                if not self._waiting[key]:
                    del self._waiting[key]
            self.handle_event(event)
        self._answer_requests()
        now = self._clock()
        if now - self._last_heartbeat >= 2:
            self._last_heartbeat = now
            self._send_heartbeat()
        if now - self._last_cleanup >= 5:
            self._last_cleanup = now
            self._expire()
            self._retry_blocks()
        if self.threat_intel.ai_problem and now - self._last_ai_check >= AI_CHECK_INTERVAL:
            self._last_ai_check = now
            self._workers.submit(self.threat_intel.check_ai)
        if now - self._last_purge >= DAY:
            self._last_purge = now
            self.storage.purge(now - HISTORY_DAYS * DAY)

    def restore_blocks(self) -> None:
        """Ao iniciar, deixa o firewall igual ao banco. Quem passou a ser protegido é liberado"""
        blocks: dict[str, float] = {}
        for block in self.storage.active_blocks():
            reason = self.protected_ips.reason(block["ip"])
            if reason:
                self.storage.end_block(block["ip"], "removido")
                self.logger.log_activity(f"🔓 {block['ip']} liberado: {reason}")
            else:
                blocks[block["ip"]] = block["expires"] - self._clock()
        self.firewall.restore(blocks)

    def _send_heartbeat(self) -> None:
        problem = self.threat_intel.ai_problem
        self.storage.set_state(
            "agent",
            {
                "time": self._clock(),
                "started": self._started,
                "firewall": self.firewall.name,
                "sensors": {sensor.name: sensor.status for sensor in self.sensors},
                "ai_model": self.config.ai_model,
                "ai_problem": problem,
            },
        )
        if problem != self._ai_problem:
            self._ai_problem = problem
            if problem:
                self.logger.log_activity(f"IA indisponível: {problem}. As regras de reserva decidem", "warning")
            else:
                self.logger.log_activity("A IA voltou a decidir", "success")

    def _expire(self) -> None:
        expired = self.storage.expire_blocks()
        if expired:
            try:
                # O kernel também conta o prazo, mas para enquanto a máquina está suspensa. Os bloqueios de um ataque
                # grande vencem juntos. Recolocar o que ainda vale evita soltar um /64 IPv6 que outro IP ainda usa
                self._sync_firewall()
            except FirewallError as e:
                self.logger.log_activity(f"O firewall não liberou os bloqueios vencidos: {e}", "error")
        for ip in expired:
            self.logger.log_activity(f"🔓 {ip} liberado: o prazo do bloqueio terminou")
        with self._lock:
            for ip in expired:
                self._decided.pop(ip, None)  # se ele voltar, merece uma nova decisão, mesmo com a mesma evidência
            limit = self._clock() - EVIDENCE_WINDOW
            self._decided = {ip: last for ip, last in self._decided.items() if last[0] >= limit}

    def _retry_blocks(self) -> None:
        """Insiste nos bloqueios que o firewall não confirmou, enquanto a evidência vale"""
        now = self._clock()
        with self._lock:
            self._to_retry = {ip: item for ip, item in self._to_retry.items() if now - item[0] <= EVIDENCE_WINDOW}
            pending = list(self._to_retry.items())
        for ip, (_, decision) in pending:
            if not self.storage.active_block(ip):
                try:
                    self.firewall.block(ip, decision["minutes"] * 60)
                except FirewallError:
                    return  # ainda não voltou: tentar os outros só atrasaria a defesa
                self.storage.add_block(
                    ip, decision["minutes"] * 60, "ativo", decision["author"], decision["justification"]
                )
                outcome = self._describe_block(decision["minutes"])
                self.storage.add_decision(**{**decision, "outcome": outcome})
                self.logger.log_activity(f"🛡️ {ip}: {outcome}, depois de o firewall ter falhado", "warning")
            with self._lock:
                self._to_retry.pop(ip, None)

    # Detecção e decisão

    def handle_event(self, event: dict[str, Any]) -> None:
        """Guarda o evento e avalia se ele muda o que se sabe sobre o IP"""
        if reveals_ddos(event):
            self._last_ddos = event["time"]
        if event["kind"] == "syn_flood":
            self._report_syn_flood(event)
            return
        if event["kind"] == "udp_flood":
            self._report_udp_flood(event)
            return
        if event["kind"] == "icmp_flood":
            self._report_icmp_flood(event)
            return
        if event["kind"] == "proxy_na_frente":
            self._report_proxy_front(event)
            return
        ip = event["ip"]
        # O limite é por tipo: o login que deu certo não pode ser descartado por vir depois de uma enxurrada de falhas
        if sum(known["kind"] == event["kind"] for known in self._recent_events(ip)) < EVENTS_PER_IP:
            self.storage.add_event(event)
        self._consider(ip)

    def _report_syn_flood(self, event: dict[str, Any]) -> None:
        """A origem pode ser falsa: não há quem julgar nem bloquear. O que cabe é mostrar e avisar, uma vez por ataque"""
        self.storage.add_event(event)
        when, was_contained = self._syn_flood
        contained = event["details"]["contained"]
        self._syn_flood = event["time"], contained
        if event["time"] - when > EVIDENCE_WINDOW or (was_contained and not contained):
            text = describe_syn_flood(**event["details"])
            self.logger.log_activity(f"🌊 SYN flood em andamento: {text}", "warning")
            self._workers.submit(
                self.notifier.notify, "SYN flood", f"🚨 SYN flood em andamento\n{text}", urgent=not contained
            )

    def _report_udp_flood(self, event: dict[str, Any]) -> None:
        """A origem UDP pode ser falsa: avisa e não bloqueia, como no SYN flood"""
        self.storage.add_event(event)
        if event["time"] - self._udp_flood > EVIDENCE_WINDOW:
            text = describe_udp_flood(**event["details"])
            self.logger.log_activity(f"🌊 UDP flood em andamento: {text}", "warning")
            self._workers.submit(self.notifier.notify, "UDP flood", f"🚨 UDP flood em andamento\n{text}", urgent=True)
        self._udp_flood = event["time"]

    def _report_icmp_flood(self, event: dict[str, Any]) -> None:
        """A origem ICMP pode ser falsa: avisa e não bloqueia, como no UDP flood"""
        self.storage.add_event(event)
        if event["time"] - self._icmp_flood > EVIDENCE_WINDOW:
            text = describe_icmp_flood(**event["details"])
            self.logger.log_activity(f"🌊 ICMP flood em andamento: {text}", "warning")
            self._workers.submit(self.notifier.notify, "ICMP flood", f"🚨 ICMP flood em andamento\n{text}", urgent=True)
        self._icmp_flood = event["time"]

    def _report_proxy_front(self, event: dict[str, Any]) -> None:
        """Avisa que poucos IPs concentram o site. Não bloqueia: pode ser a CDN ou o próprio ataque"""
        self.storage.add_event(event)
        if event["time"] - self._proxy_front > EVIDENCE_WINDOW:
            text = describe_proxy_front(**event["details"])
            self.logger.log_activity(f"Os acessos ao site se concentram em poucos IPs: {text}", "warning")
            self._workers.submit(
                self.notifier.notify, "CDN ou proxy", f"Poucos IPs concentram as conexões do site\n{text}"
            )
        self._proxy_front = event["time"]

    def _evidence_start(self, ip: str) -> float:
        # Um desbloqueio manual zera as evidências anteriores, senão o IP seria bloqueado de novo em seguida
        return max(self._clock() - EVIDENCE_WINDOW, self.storage.last_unblock(ip))

    def _recent_events(self, ip: str) -> list[dict[str, Any]]:
        return self.storage.events_for(ip, self._evidence_start(ip))

    def _gather(self, ip: str) -> dict[str, Any]:
        now = self._clock()
        watched = self.storage.watched(ip)
        return collect_facts(
            self._recent_events(ip),
            local_network=is_local_network(ip),
            during_ddos=now - self._last_ddos <= EVIDENCE_WINDOW,
            watched_before=bool(watched and watched["since"] < now - EVIDENCE_WINDOW),
            previous_blocks=self.storage.count_blocks(ip, now - HISTORY_DAYS * DAY),
            reputation=self.storage.reputation(ip),
        )

    @staticmethod
    def _weigh(facts: dict[str, Any]) -> tuple[int, bool, int]:
        """O que se compara para saber se a situação piorou: pontos, invasão e volume do ataque"""
        return (
            assess(facts).score,
            facts["login_aceito_apos_falhas"],
            facts["falhas_de_login"]
            + facts["contatos_na_porta_isca"]
            + facts["tentativas_de_injecao_de_sql"]
            + facts["pico_de_conexoes_abertas"]
            + facts["conexoes_sem_pedido_completo"]
            + facts["pico_de_requisicoes_por_segundo"],
        )

    def _consider(self, ip: str) -> None:
        """Pede uma decisão só quando a situação do IP piorou desde a última"""
        block = self.storage.active_block(ip)
        if block:
            self._confirm_block(block)
            return
        weight = score, breached, volume = self._weigh(self._gather(ip))
        start = self._evidence_start(ip)
        with self._lock:
            # O bloqueio pode ter sido gravado depois da primeira consulta: pontos de reincidência não pedem outra decisão
            if self.storage.active_block(ip):
                return
            when, last_score, last_breached, last_volume = self._decided.get(ip, (0, 0, False, 0))
            if score == 0 or ip in self._deciding:
                return
            # Com a pontuação já alta, um ataque que dobra de tamanho merece ser reavaliado
            insists = score >= HIGH_SCORE and volume >= 2 * last_volume
            if when > start and score <= last_score and breached <= last_breached and not insists:
                return
            self._deciding.add(ip)
            self._decided[ip] = (self._clock(), *weight)
        self._workers.submit(self._decide, ip)

    def _confirm_block(self, block: dict[str, Any]) -> None:
        """Quem está bloqueado não deveria aparecer. Se apareceu, outro programa pode ter limpado o firewall"""
        ip = block["ip"]
        try:
            if not self.firewall.is_blocked(ip):
                self.firewall.block(ip, block["expires"] - self._clock())
                self.logger.log_activity(f"🛡️ O bloqueio de {ip} tinha sumido do firewall e foi reaplicado", "warning")
        except FirewallError as e:
            self.storage.end_block(ip, "falhou")
            self.logger.log_activity(f"O bloqueio de {ip} sumiu do firewall e não pôde ser reaplicado: {e}", "error")

    def _decide(self, ip: str) -> None:
        try:
            if block := self.storage.active_block(ip):
                self._confirm_block(block)
            else:
                facts = self._gather(ip)
                with self._lock:
                    crowded = is_distributed(facts) or len(self._deciding) > MAX_WAITING_FOR_AI
                if not crowded:
                    self._look_up_reputation(ip)
                    facts = self._gather(ip)
                assessment = assess(facts)
                with self._lock:
                    # A evidência pode ter crescido na fila: vale a que a decisão está usando
                    self._decided[ip] = (self._clock(), *self._weigh(facts))
                protected_reason = self.protected_ips.reason(ip)
                max_minutes = 0 if protected_reason else max_block_minutes(assessment.score)
                decision = self._choose(facts, assessment, max_minutes, crowded)
                decision = apply_guardrails(decision, assessment, protected_reason, facts)
                self._carry_out(ip, decision, assessment, facts)
        except Exception as e:  # noqa: BLE001 - sem isto, a thread engoliria o erro em silêncio
            self.logger.log_activity(f"Erro ao decidir sobre {ip}: {type(e).__name__}: {e}", "error")
            with self._lock:
                self._decided.pop(ip, None)
                self._deciding.discard(ip)
            return
        with self._lock:
            self._deciding.discard(ip)
        self._consider(ip)  # pode ter chegado evidência nova durante a decisão

    def _look_up_reputation(self, ip: str) -> None:
        """Consulta as fontes externas no máximo uma vez por dia para cada IP"""
        if self.storage.reputation(ip) is None:
            reputation = self.threat_intel.reputation(ip)
            if reputation:
                self.storage.save_reputation(ip, reputation)

    def _choose(self, facts: dict[str, Any], assessment: Assessment, max_minutes: int, crowded: bool) -> Decision:
        """Quem decide é a IA. As regras assumem se ela não responder.

        Num DDoS o serviço já está fora do ar: esperar a API deixaria o ataque ganhar. As regras cortam na hora.
        """
        if crowded:
            return rule_decision(facts, assessment)
        return self._ask_ai(facts, assessment, max_minutes) or rule_decision(facts, assessment)

    def _ask_ai(self, facts: dict[str, Any], assessment: Assessment, max_minutes: int) -> Decision | None:
        try:
            return self.threat_intel.decide(facts, assessment.score, max_minutes)
        except AIUnavailable:
            return None  # o motivo aparece no painel e no log pelo sinal de vida

    def _carry_out(self, ip: str, decision: Decision, assessment: Assessment, facts: dict[str, Any]) -> None:
        """Executa a decisão, registra e avisa"""
        previous = next(iter(self.storage.recent_decisions(1, ip)), None)
        if decision.action == "bloquear":
            outcome = self._block(ip, decision.minutes, decision.author, decision.justification)
        elif decision.action == "monitorar":
            self.storage.watch(ip, WATCH_MINUTES * 60, decision.justification)
            outcome = f"em observação por {describe_minutes(WATCH_MINUTES)}"
        else:
            outcome = "registrado, sem ação"

        record = {
            **asdict(decision),
            "ip": ip,
            "outcome": outcome,
            "score": assessment.score,
            "reasons": assessment.reasons,
            "facts": facts,
        }
        self.storage.add_decision(**record)
        if decision.action == "bloquear" and not self.storage.active_block(ip):
            with self._lock:
                self._to_retry[ip] = self._clock(), record
        icon = {"registrar": "📝", "monitorar": "👁️", "bloquear": "🛡️"}[decision.action]
        self.logger.log_activity(
            f"{icon} {ip}: {outcome}. {decision.attack_type}, decidido por {decision.author}. {decision.justification}",
            "info" if decision.action == "registrar" else "warning",
        )

        if self._deserves_alert(decision, facts, previous):
            self.notifier.notify_threat(ip, decision, outcome, facts["ips_na_mesma_enxurrada"])

    def _deserves_alert(self, decision: Decision, facts: dict[str, Any], previous: dict[str, Any] | None) -> bool:
        """Um alerta por incidente, e outro só se ele piorar"""
        if decision.action == "registrar":
            return False
        if facts["login_aceito_apos_falhas"] and not (previous and previous["facts"]["login_aceito_apos_falhas"]):
            return True
        if is_distributed(facts):
            # Um ataque de centenas de IPs é um incidente só
            with self._lock:
                last = self._distributed_alerts.get(decision.action, 0)
                self._distributed_alerts[decision.action] = self._clock()
            return self._clock() - last > EVIDENCE_WINDOW
        if previous is None or self._clock() - previous["time"] > EVIDENCE_WINDOW:
            return True
        return ACTIONS.index(decision.action) > ACTIONS.index(previous["action"])

    # Resposta

    def _block(self, ip: str, minutes: int, author: str, reason: str) -> str:
        """Bloqueia e só registra como ativo depois que o firewall confirmar"""
        try:
            self.firewall.block(ip, minutes * 60)
        except FirewallError as e:
            self.storage.add_block(ip, minutes * 60, "falhou", author, str(e))
            self.logger.log_activity(f"O firewall não bloqueou {ip}: {e}", "error")
            return f"falha ao bloquear: {e}"
        self.storage.add_block(ip, minutes * 60, "ativo", author, reason)
        return self._describe_block(minutes)

    def _describe_block(self, minutes: int) -> str:
        verb = "seria bloqueado" if self.config.mode == "observar" else "bloqueado"
        return f"{verb} por {describe_minutes(minutes)}"

    def block_ip(self, ip: str) -> str:
        """Bloqueio pedido por uma pessoa. Passa pelas mesmas proteções do bloqueio automático"""
        ip = normalize_ip(ip)
        reason = self.protected_ips.reason(ip)
        if reason:
            raise ProtectedIPError(f"{ip} não pode ser bloqueado: {reason}")
        self.firewall.block(ip, RULE_BLOCK_MINUTES * 60)
        self.storage.add_block(ip, RULE_BLOCK_MINUTES * 60, "ativo", "manual", "pedido pelo painel")
        return f"{ip} {self._describe_block(RULE_BLOCK_MINUTES)}"

    def unblock_ip(self, ip: str) -> str:
        """Desbloqueio pedido por uma pessoa"""
        ip = normalize_ip(ip)
        with self._lock:
            self._to_retry.pop(ip, None)
        if not self.storage.active_block(ip):
            return f"{ip} não estava bloqueado"
        self.storage.end_block(ip, "removido")
        self._sync_firewall()
        return f"{ip} desbloqueado"

    def _sync_firewall(self) -> None:
        """Deixa o firewall igual aos bloqueios ainda ativos"""
        now = self._clock()
        self.firewall.restore({block["ip"]: block["expires"] - now for block in self.storage.active_blocks()})

    def _answer_requests(self) -> None:
        actions = {"bloquear": self.block_ip, "desbloquear": self.unblock_ip}
        for request in self.storage.pending_requests():
            try:
                status, reply = "feito", actions[request["action"]](request["ip"])
            except (ValueError, FirewallError) as e:
                status, reply = "recusado", str(e)
            self.storage.finish_request(request["id"], status, reply)
            self.logger.log_activity(f"👤 Pedido do painel ({request['action']}): {reply}")
