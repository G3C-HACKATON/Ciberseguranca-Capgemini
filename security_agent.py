import os
import queue
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from config import EVIDENCE_WINDOW, HIGH_SCORE, RULE_BLOCK_MINUTES, WATCH_MINUTES
from firewall import FirewallError, ProtectedIPError, ProtectedIPs, is_local_network, normalize_ip
from risk import ACTIONS, apply_guardrails, assess, collect_facts, max_block_minutes, rule_decision
from threat_intelligence import AIUnavailable

DAY = 24 * 60 * 60
HISTORY_DAYS = 30
QUEUE_LIMIT = 10_000
EVENTS_PER_IP = 500
MAX_WAITING_FOR_AI = 8
AI_CHECK_INTERVAL = 5 * 60


def describe_minutes(minutes):
    """120 → '2h'; 90 → '1h30'; 4320 → '3 dias'"""
    if minutes >= 2 * 24 * 60 and minutes % (24 * 60) == 0:
        return f"{minutes // (24 * 60)} dias"
    hours, rest = divmod(minutes, 60)
    return f"{hours}h{rest:02d}" if hours and rest else f"{hours}h" if hours else f"{rest} min"


class SecurityAgent:
    """Recebe os eventos dos sensores, decide e executa a resposta sem intervenção humana"""

    def __init__(self, config, logger, storage, firewall, notifier, threat_intel, workers=None, clock=time.time):
        self.config = config
        self.logger = logger
        self.storage = storage
        self.firewall = firewall
        self.notifier = notifier
        self.threat_intel = threat_intel
        self.sensors = []
        self.protected_ips = ProtectedIPs(config.protected_ips, config.allow_lan_block, demo=config.mode == "demo")

        self._clock = clock
        self._started = clock()
        self._queue = queue.Queue(maxsize=QUEUE_LIMIT)
        self._workers = workers or ThreadPoolExecutor(max_workers=4, thread_name_prefix="decisao")
        self._lock = threading.Lock()
        self._deciding = set()
        self._decided = {}  # ip → (quando, *_weigh(fatos))
        self._last_heartbeat = self._last_cleanup = self._last_purge = 0
        self._last_ai_check = clock()
        self._ai_problem = None
        self._stopping = False

    # Ciclo de vida

    def submit(self, event):
        """Recebe um evento de qualquer thread. Numa enxurrada, descarta em vez de travar o sensor"""
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            pass

    def stop(self):
        """Pede o encerramento. Não usa locks porque um sinal pode interromper o tratamento do anterior"""
        self._stopping = True

    def run(self):
        """Funciona sozinho até que peçam para parar"""
        self.logger.log_activity(
            f"Agente iniciado no modo {self.config.mode}, com firewall {self.firewall.name}", "success"
        )
        self._workers.submit(self.threat_intel.check_ai)
        try:
            while not self._stopping:
                try:
                    self.step(timeout=0.5)
                except Exception as e:  # um evento problemático não pode parar a defesa
                    self.logger.log_activity(f"Erro no ciclo do agente: {type(e).__name__}: {e}", "error")
                    time.sleep(1)
        finally:
            self._workers.shutdown(wait=True, cancel_futures=True)
            self.storage.set_state("agent", None)
            self.logger.log_activity("Agente encerrado")

    def step(self, timeout=0):
        """Trata um evento, se houver, e as tarefas periódicas"""
        try:
            self.handle_event(self._queue.get(timeout=timeout))
        except queue.Empty:
            pass
        self._answer_requests()
        now = self._clock()
        if now - self._last_heartbeat >= 2:
            self._last_heartbeat = now
            self._send_heartbeat()
        if now - self._last_cleanup >= 5:
            self._last_cleanup = now
            self._expire()
        if self.threat_intel.ai_problem and now - self._last_ai_check >= AI_CHECK_INTERVAL:
            self._last_ai_check = now
            self._workers.submit(self.threat_intel.check_ai)
        if now - self._last_purge >= DAY:
            self._last_purge = now
            self.storage.purge(now - HISTORY_DAYS * DAY)

    def restore_blocks(self):
        """Ao iniciar, deixa o firewall igual ao banco. Quem passou a ser protegido é liberado"""
        blocks = {}
        for block in self.storage.active_blocks():
            reason = self.protected_ips.reason(block["ip"])
            if reason:
                self.storage.end_block(block["ip"], "removido")
                self.logger.log_activity(f"🔓 {block['ip']} liberado: {reason}")
            else:
                blocks[block["ip"]] = block["expires"] - self._clock()
        self.firewall.restore(blocks)

    def _send_heartbeat(self):
        problem = self.threat_intel.ai_problem
        self.storage.set_state(
            "agent",
            {
                "time": self._clock(),
                "started": self._started,
                "pid": os.getpid(),
                "mode": self.config.mode,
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

    def _expire(self):
        for ip in self.storage.expire_blocks():
            self.logger.log_activity(f"🔓 {ip} liberado: o prazo do bloqueio terminou")
            with self._lock:
                self._decided.pop(ip, None)  # se ele voltar, merece uma nova decisão, mesmo com a mesma evidência
            try:
                self.firewall.unblock(ip)  # o prazo no kernel para de correr enquanto a máquina está suspensa
            except FirewallError as e:
                self.logger.log_activity(f"O firewall não liberou {ip}: {e}", "error")
        with self._lock:
            limit = self._clock() - EVIDENCE_WINDOW
            self._decided = {ip: last for ip, last in self._decided.items() if last[0] >= limit}

    # Detecção e decisão

    def handle_event(self, event):
        """Guarda o evento e avalia se ele muda o que se sabe sobre o IP"""
        ip = event["ip"]
        # O limite é por tipo: o login que deu certo não pode ser descartado por vir depois de uma enxurrada de falhas
        if sum(known["kind"] == event["kind"] for known in self._recent_events(ip)) < EVENTS_PER_IP:
            self.storage.add_event(event)
        self._consider(ip)

    def _evidence_start(self, ip):
        # Um desbloqueio manual zera as evidências anteriores, senão o IP seria bloqueado de novo em seguida
        return max(self._clock() - EVIDENCE_WINDOW, self.storage.last_unblock(ip))

    def _recent_events(self, ip):
        return self.storage.events_for(ip, self._evidence_start(ip))

    def _gather(self, ip):
        now = self._clock()
        watched = self.storage.watched(ip)
        return collect_facts(
            self._recent_events(ip),
            local_network=is_local_network(ip),
            watched_before=bool(watched and watched["since"] < now - EVIDENCE_WINDOW),
            previous_blocks=self.storage.count_blocks(ip, now - HISTORY_DAYS * DAY),
            reputation=self.storage.reputation(ip),
        )

    @staticmethod
    def _weigh(facts):
        """O que se compara para saber se a situação piorou: pontos, invasão e volume do ataque"""
        return (
            assess(facts).score,
            facts["login_aceito_apos_falhas"],
            facts["falhas_de_login"] + facts["contatos_na_porta_isca"],
        )

    def _consider(self, ip):
        """Pede uma decisão só quando a situação do IP piorou desde a última"""
        block = self.storage.active_block(ip)
        if block:
            self._confirm_block(block)
            return
        weight = score, breached, volume = self._weigh(self._gather(ip))
        start = self._evidence_start(ip)
        with self._lock:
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

    def _confirm_block(self, block):
        """Quem está bloqueado não deveria aparecer. Se apareceu, outro programa pode ter limpado o firewall"""
        ip = block["ip"]
        try:
            if not self.firewall.is_blocked(ip):
                self.firewall.block(ip, block["expires"] - self._clock())
                self.logger.log_activity(f"🛡️ O bloqueio de {ip} tinha sumido do firewall e foi reaplicado", "warning")
        except FirewallError as e:
            self.storage.end_block(ip, "falhou")
            self.logger.log_activity(f"O bloqueio de {ip} sumiu do firewall e não pôde ser reaplicado: {e}", "error")

    def _decide(self, ip):
        try:
            self._look_up_reputation(ip)
            facts = self._gather(ip)
            assessment = assess(facts)
            with self._lock:
                # A evidência pode ter crescido na fila: vale a que a decisão está usando
                self._decided[ip] = (self._clock(), *self._weigh(facts))
            protected_reason = self.protected_ips.reason(ip)
            decision = self._choose(facts, assessment, 0 if protected_reason else max_block_minutes(assessment.score))
            decision = apply_guardrails(decision, assessment, protected_reason)
            self._carry_out(ip, decision, assessment, facts)
        except Exception as e:  # sem isto, a thread engoliria o erro em silêncio
            self.logger.log_activity(f"Erro ao decidir sobre {ip}: {type(e).__name__}: {e}", "error")
            with self._lock:
                self._decided.pop(ip, None)
                self._deciding.discard(ip)
            return
        with self._lock:
            self._deciding.discard(ip)
        self._consider(ip)  # pode ter chegado evidência nova durante a decisão

    def _look_up_reputation(self, ip):
        """Consulta as fontes externas no máximo uma vez por dia para cada IP"""
        if self.storage.reputation(ip) is None:
            reputation = self.threat_intel.reputation(ip)
            if reputation:
                self.storage.save_reputation(ip, reputation)

    def _choose(self, facts, assessment, max_minutes):
        """Quem decide é a IA. As regras assumem se ela não responder"""
        with self._lock:
            waiting = len(self._deciding)
        # Num ataque vindo de muitos IPs ao mesmo tempo, esperar pela IA deixaria a defesa para trás
        if waiting <= MAX_WAITING_FOR_AI:
            try:
                return self.threat_intel.decide(facts, assessment.score, max_minutes)
            except AIUnavailable:
                pass  # o motivo aparece no painel e no log pelo sinal de vida
        return rule_decision(facts, assessment)

    def _carry_out(self, ip, decision, assessment, facts):
        """Executa a decisão, registra e avisa"""
        previous = next(iter(self.storage.recent_decisions(1, ip)), None)
        if decision.action == "bloquear":
            outcome = self._block(ip, decision.minutes, decision.author, decision.justification)
        elif decision.action == "monitorar":
            self.storage.watch(ip, WATCH_MINUTES * 60, decision.justification)
            outcome = f"em observação por {describe_minutes(WATCH_MINUTES)}"
        else:
            outcome = "registrado, sem ação"

        self.storage.add_decision(
            ip=ip,
            action=decision.action,
            minutes=decision.minutes,
            author=decision.author,
            confidence=decision.confidence,
            attack_type=decision.attack_type,
            justification=decision.justification,
            adjustment=decision.adjustment,
            outcome=outcome,
            seconds=decision.seconds,
            score=assessment.score,
            reasons=assessment.reasons,
            facts=facts,
        )
        icon = {"registrar": "📝", "monitorar": "👁️", "bloquear": "🛡️"}[decision.action]
        self.logger.log_activity(
            f"{icon} {ip}: {outcome}. {decision.attack_type}, decidido por {decision.author}. {decision.justification}",
            "info" if decision.action == "registrar" else "warning",
        )

        is_new = previous is None or self._clock() - previous["time"] > EVIDENCE_WINDOW
        if decision.action != "registrar" and (
            is_new
            or ACTIONS.index(decision.action) > ACTIONS.index(previous["action"])
            or facts["login_aceito_apos_falhas"]
            and not previous["facts"]["login_aceito_apos_falhas"]
        ):
            self.notifier.notify_threat(ip, decision, outcome)

    # Resposta

    def _block(self, ip, minutes, author, reason):
        """Bloqueia e só registra como ativo depois que o firewall confirmar"""
        try:
            self.firewall.block(ip, minutes * 60)
        except FirewallError as e:
            self.storage.add_block(ip, minutes * 60, "falhou", author, str(e))
            self.logger.log_activity(f"O firewall não bloqueou {ip}: {e}", "error")
            return f"falha ao bloquear: {e}"
        self.storage.add_block(ip, minutes * 60, "ativo", author, reason)
        return self._describe_block(minutes)

    def _describe_block(self, minutes):
        verb = "seria bloqueado" if self.config.mode == "observar" else "bloqueado"
        return f"{verb} por {describe_minutes(minutes)}"

    def block_ip(self, ip):
        """Bloqueio pedido por uma pessoa. Passa pelas mesmas proteções do bloqueio automático"""
        ip = normalize_ip(ip)
        reason = self.protected_ips.reason(ip)
        if reason:
            raise ProtectedIPError(f"{ip} não pode ser bloqueado: {reason}")
        self.firewall.block(ip, RULE_BLOCK_MINUTES * 60)
        self.storage.add_block(ip, RULE_BLOCK_MINUTES * 60, "ativo", "manual", "pedido pelo painel")
        return f"{ip} {self._describe_block(RULE_BLOCK_MINUTES)}"

    def unblock_ip(self, ip):
        """Desbloqueio pedido por uma pessoa"""
        ip = normalize_ip(ip)
        if not self.storage.active_block(ip):
            return f"{ip} não estava bloqueado"
        self.firewall.unblock(ip)
        self.storage.end_block(ip, "removido")
        return f"{ip} desbloqueado"

    def _answer_requests(self):
        actions = {"bloquear": self.block_ip, "desbloquear": self.unblock_ip}
        for request in self.storage.pending_requests():
            try:
                status, reply = "feito", actions[request["action"]](request["ip"])
            except (ValueError, FirewallError) as e:
                status, reply = "recusado", str(e)
            self.storage.finish_request(request["id"], status, reply)
            self.logger.log_activity(f"👤 Pedido do painel ({request['action']}): {reply}")
